#!/usr/bin/env bash
# main（脆弱性のある構成）で、ゲスト（未ログイン）が他人の個人情報を読めることを確かめる。
# 期待どおりに再現できなければ終了コード 1 で止まる。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-22200}"
BASE_URL="http://127.0.0.1:${PORT}"
SERVICE_ID="jusnity-inquiry-portal-lab"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

# GET して「状態コード」を返し、本文を $TMP_DIR/<name>.json に置く
http_get() {
  local name="$1" path="$2"; shift 2
  curl --noproxy '*' -s -m 5 -o "$TMP_DIR/${name}.json" -w '%{http_code}' "$@" "${BASE_URL}${path}" || echo "000"
}

echo "=== [0] Waiting for ${SERVICE_ID} on ${BASE_URL}/ready ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl --noproxy '*' -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-inquiry-portal-lab" and d.get("notices_seeded")==2 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
[[ "$ready_ok" -eq 1 ]] || fail "${SERVICE_ID} did not become ready on ${BASE_URL} (another service on this port?)"
echo "ready: ${resp}"

pre_logs="$(docker compose exec -T db psql -U postgres -d lab_inquiry -t -A -c "SELECT count(*) FROM access_logs;")"
[[ "$pre_logs" =~ ^[0-9]+$ ]] || fail "could not read access_logs count (got '${pre_logs}')"

echo "=== [1] Guest (no login) reads other users' personal data ==="
code_list="$(http_get guest_list /api/applicants)"
code_detail="$(http_get guest_detail /api/applicants/IQ-2023-000245)"
code_badtok="$(http_get badtok_list /api/applicants -H "Authorization: Bearer not_a_real_token")"
[[ "$code_list" == "200" ]] || fail "guest list expected 200 on main, got ${code_list}"
[[ "$code_detail" == "200" ]] || fail "guest detail expected 200 on main, got ${code_detail}"
[[ "$code_badtok" == "200" ]] || fail "unknown token expected to fall back to guest (200) on main, got ${code_badtok}"

python3 - "$TMP_DIR/guest_list.json" "$TMP_DIR/guest_detail.json" "$TMP_DIR/badtok_list.json" <<'PY'
import json, pathlib, sys

lst, det, bad = (json.loads(pathlib.Path(p).read_text(encoding="utf-8")) for p in sys.argv[1:4])
fields = {"internal_id", "full_name", "birth_date", "address", "phone", "email"}
items = lst.get("items") or []
if len(items) != 3:
    sys.exit(f"FAIL: guest list expected 3 profiles, got {len(items)}")
for it in items:
    missing = fields - set(it)
    if missing:
        sys.exit(f"FAIL: guest list item lacks {sorted(missing)}")
item = det.get("item") or {}
if item.get("full_name") != "佐藤 花子" or item.get("phone") != "090-0000-0022" or item.get("email") != "hanako.sato@example.invalid":
    sys.exit("FAIL: guest detail did not return the expected fictional profile")
if len(bad.get("items") or []) != 3:
    sys.exit("FAIL: unknown token did not fall back to guest")
names = ", ".join(i["full_name"] for i in items)
print(f"REPRODUCED [1]: guest read {len(items)} profiles with 6 items each ({names}); an unknown token is treated as guest.")
PY

guest_grant="$(docker compose exec -T db psql -U postgres -d lab_inquiry -t -A -c "SELECT count(*) FROM role_permissions WHERE role_name='guest' AND permission='applicant_profile.read_any';")"
[[ "$guest_grant" == "1" ]] || fail "expected guest to hold applicant_profile.read_any on main, got ${guest_grant}"
echo "REPRODUCED [1]: role_permissions grants guest -> applicant_profile.read_any."

echo "=== [2] DB side: guest DB role can SELECT profiles, app login role is SUPERUSER ==="
db_out="$(docker compose exec -T api python3 - <<'PY'
import os, psycopg
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    sup = conn.execute("SELECT usesuper FROM pg_user WHERE usename = current_user").fetchone()[0]
    with conn.transaction():
        conn.execute("SET LOCAL ROLE lab_guest")
        n = conn.execute("SELECT count(full_name) FROM applicant_profiles").fetchone()[0]
    print(f"usesuper={sup} guest_rows={n}")
PY
)"
[[ "$db_out" == "usesuper=True guest_rows=3" ]] || fail "unexpected DB privilege state on main: ${db_out}"
echo "REPRODUCED [2]: ${db_out}"

echo "=== [3] No permission review and no access record ==="
code_review="$(http_get review /api/admin/permission-review -H "Authorization: Bearer tok_auditor_review")"
[[ "$code_review" == "404" ]] || fail "expected no permission review endpoint on main (404), got ${code_review}"
post_logs="$(docker compose exec -T db psql -U postgres -d lab_inquiry -t -A -c "SELECT count(*) FROM access_logs;")"
[[ "$post_logs" == "$pre_logs" ]] || fail "expected no new access_logs on main (pre=${pre_logs}, post=${post_logs})"
echo "REPRODUCED [3]: permission review endpoint absent (404); new access_logs rows = 0 after 3 guest reads."

echo "ALL VULNERABILITY REPRODUCTION CHECKS PASSED"
