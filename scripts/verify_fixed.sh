#!/usr/bin/env bash
# solution（多層修正済み）の4層を1層ずつ確かめる。1件でも期待と違えば終了コード 1 で止まる。
# 層1：権限設定（guest の権限）／層2：認可コード（既定拒否）／層3：構成・DB権限／層4：点検・記録
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-22200}"
export BASE_URL="http://127.0.0.1:${PORT}"
export LAB_PORT="$PORT"
SERVICE_ID="jusnity-inquiry-portal-lab"

TMP_DIR="$(mktemp -d)"
cleanup() {
  # 検査のために足した行が残らないようにする（失敗で止まったときも）
  docker compose exec -T db psql -U postgres -d lab_inquiry -q -c \
    "DELETE FROM role_permissions WHERE (role_name='guest' AND permission<>'notice.read') OR role_name='legacy_partner'; DELETE FROM lab_accounts WHERE account_id=9099;" \
    >/dev/null 2>&1 || true
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

# 各層の Python から使う共通の道具（assert は使わず、if と sys.exit(1) で判定する）
cat > "$TMP_DIR/labcheck.py" <<'PY'
import hashlib, hmac, json, os, subprocess, sys, urllib.error, urllib.request

BASE = os.environ["BASE_URL"]
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
PII_MARKERS = (
    "山田 太郎", "佐藤 花子", "鈴木 一郎", "1980-04-01", "1975-09-12", "1990-12-24",
    "東京都サンプル区", "090-0000-00", "@example.invalid",
)
# 記録には内部管理用ID（個人情報の1項目）もそのまま入れない
LOG_MARKERS = PII_MARKERS + ("IQ-20",)
TOKENS = ("tok_applicant_yamada", "tok_applicant_sato", "tok_applicant_suzuki", "tok_staff_desk", "tok_auditor_review", "tok_legacy_partner")


def fail(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


def expect(cond, msg):
    if not cond:
        fail(msg)


def get(path, headers=None):
    req = urllib.request.Request(BASE + path, headers=headers or {})
    try:
        with _OPENER.open(req, timeout=5) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")
    except Exception as e:  # 接続できないことを「拒否された」と数えない
        fail(f"request to {path} did not complete: {type(e).__name__}: {e}")


def as_json(body, label):
    try:
        return json.loads(body)
    except Exception:
        fail(f"{label}: response is not JSON: {body[:200]!r}")


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


def psql(sql_text):
    p = subprocess.run(
        ["docker", "compose", "exec", "-T", "db", "psql", "-U", "postgres", "-d", "lab_inquiry",
         "-t", "-A", "-q", "-v", "ON_ERROR_STOP=1", "-c", sql_text],
        capture_output=True, text=True, timeout=60,
    )
    if p.returncode != 0:
        fail(f"psql failed (rc={p.returncode}): {p.stderr.strip()[:300]}")
    return p.stdout.strip()


def log_ref(internal_id):
    """api と同じ鍵（Compose の設定から読む）で、記録に入るはずの仮名を計算する。"""
    p = subprocess.run(["docker", "compose", "config", "--format", "json"], capture_output=True, text=True, timeout=60)
    if p.returncode != 0:
        fail(f"docker compose config failed: {p.stderr.strip()[:300]}")
    env = json.loads(p.stdout)["services"]["api"].get("environment") or {}
    key = env.get("ACCESS_LOG_REF_KEY")
    expect(isinstance(key, str) and key, "ACCESS_LOG_REF_KEY is not set for the api service")
    return "applicant:" + hmac.new(key.encode("utf-8"), internal_id.encode("utf-8"), hashlib.sha256).hexdigest()[:32]


def expect_401(path, headers=None, label=""):
    st, body = get(path, headers)
    expect(st == 401, f"{label or path}: expected 401, got {st}")
    expect(as_json(body, label or path) == {"detail": "authentication_required"}, f"{label or path}: unexpected 401 body {body[:200]!r}")
    leaked = [m for m in PII_MARKERS if m in body]
    expect(not leaked, f"{label or path}: personal data leaked in denial: {leaked}")


def expect_denied(path, headers=None, label=""):
    """層1用：401 か 403 で拒否され、個人情報を含まないこと（厳密な 401 は層2で確かめる）。"""
    st, body = get(path, headers)
    expect(st in (401, 403), f"{label or path}: expected 401/403, got {st}")
    expect(as_json(body, label or path) in ({"detail": "authentication_required"}, {"detail": "forbidden"}),
           f"{label or path}: unexpected denial body {body[:200]!r}")
    leaked = [m for m in PII_MARKERS if m in body]
    expect(not leaked, f"{label or path}: personal data leaked in denial: {leaked}")
PY
export PYTHONPATH="$TMP_DIR"

echo "=== [0] Waiting for ${SERVICE_ID} (hardened-solution) on ${BASE_URL}/ready ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl --noproxy '*' -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-inquiry-portal-lab" and d.get("variant")=="hardened-solution" and d.get("notices_seeded")==2 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
[[ "$ready_ok" -eq 1 ]] || fail "${SERVICE_ID} (hardened-solution) did not become ready on ${BASE_URL} (another service on this port?)"

echo "=== [1] Layer 1 (permission settings): guest holds only notice.read; guests are denied, normal roles still work ==="
python3 - <<'PY'
import json
from labcheck import *

perms = psql("SELECT coalesce(json_agg(permission ORDER BY permission)::text, '[]') FROM role_permissions WHERE role_name = 'guest';")
expect(json.loads(perms) == ["notice.read"], f"guest permissions must be exactly ['notice.read'], got {perms}")

for path in ("/api/applicants", "/api/applicants/IQ-2023-000245", "/api/applicants/IQ-2021-000101", "/api/me"):
    expect_denied(path, label=f"guest {path}")

st, body = get("/api/notices")
items = as_json(body, "guest notices").get("items") if st == 200 else None
expect(st == 200 and isinstance(items, list) and len(items) == 2 and items[0].get("title") == "照会申請の受付時間",
       f"guest must still read public notices (200, 2 items), got {st} {body[:200]!r}")

# 正常系：本人は自分の情報だけ、窓口担当は全件
st, body = get("/api/me", bearer("tok_applicant_yamada"))
expect(st == 200 and as_json(body, "me")["item"]["full_name"] == "山田 太郎", f"applicant /api/me expected own profile, got {st}")
st, body = get("/api/applicants/IQ-2021-000101", bearer("tok_applicant_yamada"))
expect(st == 200 and as_json(body, "own")["item"]["phone"] == "090-0000-0011", f"applicant own detail expected 200, got {st}")
for path in ("/api/applicants/IQ-2023-000245", "/api/applicants/IQ-2099-999999", "/api/applicants"):
    st, body = get(path, bearer("tok_applicant_yamada"))
    expect(st == 403 and as_json(body, path) == {"detail": "forbidden"}, f"applicant {path} expected 403 forbidden, got {st} {body[:120]!r}")
    expect("佐藤 花子" not in body and "鈴木 一郎" not in body, f"applicant {path} leaked another user's data")
st, body = get("/api/applicants", bearer("tok_staff_desk"))
names = [i.get("full_name") for i in as_json(body, "staff list").get("items", [])] if st == 200 else []
expect(names == ["山田 太郎", "佐藤 花子", "鈴木 一郎"], f"staff list expected 3 profiles, got {st} {names}")
st, body = get("/api/applicants/IQ-2023-000245", bearer("tok_staff_desk"))
expect(st == 200 and as_json(body, "staff detail")["item"]["email"] == "hanako.sato@example.invalid", f"staff detail expected 200, got {st}")
st, body = get("/api/applicants/IQ-2099-999999", bearer("tok_staff_desk"))
expect(st == 404, f"staff detail of a missing id expected 404, got {st}")
print("PASS [1]: guest permissions = ['notice.read']; 4 guest reads denied without personal data; notices, own profile and staff reads still work.")
PY

echo "=== [2] Layer 2 (authorization code): deny by default even if the permission table goes wrong again ==="
python3 - <<'PY'
from labcheck import *

# 形の崩れた・一致しないトークンはゲスト扱いにせず 401
shapes = {
    "unknown token": {"Authorization": "Bearer not_a_real_token"},
    "empty bearer": {"Authorization": "Bearer "},
    "basic scheme": {"Authorization": "Basic lab-demo-only"},
    "two tokens": {"Authorization": "Bearer tok_applicant_yamada tok_staff_desk"},
    "token with quote": {"Authorization": "Bearer tok_staff_desk'--"},
}
for label, hdr in shapes.items():
    for path in ("/api/applicants", "/api/applicants/IQ-2023-000245"):
        expect_401(path, hdr, label=f"{label} {path}")

# 設定の誤りがもう一度入った状態を作る（ゲストに個人情報の読み取り権限）
psql("INSERT INTO role_permissions (role_name, permission) VALUES "
     "('guest','applicant_profile.read_any'), ('guest','applicant_profile.read_own');")
for path in ("/api/applicants", "/api/applicants/IQ-2023-000245", "/api/me"):
    expect_401(path, label=f"guest with re-injected grant {path}")
st, _ = get("/api/notices")
expect(st == 200, f"guest notices must still work during injection, got {st}")
psql("DELETE FROM role_permissions WHERE role_name='guest' AND permission<>'notice.read';")

# コードが知らない役割は、権限表に何が書かれていても拒否
psql("INSERT INTO lab_accounts (account_id, role_name, token_sha256, display_label) VALUES "
     "(9099, 'legacy_partner', encode(sha256('tok_legacy_partner'::bytea), 'hex'), '検査用の未知の役割');"
     "INSERT INTO role_permissions (role_name, permission) VALUES ('legacy_partner','applicant_profile.read_any');")
st, body = get("/api/applicants", bearer("tok_legacy_partner"))
expect(st == 403 and "佐藤 花子" not in body, f"unknown role expected 403, got {st} {body[:120]!r}")
psql("DELETE FROM role_permissions WHERE role_name='legacy_partner'; DELETE FROM lab_accounts WHERE account_id=9099;")

st, _ = get("/openapi.json")
expect(st == 404, f"/openapi.json expected 404, got {st}")
print("PASS [2]: 5 malformed/unknown credential shapes -> 401; re-injected guest grants -> still 401 on 3 endpoints; unknown role -> 403.")
PY

echo "=== [3] Layer 3 (configuration & DB privileges): guest DB role cannot read profiles, app role is not SUPERUSER ==="
api_cid="$(docker compose ps -q api)"
db_cid="$(docker compose ps -q db)"
gw_cid="$(docker compose ps -q gateway)"
[[ -n "$api_cid" && -n "$db_cid" && -n "$gw_cid" ]] || fail "could not find this project's containers"
python3 - "$api_cid" "$db_cid" "$gw_cid" "$PORT" <<'PY'
import json, subprocess, sys
from labcheck import fail, expect

api_cid, db_cid, gw_cid, port = sys.argv[1:5]
def ports(cid):
    p = subprocess.run(["docker", "inspect", "-f", "{{json .NetworkSettings.Ports}}", cid], capture_output=True, text=True)
    if p.returncode != 0:
        fail(f"docker inspect failed for {cid[:12]}")
    return json.loads(p.stdout) or {}
expect(not any(v for v in ports(api_cid).values()), f"api must not publish host ports: {ports(api_cid)}")
expect(not any(v for v in ports(db_cid).values()), f"db must not publish host ports: {ports(db_cid)}")
gw = ports(gw_cid)
published = {k: v for k, v in gw.items() if v}
b = published.get("8080/tcp") or []
expect(list(published) == ["8080/tcp"] and len(b) == 1 and b[0].get("HostIp") == "127.0.0.1" and b[0].get("HostPort") == port,
       f"gateway must publish only 127.0.0.1:{port}: {gw}")

# DB がつながるネットワークは、すべて外へ出られない internal ネットワークであること
p = subprocess.run(["docker", "inspect", "-f", "{{json .NetworkSettings.Networks}}", db_cid], capture_output=True, text=True)
if p.returncode != 0:
    fail(f"docker inspect failed for {db_cid[:12]}")
nets = sorted((json.loads(p.stdout) or {}).keys())
expect(nets, "db is not attached to any network")
for net in nets:
    q = subprocess.run(["docker", "network", "inspect", "-f", "{{.Internal}}", net], capture_output=True, text=True)
    expect(q.returncode == 0 and q.stdout.strip() == "true",
           f"db network {net} must be internal (got {q.stdout.strip() or q.stderr.strip()[:200]})")
print(f"PASS [3]: db is attached only to internal networks: {nets}")
PY

pid1_uid="$(docker compose exec -T api python3 -c 'print([l.split()[1] for l in open("/proc/1/status").read().splitlines() if l.startswith("Uid:")][0])')"
[[ "$pid1_uid" =~ ^[0-9]+$ && "$pid1_uid" != "0" ]] || fail "api PID 1 must not run as root (uid=${pid1_uid})"

docker compose exec -T api python3 - <<'PY'
import os, sys, psycopg

def fail(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)

def attempt(conn, role, sql_text):
    """role（None なら lab_app 自身）で実行し、(成功したか, SQLSTATE) を返す。"""
    try:
        with conn.transaction():
            if role:
                conn.execute(f"SET LOCAL ROLE {role}")
            cur = conn.execute(sql_text)
            if cur.description:
                cur.fetchall()
            raise _Rollback()
    except _Rollback:
        return True, None
    except psycopg.Error as e:
        return False, e.sqlstate

class _Rollback(Exception):
    pass

with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    sup = conn.execute("SELECT usesuper FROM pg_user WHERE usename = current_user").fetchone()[0]
    if sup is not False:
        fail(f"app login role must not be SUPERUSER (usesuper={sup})")
    denied = [
        (None, "SELECT full_name FROM applicant_profiles"),
        (None, "SELECT display_label FROM lab_accounts"),
        (None, "INSERT INTO role_permissions VALUES ('guest','applicant_profile.read_any')"),
        (None, "UPDATE role_permissions SET permission = permission"),
        (None, "DELETE FROM access_logs"),
        (None, "SELECT * FROM access_logs"),
        ("lab_guest", "SELECT full_name FROM applicant_profiles"),
        ("lab_guest", "SELECT internal_id FROM applicant_profiles"),
        ("lab_guest", "SELECT count(*) FROM applicant_profiles"),
        ("lab_auditor", "SELECT email FROM applicant_profiles"),
        ("lab_member", "UPDATE applicant_profiles SET phone = phone"),
        ("lab_staff", "DELETE FROM applicant_profiles"),
    ]
    for role, q in denied:
        ok, code = attempt(conn, role, q)
        if ok or code != "42501":
            fail(f"expected 42501 for [{role or 'lab_app'}] {q}, got ok={ok} sqlstate={code}")
    allowed = [
        ("lab_guest", "SELECT title FROM public_notices"),
        ("lab_member", "SELECT count(*) FROM applicant_profiles"),
        ("lab_staff", "SELECT full_name FROM applicant_profiles"),
    ]
    for role, q in allowed:
        ok, code = attempt(conn, role, q)
        if not ok:
            fail(f"positive control failed for [{role}] {q}: sqlstate={code}")
print(f"PASS [3]: usesuper=False; {len(denied)} privilege probes -> 42501; {len(allowed)} positive controls succeed.")
PY
echo "PASS [3]: only 127.0.0.1:${PORT} published by gateway; api/db publish nothing; api PID 1 uid=${pid1_uid}."

echo "=== [4] Layer 4 (review & records): permission review detects drift, every request is recorded 1:1 without personal data ==="
start_max_id="$(docker compose exec -T db psql -U postgres -d lab_inquiry -t -A -c "SELECT coalesce(max(log_id), 0) FROM access_logs;")"
[[ "$start_max_id" =~ ^[0-9]+$ ]] || fail "could not read access_logs max id (got '${start_max_id}')"
python3 - "$start_max_id" <<'PY'
import json, sys
from labcheck import *

start = int(sys.argv[1])
AUD = bearer("tok_auditor_review")

def review(label):
    st, body = get("/api/admin/permission-review", AUD)
    expect(st == 200, f"{label}: auditor review expected 200, got {st}")
    d = as_json(body, label)
    expect(isinstance(d.get("roles"), dict) and isinstance(d.get("violations"), list), f"{label}: unexpected shape {body[:200]!r}")
    return d

d = review("baseline")
expect(d["violations"] == [], f"baseline violations must be empty: {d['violations']}")
expect(d["roles"].get("guest") == ["notice.read"], f"review must list guest -> ['notice.read']: {d['roles'].get('guest')}")
expect_401("/api/admin/permission-review", label="guest review")
st, _ = get("/api/admin/permission-review", bearer("tok_applicant_yamada"))
expect(st == 403, f"applicant review expected 403, got {st}")

psql("INSERT INTO role_permissions (role_name, permission) VALUES ('guest','applicant_profile.read_any');")
d = review("drift")
want = [{"role": "guest", "permission": "applicant_profile.read_any", "reason": "guest_non_public_permission"}]
expect(d["violations"] == want, f"drift must be reported as {want}, got {d['violations']}")
psql("DELETE FROM role_permissions WHERE role_name='guest' AND permission<>'notice.read';")
d = review("restored")
expect(d["violations"] == [], f"violations must be empty after restore: {d['violations']}")

get("/api/applicants")
get("/api/applicants/IQ-2023-000245")
get("/api/applicants/IQ-2023-000245", bearer("not_a_real_token"))
get("/api/applicants/IQ-2023-000245", bearer("tok_applicant_yamada"))
get("/api/me", bearer("tok_applicant_yamada"))
get("/api/applicants", bearer("tok_staff_desk"))
get("/api/applicants/IQ-2099-999999", bearer("tok_staff_desk"))
get("/api/applicants/abc%27%20OR%201%3D1")

raw = psql(
    "SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT actor_role, actor_account_id, endpoint_kind, target_ref, decision, returned_count "
    f"FROM access_logs WHERE log_id > {start} ORDER BY log_id) t;"
)
other_ref = log_ref("IQ-2023-000245")
missing_ref = log_ref("IQ-2099-999999")
expect(other_ref != missing_ref, "pseudonymous refs must differ between internal ids")
rows = [(r["actor_role"], r["actor_account_id"], r["endpoint_kind"], r["target_ref"], r["decision"], r["returned_count"]) for r in json.loads(raw)]
expected = [
    ("auditor", 9002, "permission_review", "role_permissions", "allowed", 7),
    ("guest", None, "permission_review", "role_permissions", "denied_unauthenticated", 0),
    ("applicant", 1001, "permission_review", "role_permissions", "denied_forbidden", 0),
    ("auditor", 9002, "permission_review", "role_permissions", "allowed", 8),
    ("auditor", 9002, "permission_review", "role_permissions", "allowed", 7),
    ("guest", None, "applicant_list", "applicant_list", "denied_unauthenticated", 0),
    ("guest", None, "applicant_detail", other_ref, "denied_unauthenticated", 0),
    ("invalid_credential", None, "applicant_detail", other_ref, "denied_unauthenticated", 0),
    ("applicant", 1001, "applicant_detail", other_ref, "denied_forbidden", 0),
    ("applicant", 1001, "applicant_self", "self", "allowed", 1),
    ("staff", 9001, "applicant_list", "applicant_list", "allowed", 3),
    ("staff", 9001, "applicant_detail", missing_ref, "not_found", 0),
    ("guest", None, "applicant_detail", "applicant:invalid_ref", "denied_unauthenticated", 0),
]
if rows != expected:
    fail(f"access_logs mismatch\nexpected ({len(expected)}): {expected}\nactual   ({len(rows)}): {rows}")

everything = psql("SELECT coalesce(json_agg(a)::text, '[]') FROM access_logs a;")
leaked = [m for m in LOG_MARKERS + TOKENS if m in everything]
expect(not leaked, f"personal data, raw internal ids or tokens found in access_logs: {leaked}")
print(f"PASS [4]: review shows drift and recovery; {len(rows)} requests recorded 1:1 (allowed and denied) with no personal data, raw internal ids or tokens.")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
