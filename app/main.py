"""教材用の架空「照会申請ポータル」（solution：多層修正済みの構成）。

実在の組織・システムとは関係ありません。データはすべて架空です。
"""
import hashlib
import hmac
import os
import re
from datetime import date

import psycopg
from psycopg import sql
from psycopg.rows import dict_row
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

DATABASE_URL = os.environ["DATABASE_URL"]
# 層4：記録に内部管理用ID（個人情報の1項目）をそのまま残さないための鍵（教材用の固定値。本番では秘密情報として管理する）
LOG_REF_KEY = os.environ["ACCESS_LOG_REF_KEY"].encode("utf-8")
SERVICE_ID = "jusnity-inquiry-portal-lab"
VARIANT = "hardened-solution"

app = FastAPI(title="Lab Inquiry Portal", docs_url=None, redoc_url=None, openapi_url=None)

# アプリの役割 → 要求ごとに切り替える DB 側の役割
ROLE_TO_DB_ROLE = {
    "guest": "lab_guest",
    "applicant": "lab_member",
    "staff": "lab_staff",
    "auditor": "lab_auditor",
}
PROFILE_COLUMNS = "internal_id, full_name, birth_date, address, phone, email, registered_at"

# 未ログインの要求に許す権限（公開のお知らせの閲覧だけ）。表の中身に関係なく、これ以外は既定で拒否する
PUBLIC_PERMISSIONS = frozenset({"notice.read"})
BEARER_RE = re.compile(r"^bearer ([A-Za-z0-9_\-]{1,128})$", re.IGNORECASE)
INTERNAL_ID_RE = re.compile(r"^IQ-[0-9]{4}-[0-9]{6}$")
DECISION_BY_STATUS = {401: "denied_unauthenticated", 403: "denied_forbidden", 404: "not_found"}


class Denied(Exception):
    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status = status
        self.detail = detail


@app.exception_handler(Denied)
async def handle_denied(_request: Request, exc: Denied):
    return JSONResponse(status_code=exc.status, content={"detail": exc.detail})


@app.exception_handler(psycopg.Error)
async def handle_db_error(_request: Request, _exc: psycopg.Error):
    return JSONResponse(status_code=500, content={"detail": "internal_error"})


def connect() -> psycopg.Connection:
    return psycopg.connect(DATABASE_URL, row_factory=dict_row, autocommit=True)


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def query_as(conn: psycopg.Connection, db_role: str, query: str, params: tuple = ()) -> list[dict]:
    """DB 側の役割に切り替えてから読む（トランザクションの終わりで元に戻る）。"""
    with conn.transaction():
        conn.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier(db_role)))
        return conn.execute(query, params).fetchall()


def to_profile(row: dict) -> dict:
    out = {}
    for key in ("internal_id", "full_name", "birth_date", "address", "phone", "email", "registered_at"):
        value = row[key]
        out[key] = value.isoformat() if isinstance(value, date) else value
    return out


# === 認証・認可の判定 ここから ===
def resolve_principal(conn: psycopg.Connection, request: Request) -> dict:
    auth = request.headers.get("authorization")
    if auth is None:
        return {"account_id": None, "role": "guest", "authenticated": False}
    # 層2：形の崩れた・一致しないトークンをゲスト扱いにしない
    m = BEARER_RE.match(auth.strip())
    if not m:
        raise Denied(401, "authentication_required")
    row = conn.execute(
        "SELECT account_id, role_name FROM lab_accounts WHERE token_sha256 = %s",
        (sha256_hex(m.group(1)),),
    ).fetchone()
    if not row:
        raise Denied(401, "authentication_required")
    return {"account_id": row["account_id"], "role": row["role_name"], "authenticated": True}


def effective_permissions(conn: psycopg.Connection, principal: dict) -> set[str]:
    # 層2：コードが知らない役割には何も許さない（既定拒否）
    if principal["role"] not in ROLE_TO_DB_ROLE:
        return set()
    rows = conn.execute(
        "SELECT permission FROM role_permissions WHERE role_name = %s", (principal["role"],)
    ).fetchall()
    perms = {r["permission"] for r in rows}
    if not principal["authenticated"]:
        # 層2：権限表に誤りが入っても、未ログインには公開の権限しか効かせない
        perms &= PUBLIC_PERMISSIONS
    return perms


def authorize(conn: psycopg.Connection, principal: dict, permission: str) -> None:
    if permission not in PUBLIC_PERMISSIONS and not principal["authenticated"]:
        raise Denied(401, "authentication_required")
    if permission not in effective_permissions(conn, principal):
        raise Denied(403, "forbidden")


def precheck_profile(conn: psycopg.Connection, principal: dict) -> None:
    if not principal["authenticated"]:
        raise Denied(401, "authentication_required")
    perms = effective_permissions(conn, principal)
    if not perms & {"applicant_profile.read_any", "applicant_profile.read_own"}:
        raise Denied(403, "forbidden")


def authorize_profile(conn: psycopg.Connection, principal: dict, owner_account_id) -> None:
    if not principal["authenticated"]:
        raise Denied(401, "authentication_required")
    perms = effective_permissions(conn, principal)
    if "applicant_profile.read_any" in perms:
        return
    if "applicant_profile.read_own" in perms and owner_account_id is not None and owner_account_id == principal["account_id"]:
        return
    raise Denied(403, "forbidden")


def db_role_for(principal: dict) -> str:
    db_role = ROLE_TO_DB_ROLE.get(principal["role"])
    if db_role is None:
        raise Denied(403, "forbidden")
    return db_role
# === 認証・認可の判定 ここまで ===


@app.get("/ready")
def ready():
    with connect() as conn:
        rows = query_as(conn, "lab_guest", "SELECT count(*) AS n FROM public_notices")
    return {"service": SERVICE_ID, "variant": VARIANT, "notices_seeded": rows[0]["n"]}


@app.get("/api/notices")
def list_notices(request: Request):
    with connect() as conn:
        principal = resolve_principal(conn, request)
        authorize(conn, principal, "notice.read")
        rows = query_as(conn, db_role_for(principal), "SELECT notice_id, title, body FROM public_notices ORDER BY notice_id")
    return {"items": rows}


# === 層4：記録 ここから ===
def pseudonymous_ref(internal_id: str) -> str:
    """内部管理用IDを鍵付きハッシュ（HMAC-SHA256）の仮名に置き換える。

    記録だけを見てもIDは分からないが、鍵を持つ調査担当は同じIDから同じ値を計算して、
    どの登録者の情報が読まれた・拒否されたかを突き合わせられる。
    """
    return "applicant:" + hmac.new(LOG_REF_KEY, internal_id.encode("utf-8"), hashlib.sha256).hexdigest()[:32]


def write_access_log(conn: psycopg.Connection, principal, endpoint_kind: str, target_ref: str, decision: str, returned_count: int) -> None:
    """個人情報の値・トークンは入れず、誰が・何に・どう判定されたかだけを1要求1行で残す。"""
    conn.execute(
        "INSERT INTO access_logs (actor_role, actor_account_id, endpoint_kind, target_ref, decision, returned_count)"
        " VALUES (%s, %s, %s, %s, %s, %s)",
        (
            principal["role"] if principal else "invalid_credential",
            principal["account_id"] if principal else None,
            endpoint_kind, target_ref, decision, returned_count,
        ),
    )
# === 層4：記録 ここまで ===


def handle_logged(request: Request, endpoint_kind: str, target_ref: str, action):
    with connect() as conn:
        principal = None
        try:
            principal = resolve_principal(conn, request)
            body, count = action(conn, principal)
        except Denied as exc:
            write_access_log(conn, principal, endpoint_kind, target_ref, DECISION_BY_STATUS.get(exc.status, "denied_forbidden"), 0)
            raise
        write_access_log(conn, principal, endpoint_kind, target_ref, "allowed", count)
        return body


@app.get("/api/applicants")
def list_applicants(request: Request):
    def action(conn, principal):
        authorize(conn, principal, "applicant_profile.read_any")
        rows = query_as(conn, db_role_for(principal), f"SELECT {PROFILE_COLUMNS} FROM applicant_profiles ORDER BY internal_id")
        items = [to_profile(r) for r in rows]
        return {"count": len(items), "items": items}, len(items)

    return handle_logged(request, "applicant_list", "applicant_list", action)


@app.get("/api/applicants/{internal_id}")
def get_applicant(internal_id: str, request: Request):
    target_ref = pseudonymous_ref(internal_id) if INTERNAL_ID_RE.match(internal_id) else "applicant:invalid_ref"

    def action(conn, principal):
        precheck_profile(conn, principal)
        rows = query_as(
            conn, db_role_for(principal),
            f"SELECT account_id, {PROFILE_COLUMNS} FROM applicant_profiles WHERE internal_id = %s", (internal_id,),
        )
        authorize_profile(conn, principal, rows[0]["account_id"] if rows else None)
        if not rows:
            raise Denied(404, "not_found")
        return {"item": to_profile(rows[0])}, 1

    return handle_logged(request, "applicant_detail", target_ref, action)


@app.get("/api/me")
def get_me(request: Request):
    def action(conn, principal):
        authorize(conn, principal, "applicant_profile.read_own")
        rows = query_as(
            conn, db_role_for(principal),
            f"SELECT {PROFILE_COLUMNS} FROM applicant_profiles WHERE account_id = %s", (principal["account_id"],),
        )
        if not rows:
            raise Denied(404, "not_found")
        return {"item": to_profile(rows[0])}, 1

    return handle_logged(request, "applicant_self", "self", action)


# 層4：役割ごとの権限一覧を出し、ゲストに公開以外の権限・コードが知らない役割があれば違反として示す
@app.get("/api/admin/permission-review")
def permission_review(request: Request):
    def action(conn, principal):
        authorize(conn, principal, "permission_review.read")
        rows = conn.execute("SELECT role_name, permission FROM role_permissions ORDER BY role_name, permission").fetchall()
        roles: dict[str, list[str]] = {}
        for r in rows:
            roles.setdefault(r["role_name"], []).append(r["permission"])
        violations = []
        for role, perms in roles.items():
            for perm in perms:
                if role not in ROLE_TO_DB_ROLE:
                    violations.append({"role": role, "permission": perm, "reason": "unknown_role"})
                elif role == "guest" and perm not in PUBLIC_PERMISSIONS:
                    violations.append({"role": role, "permission": perm, "reason": "guest_non_public_permission"})
        body = {"roles": roles, "public_permissions": sorted(PUBLIC_PERMISSIONS), "violations": violations}
        return body, len(rows)

    return handle_logged(request, "permission_review", "role_permissions", action)
