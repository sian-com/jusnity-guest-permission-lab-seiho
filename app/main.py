"""教材用の架空「照会申請ポータル」（main：脆弱性のある構成）。

実在の組織・システムとは関係ありません。データはすべて架空です。
"""
import hashlib
import os
from datetime import date

import psycopg
from psycopg import sql
from psycopg.rows import dict_row
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

DATABASE_URL = os.environ["DATABASE_URL"]
SERVICE_ID = "jusnity-inquiry-portal-lab"
VARIANT = "vulnerable-main"

app = FastAPI(title="Lab Inquiry Portal")

# アプリの役割 → 要求ごとに切り替える DB 側の役割
ROLE_TO_DB_ROLE = {
    "guest": "lab_guest",
    "applicant": "lab_member",
    "staff": "lab_staff",
    "auditor": "lab_auditor",
}
PROFILE_COLUMNS = "internal_id, full_name, birth_date, address, phone, email, registered_at"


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
    auth = request.headers.get("authorization", "")
    if auth.startswith("Bearer "):
        row = conn.execute(
            "SELECT account_id, role_name FROM lab_accounts WHERE token_sha256 = %s",
            (sha256_hex(auth[7:].strip()),),
        ).fetchone()
        if row:
            return {"account_id": row["account_id"], "role": row["role_name"], "authenticated": True}
    # トークンが無い・一致しない要求はゲスト（ログインしていない利用者）として扱う
    return {"account_id": None, "role": "guest", "authenticated": False}


def effective_permissions(conn: psycopg.Connection, principal: dict) -> set[str]:
    rows = conn.execute(
        "SELECT permission FROM role_permissions WHERE role_name = %s", (principal["role"],)
    ).fetchall()
    return {r["permission"] for r in rows}


def authorize(conn: psycopg.Connection, principal: dict, permission: str) -> None:
    if permission not in effective_permissions(conn, principal):
        raise Denied(403, "forbidden")


def precheck_profile(conn: psycopg.Connection, principal: dict) -> None:
    perms = effective_permissions(conn, principal)
    if not perms & {"applicant_profile.read_any", "applicant_profile.read_own"}:
        raise Denied(403, "forbidden")


def authorize_profile(conn: psycopg.Connection, principal: dict, owner_account_id) -> None:
    perms = effective_permissions(conn, principal)
    if "applicant_profile.read_any" in perms:
        return
    if "applicant_profile.read_own" in perms and owner_account_id is not None and owner_account_id == principal["account_id"]:
        return
    raise Denied(403, "forbidden")


def db_role_for(principal: dict) -> str:
    return ROLE_TO_DB_ROLE.get(principal["role"], "lab_guest")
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


@app.get("/api/applicants")
def list_applicants(request: Request):
    with connect() as conn:
        principal = resolve_principal(conn, request)
        authorize(conn, principal, "applicant_profile.read_any")
        rows = query_as(conn, db_role_for(principal), f"SELECT {PROFILE_COLUMNS} FROM applicant_profiles ORDER BY internal_id")
    items = [to_profile(r) for r in rows]
    return {"count": len(items), "items": items}


@app.get("/api/applicants/{internal_id}")
def get_applicant(internal_id: str, request: Request):
    with connect() as conn:
        principal = resolve_principal(conn, request)
        precheck_profile(conn, principal)
        rows = query_as(
            conn, db_role_for(principal),
            f"SELECT account_id, {PROFILE_COLUMNS} FROM applicant_profiles WHERE internal_id = %s", (internal_id,),
        )
        authorize_profile(conn, principal, rows[0]["account_id"] if rows else None)
    if not rows:
        raise Denied(404, "not_found")
    return {"item": to_profile(rows[0])}


@app.get("/api/me")
def get_me(request: Request):
    with connect() as conn:
        principal = resolve_principal(conn, request)
        authorize(conn, principal, "applicant_profile.read_own")
        rows = query_as(
            conn, db_role_for(principal),
            f"SELECT {PROFILE_COLUMNS} FROM applicant_profiles WHERE account_id = %s", (principal["account_id"],),
        )
    if not rows:
        raise Denied(404, "not_found")
    return {"item": to_profile(rows[0])}
