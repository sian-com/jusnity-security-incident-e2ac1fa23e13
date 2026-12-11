"""
教材用の最小構成：外部接続口（VPN 装置相当）の認証と、院内の診療データ API を1つにまとめたデモアプリ。
架空データのみ。実在の製品・システムの実装を推定・再現したものではない。

solution（多層修正）：
  1. 入口認証：旧版互換ルートを廃止。TOTP を必ず検証し、休眠・遠隔不可アカウントを拒否。失敗応答は一律
  2. 到達範囲：院内向け経路は onsite 経路の ehr_admin だけ。遠隔セッションは /remote/api/* のみ
  3. DB権限：接続ロールは最小権限（db/init.sql）、コンテナは非 root（Dockerfile）
  4. 監査記録：ログイン成功・失敗、院内向け経路の拒否・許可を追記のみの監査ログへ（秘密情報・個人情報は含めない）
"""
import base64
import hashlib
import hmac
import logging
import os
import secrets
import socket
import struct
import time
from typing import Optional

import psycopg
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from psycopg.rows import dict_row
from pydantic import BaseModel, Field

DATABASE_URL = os.environ["DATABASE_URL"]
SERVICE_ID = "jusnity-remote-ehr-lab"
VARIANT = "hardened-solution"
TOTP_WINDOW = 1  # 前後1ステップ（30秒）まで許容

logger = logging.getLogger("ehr_app")
app = FastAPI(title="Remote Access Demo Gateway", docs_url=None, redoc_url=None, openapi_url=None)

# 検証用のダミー（存在しないアカウントでも同じ計算量にして応答時間差を減らす）
_DUMMY_HASH = "pbkdf2_sha256$100000$00$" + "0" * 64


class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)
    otp: Optional[str] = Field(default=None, max_length=12)


@app.exception_handler(psycopg.Error)
async def handle_db_error(_request: Request, exc: psycopg.Error):
    logger.error("database error: sqlstate=%s", getattr(exc, "sqlstate", "unknown"))
    return JSONResponse(status_code=500, content={"detail": "internal_server_error"})


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def verify_password(stored: str, password: str) -> bool:
    try:
        _algo, iters, salt_hex, hash_hex = stored.split("$")
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(iters))
    except ValueError:
        return False
    return hmac.compare_digest(dk.hex(), hash_hex)


def totp_code(secret_b32: str, for_time: float, step: int = 30, digits: int = 6) -> str:
    key = base64.b32decode(secret_b32.upper() + "=" * (-len(secret_b32) % 8))
    counter = int(for_time // step)
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return f"{code:0{digits}d}"


def verify_totp(secret_b32: Optional[str], otp: Optional[str]) -> bool:
    if not secret_b32 or not otp or not otp.isdigit() or len(otp) != 6:
        return False
    now = time.time()
    ok = False
    for drift in range(-TOTP_WINDOW, TOTP_WINDOW + 1):
        ok |= hmac.compare_digest(totp_code(secret_b32, now + drift * 30), otp)
    return ok


def _edge_ips() -> set[str]:
    try:
        return {info[4][0] for info in socket.getaddrinfo("edge", None, socket.AF_UNSPEC, socket.SOCK_STREAM)}
    except OSError:
        return set()


def source_addr(request: Request) -> str:
    peer = request.client.host if request.client else ""
    if peer and peer not in ("127.0.0.1", "::1") and peer in _edge_ips():
        hdr = request.headers.get("x-real-ip")
        if hdr:
            return hdr[:64]
    return peer[:64]


def record_audit(conn, actor: Optional[str], event_kind: str, target_ref: str, decision: str, request: Request) -> None:
    # パスワード・ワンタイムコード・トークン・患者の個人情報は渡さない（呼び出し側の約束）
    conn.execute(
        "INSERT INTO access_audit_logs (actor_username, event_kind, target_ref, decision, source_addr) "
        "VALUES (%s, %s, %s, %s, %s)",
        (actor[:64] if actor else None, event_kind, target_ref[:160], decision, source_addr(request)),
    )
    conn.commit()


def issue_session(conn, username: str, channel: str) -> str:
    token = secrets.token_urlsafe(32)
    conn.execute(
        "INSERT INTO lab_sessions (token_sha256, username, channel, expires_at) "
        "VALUES (%s, %s, %s, now() + interval '30 minutes')",
        (sha256_hex(token), username, channel),
    )
    conn.commit()
    return token


def current_session(conn, authorization: Optional[str]) -> Optional[dict]:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization.removeprefix("Bearer ").strip()
    if not token or len(token) > 256:
        return None
    return conn.execute(
        "SELECT s.username, s.channel, a.role FROM lab_sessions s "
        "JOIN lab_remote_accounts a ON a.username = s.username "
        "WHERE s.token_sha256 = %s AND s.expires_at > now() "
        "AND a.account_status = 'active' AND (s.channel <> 'remote' OR a.allow_remote)",
        (sha256_hex(token),),
    ).fetchone()


def auth_failed() -> HTTPException:
    return HTTPException(status_code=401, detail="authentication_failed")


@app.get("/ready")
def ready():
    with get_conn() as conn:
        cnt = conn.execute("SELECT count(*) AS cnt FROM lab_patients").fetchone()["cnt"]
    return {"status": "ok", "service": SERVICE_ID, "variant": VARIANT, "patients_seeded": cnt}


@app.post("/remote/login")
def remote_login(body: LoginIn, request: Request):
    with get_conn() as conn:
        acct = conn.execute(
            "SELECT username, password_hash, totp_secret_b32, mfa_enrolled, account_status, allow_remote "
            "FROM lab_remote_accounts WHERE username = %s",
            (body.username,),
        ).fetchone()
        if not acct:
            verify_password(_DUMMY_HASH, body.password)
            record_audit(conn, None, "remote_login", "remote_login", "denied_bad_credentials", request)
            raise auth_failed()
        user = acct["username"]
        if not verify_password(acct["password_hash"], body.password):
            record_audit(conn, user, "remote_login", "remote_login", "denied_bad_credentials", request)
            raise auth_failed()
        if acct["account_status"] != "active":
            record_audit(conn, user, "remote_login", "remote_login", "denied_account_disabled", request)
            raise auth_failed()
        if not acct["allow_remote"]:
            record_audit(conn, user, "remote_login", "remote_login", "denied_remote_not_allowed", request)
            raise auth_failed()
        if not acct["mfa_enrolled"] or not verify_totp(acct["totp_secret_b32"], body.otp):
            record_audit(conn, user, "remote_login", "remote_login", "denied_mfa", request)
            raise auth_failed()
        token = issue_session(conn, user, "remote")
        record_audit(conn, user, "remote_login", "remote_login", "success", request)
    return {"token": token, "username": user, "channel": "remote"}


# 旧版互換の診断用ルート /remote/legacy/session は廃止した（ルート自体を持たない）


def require_remote_session(conn, authorization: Optional[str], target: str, request: Request) -> dict:
    sess = current_session(conn, authorization)
    if not sess:
        record_audit(conn, None, "remote_api", target, "denied_unauthenticated", request)
        raise HTTPException(status_code=401, detail="authentication_required")
    return sess


@app.get("/remote/api/whoami")
def whoami(request: Request, authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        sess = require_remote_session(conn, authorization, "whoami", request)
        record_audit(conn, sess["username"], "remote_api", "whoami", "allowed", request)
    return {"username": sess["username"], "role": sess["role"], "channel": sess["channel"]}


@app.get("/remote/api/schedule")
def my_schedule(request: Request, authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        sess = require_remote_session(conn, authorization, "schedule", request)
        rows = conn.execute(
            "SELECT schedule_id, shift_date::text AS shift_date, note FROM lab_staff_schedule "
            "WHERE username = %s ORDER BY schedule_id",
            (sess["username"],),
        ).fetchall()
        record_audit(conn, sess["username"], "remote_api", "schedule", "allowed", request)
    return {"username": sess["username"], "items": rows}


def require_onsite_admin(conn, authorization: Optional[str], target: str, request: Request) -> dict:
    sess = current_session(conn, authorization)
    if not sess:
        record_audit(conn, None, "internal_access", target, "denied_unauthenticated", request)
        raise HTTPException(status_code=401, detail="authentication_required")
    # 院内向けの経路は「院内端末（onsite）から入った ehr_admin」だけ。遠隔セッションは役割に関係なく拒否
    if sess["channel"] != "onsite" or sess["role"] != "ehr_admin":
        record_audit(conn, sess["username"], "internal_access", target, "denied_scope", request)
        raise HTTPException(status_code=403, detail="forbidden_scope")
    return sess


@app.get("/internal/ehr/export")
def ehr_export(request: Request, authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        sess = require_onsite_admin(conn, authorization, "ehr_export", request)
        rows = conn.execute(
            "SELECT patient_id, facility_code, full_name, address, diagnosis, phone, mobile, email "
            "FROM lab_patients ORDER BY patient_id LIMIT 100"
        ).fetchall()
        record_audit(conn, sess["username"], "internal_access", "ehr_export", "allowed", request)
    return {"count": len(rows), "items": rows}


@app.get("/internal/carehome/residents")
def carehome_residents(request: Request, authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        sess = require_onsite_admin(conn, authorization, "carehome_residents", request)
        rows = conn.execute(
            "SELECT patient_id, facility_code, full_name, address, diagnosis, phone, mobile, email "
            "FROM lab_patients WHERE facility_code = 'facility_c' ORDER BY patient_id LIMIT 100"
        ).fetchall()
        record_audit(conn, sess["username"], "internal_access", "carehome_residents", "allowed", request)
    return {"count": len(rows), "items": rows}
