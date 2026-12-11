"""
教材用の最小構成：外部接続口（VPN 装置相当）の認証と、院内の診療データ API を1つにまとめたデモアプリ。
架空データのみ。実在の製品・システムの実装を推定・再現したものではない。

main（脆弱構成）の問題点：
  - 旧版互換の診断用ルートがパスワードなしでセッションを発行する（更新されずに残った入口）
  - 二要素認証（TOTP）は登録されているのに検証していない。休眠アカウント・遠隔不可アカウントも通す
  - 遠隔セッションでも院内向けの一括出力（病院相当・併設ケア施設相当の全項目）に届く
  - 何も監査ログに残さない
"""
import base64
import hashlib
import hmac
import os
import secrets
import struct
import time
from typing import Optional

import psycopg
from fastapi import FastAPI, Header, HTTPException
from psycopg.rows import dict_row
from pydantic import BaseModel

DATABASE_URL = os.environ["DATABASE_URL"]
SERVICE_ID = "jusnity-remote-ehr-lab"
VARIANT = "vulnerable-main"

app = FastAPI(title="Remote Access Demo Gateway")


class LoginIn(BaseModel):
    username: str
    password: str
    otp: Optional[str] = None


class LegacySessionIn(BaseModel):
    username: str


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


def issue_session(conn, username: str, channel: str = "remote") -> str:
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
    if not token:
        return None
    return conn.execute(
        "SELECT s.username, s.channel, a.role FROM lab_sessions s "
        "JOIN lab_remote_accounts a ON a.username = s.username "
        "WHERE s.token_sha256 = %s AND s.expires_at > now()",
        (sha256_hex(token),),
    ).fetchone()


@app.get("/ready")
def ready():
    with get_conn() as conn:
        cnt = conn.execute("SELECT count(*) AS cnt FROM lab_patients").fetchone()["cnt"]
    return {"status": "ok", "service": SERVICE_ID, "variant": VARIANT, "patients_seeded": cnt}


@app.post("/remote/login")
def remote_login(body: LoginIn):
    with get_conn() as conn:
        acct = conn.execute(
            "SELECT username, password_hash FROM lab_remote_accounts WHERE username = %s",
            (body.username,),
        ).fetchone()
        if not acct or not verify_password(acct["password_hash"], body.password):
            raise HTTPException(status_code=401, detail="authentication_failed")
        # 問題：otp は受け取るだけで検証していない。account_status・allow_remote も見ていない
        token = issue_session(conn, acct["username"])
    return {"token": token, "username": acct["username"], "channel": "remote"}


@app.post("/remote/legacy/session")
def legacy_session(body: LegacySessionIn):
    # 問題：旧版互換の診断用ルート。更新時に廃止されないまま残り、パスワードなしでセッションを発行する
    with get_conn() as conn:
        acct = conn.execute(
            "SELECT username FROM lab_remote_accounts WHERE username = %s", (body.username,)
        ).fetchone()
        if not acct:
            raise HTTPException(status_code=404, detail="unknown_account")
        token = issue_session(conn, acct["username"])
    return {"token": token, "username": acct["username"], "channel": "remote", "mode": "legacy"}


@app.get("/remote/api/whoami")
def whoami(authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        sess = current_session(conn, authorization)
    if not sess:
        raise HTTPException(status_code=401, detail="authentication_required")
    return {"username": sess["username"], "role": sess["role"], "channel": sess["channel"]}


@app.get("/remote/api/schedule")
def my_schedule(authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        sess = current_session(conn, authorization)
        if not sess:
            raise HTTPException(status_code=401, detail="authentication_required")
        rows = conn.execute(
            "SELECT schedule_id, shift_date::text AS shift_date, note FROM lab_staff_schedule "
            "WHERE username = %s ORDER BY schedule_id",
            (sess["username"],),
        ).fetchall()
    return {"username": sess["username"], "items": rows}


@app.get("/internal/ehr/export")
def ehr_export(authorization: Optional[str] = Header(default=None)):
    # 問題：遠隔セッションかどうか・役割が何かを見ずに、全施設・全項目を一括で返す
    with get_conn() as conn:
        sess = current_session(conn, authorization)
        if not sess:
            raise HTTPException(status_code=401, detail="authentication_required")
        rows = conn.execute("SELECT * FROM lab_patients ORDER BY patient_id").fetchall()
    return {"count": len(rows), "items": rows}


@app.get("/internal/carehome/residents")
def carehome_residents(authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        sess = current_session(conn, authorization)
        if not sess:
            raise HTTPException(status_code=401, detail="authentication_required")
        rows = conn.execute(
            "SELECT * FROM lab_patients WHERE facility_code = 'facility_c' ORDER BY patient_id"
        ).fetchall()
    return {"count": len(rows), "items": rows}
