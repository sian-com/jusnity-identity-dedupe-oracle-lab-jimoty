"""
教材用の最小の地域掲示板 API（非公式・架空データ・修正前の main ブランチ）。

- 会員はログインしてトークン（Bearer）を得る。
- 本人確認の申請（POST /api/identity/applications）：一人一つのアカウントで使ってもらうため、
  同じ氏名・生年月日で本人確認を済ませた別のアカウントが無いかを確かめる。
- 新着通知のための検索条件の保存（/api/saved-searches）。

このブランチには、教材として意図的に残した欠陥がある（README の「4つの観点」を参照）。
"""
import hashlib
import os
import re
import secrets
import unicodedata
from datetime import date

import psycopg
from fastapi import FastAPI, Header, HTTPException, Query
from psycopg.rows import dict_row
from pydantic import BaseModel, ConfigDict, Field

SERVICE = "jusnity-identity-dedupe-lab"
DSN = os.environ["DATABASE_URL"]
LOGIN_ID_RE = re.compile(r"[a-z0-9_]{3,40}")

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


class LoginIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    login_id: str = Field(max_length=40)
    password: str = Field(max_length=200)


class RegisterIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    login_id: str = Field(max_length=40)
    password: str = Field(min_length=8, max_length=200)
    nickname: str = Field(min_length=1, max_length=40)


class IdentityApplicationIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    full_name: str = Field(min_length=1, max_length=60)
    birth_date: date


class SavedSearchIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    keyword: str = Field(min_length=1, max_length=200)
    prefecture: str | None = Field(default=None, max_length=10)
    category: str | None = Field(default=None, max_length=40)
    genre: str | None = Field(default=None, max_length=40)
    price_min: int | None = Field(default=None, ge=0, le=10_000_000)
    price_max: int | None = Field(default=None, ge=0, le=10_000_000)


def connect():
    return psycopg.connect(DSN, row_factory=dict_row)


def token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def bearer_token(authorization: str | None) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="authentication_required")
    token = authorization[7:].strip()
    if not token:
        raise HTTPException(status_code=401, detail="authentication_required")
    return token


def authenticate(conn, authorization: str | None) -> dict:
    digest = token_digest(bearer_token(authorization))
    user = conn.execute(
        "SELECT u.id, u.login_id, u.nickname, u.role FROM sessions s JOIN users u ON u.id = s.user_id "
        "WHERE s.token_sha256 = %s AND s.revoked_at IS NULL",
        (digest,),
    ).fetchone()
    if not user:
        raise HTTPException(status_code=401, detail="authentication_required")
    return user


def normalize_name(name: str) -> str:
    return re.sub(r"\s+", "", unicodedata.normalize("NFKC", name))


def identity_status(conn, user_id: int) -> str:
    row = conn.execute("SELECT status FROM identity_records WHERE user_id = %s", (user_id,)).fetchone()
    return row["status"] if row else "none"


def search_out(row: dict) -> dict:
    return {
        "id": row["id"],
        "owner_id": row["owner_id"],
        "keyword": row["keyword"],
        "prefecture": row["prefecture"],
        "category": row["category"],
        "genre": row["genre"],
        "price_min": row["price_min"],
        "price_max": row["price_max"],
    }


@app.get("/ready")
def ready():
    try:
        with connect() as conn:
            row = conn.execute("SELECT v FROM lab_meta WHERE k = 'seed'").fetchone()
    except psycopg.Error:
        return {"service": SERVICE, "seed": None}
    return {"service": SERVICE, "seed": row["v"] if row else None}


@app.post("/api/login")
def login(body: LoginIn):
    with connect() as conn:
        user = conn.execute(
            "SELECT id FROM users WHERE login_id = %s AND password_hash = crypt(%s, password_hash)",
            (body.login_id, body.password),
        ).fetchone()
        if not user:
            raise HTTPException(status_code=401, detail="invalid_credentials")
        token = "sess_" + secrets.token_hex(24)
        conn.execute("INSERT INTO sessions (token_sha256, user_id) VALUES (%s, %s)", (token_digest(token), user["id"]))
    return {"token": token}


@app.post("/api/logout")
def logout(authorization: str | None = Header(default=None)):
    with connect() as conn:
        authenticate(conn, authorization)
        conn.execute(
            "UPDATE sessions SET revoked_at = now() WHERE token_sha256 = %s",
            (token_digest(bearer_token(authorization)),),
        )
    return {"status": "logged_out"}


@app.post("/api/register", status_code=201)
def register(body: RegisterIn):
    if not LOGIN_ID_RE.fullmatch(body.login_id):
        raise HTTPException(status_code=400, detail="invalid_login_id")
    with connect() as conn:
        try:
            row = conn.execute(
                "INSERT INTO users (login_id, nickname, password_hash) VALUES (%s, %s, crypt(%s, gen_salt('bf', 6))) "
                "RETURNING id, login_id",
                (body.login_id, body.nickname, body.password),
            ).fetchone()
        except psycopg.errors.UniqueViolation:
            raise HTTPException(status_code=409, detail="login_id_taken") from None
    return {"id": row["id"], "login_id": row["login_id"]}


@app.get("/api/me")
def me(authorization: str | None = Header(default=None)):
    with connect() as conn:
        user = authenticate(conn, authorization)
        return {
            "id": user["id"],
            "login_id": user["login_id"],
            "nickname": user["nickname"],
            "identity_status": identity_status(conn, user["id"]),
        }


@app.post("/api/identity/applications")
def apply_identity(body: IdentityApplicationIn, authorization: str | None = Header(default=None)):
    """本人確認の申請。同じ氏名・生年月日で本人確認を済ませた別のアカウントが無いかを確かめる。"""
    name = normalize_name(body.full_name)
    with connect() as conn:
        user = authenticate(conn, authorization)
        dup = conn.execute(
            "SELECT u.id, u.nickname FROM identity_records r JOIN users u ON u.id = r.user_id "
            "WHERE r.full_name_norm = %s AND r.birth_date = %s AND r.status = 'verified' AND r.user_id <> %s "
            "ORDER BY u.id LIMIT 1",
            (name, body.birth_date, user["id"]),
        ).fetchone()
        if dup:
            # 欠陥：重複の判定の結果と、一致した別の会員のニックネームを、申請者にそのまま返す
            conn.execute(
                "INSERT INTO identity_applications (user_id, full_name_norm, birth_date, result, duplicate_of_user_id) "
                "VALUES (%s, %s, %s, 'duplicate', %s)",
                (user["id"], name, body.birth_date, dup["id"]),
            )
            conn.commit()
            raise HTTPException(
                status_code=409,
                detail={
                    "result": "duplicate",
                    "message": "同じ氏名・生年月日で本人確認済みのアカウントがあります",
                    "existing_nickname": dup["nickname"],
                },
            )
        conn.execute(
            "INSERT INTO identity_applications (user_id, full_name_norm, birth_date, result) VALUES (%s, %s, %s, 'verified')",
            (user["id"], name, body.birth_date),
        )
        conn.execute(
            "INSERT INTO identity_records (user_id, full_name_norm, birth_date, status) VALUES (%s, %s, %s, 'verified') "
            "ON CONFLICT (user_id) DO UPDATE SET full_name_norm = EXCLUDED.full_name_norm, "
            "birth_date = EXCLUDED.birth_date, status = 'verified', updated_at = now()",
            (user["id"], name, body.birth_date),
        )
    return {"result": "verified", "identity_status": "verified"}


def require_admin(conn, authorization: str | None) -> dict:
    user = authenticate(conn, authorization)
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="forbidden")
    return user


@app.get("/api/admin/identity-applications")
def list_applications(authorization: str | None = Header(default=None)):
    """運営の審査担当が見る申請の一覧（重複の疑いは duplicate_of_user_id で分かる）。"""
    with connect() as conn:
        require_admin(conn, authorization)
        rows = conn.execute(
            "SELECT id, user_id, result, duplicate_of_user_id FROM identity_applications ORDER BY id"
        ).fetchall()
    return {"applications": rows}


@app.post("/api/admin/identity-applications/{app_id}/approve")
def approve_application(app_id: int, authorization: str | None = Header(default=None)):
    """審査待ち（pending_review）の申請を承認し、申請者を本人確認済みにする。"""
    with connect() as conn:
        require_admin(conn, authorization)
        row = conn.execute(
            "SELECT id, user_id, full_name_norm, birth_date, result FROM identity_applications WHERE id = %s FOR UPDATE",
            (app_id,),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="not_found")
        if row["result"] != "pending_review":
            raise HTTPException(status_code=409, detail="not_pending")
        conn.execute("UPDATE identity_applications SET result = 'approved' WHERE id = %s", (app_id,))
        conn.execute(
            "INSERT INTO identity_records (user_id, full_name_norm, birth_date, status) VALUES (%s, %s, %s, 'verified') "
            "ON CONFLICT (user_id) DO UPDATE SET full_name_norm = EXCLUDED.full_name_norm, "
            "birth_date = EXCLUDED.birth_date, status = 'verified', updated_at = now()",
            (row["user_id"], row["full_name_norm"], row["birth_date"]),
        )
    return {"id": app_id, "result": "approved"}


@app.get("/api/saved-searches")
def list_saved_searches(
    user_id: int | None = Query(default=None),
    authorization: str | None = Header(default=None),
):
    """保存した検索条件の一覧。"""
    with connect() as conn:
        user = authenticate(conn, authorization)
        # 欠陥：要求の user_id をそのまま信じる（ログイン中の会員と同じかを確かめない）
        owner = user_id if user_id is not None else user["id"]
        rows = conn.execute("SELECT * FROM saved_searches WHERE owner_id = %s ORDER BY id", (owner,)).fetchall()
    return {"saved_searches": [search_out(r) for r in rows]}


@app.get("/api/saved-searches/{search_id}")
def get_saved_search(search_id: int, authorization: str | None = Header(default=None)):
    with connect() as conn:
        authenticate(conn, authorization)
        # 欠陥：保存した会員がログイン中の会員かを確かめない
        row = conn.execute("SELECT * FROM saved_searches WHERE id = %s", (search_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="not_found")
    return search_out(row)


@app.post("/api/saved-searches", status_code=201)
def create_saved_search(body: SavedSearchIn, authorization: str | None = Header(default=None)):
    if body.price_min is not None and body.price_max is not None and body.price_min > body.price_max:
        raise HTTPException(status_code=422, detail="invalid_price_range")
    with connect() as conn:
        user = authenticate(conn, authorization)
        # 欠陥：キーワード欄に入った連絡先（メールアドレス・電話番号）をそのまま保存する
        row = conn.execute(
            "INSERT INTO saved_searches (owner_id, keyword, prefecture, category, genre, price_min, price_max) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s) RETURNING *",
            (user["id"], body.keyword, body.prefecture, body.category, body.genre, body.price_min, body.price_max),
        ).fetchone()
    return search_out(row)
