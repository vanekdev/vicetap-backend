"""
Vice Tap — minimal backend (Этап 3 MVP)
Эндпоинты: GET /state, POST /tap, POST /buy
Валидация initData через HMAC-SHA256.
Rate-limit тапов — по времени, не по количеству запросов.
"""
import hmac
import hashlib
import json
import sqlite3
import time
from contextlib import contextmanager
from urllib.parse import parse_qsl
from typing import Optional
import os
from fastapi import FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

# ==== КОНФИГ ====
BOT_TOKEN = os.environ.get("BOT_TOKEN", "")
DB_PATH = "vicetap.db"

# Экономика
MAX_TAPS_PER_SEC = 8
TURBO_BASE_PRICE = 100
TURBO_GROWTH = 1.6
AUTO_TAP_PRICE = 200
AUTO_TAP_DURATION_SEC = 300
MAX_OFFLINE_SEC = 8 * 3600

app = FastAPI(title="Vice Tap API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "https://vanekdev.github.io",
        "http://localhost:8000",
        "http://127.0.0.1:8000",
    ],
    allow_methods=["*"],
    allow_headers=["*"],
)


# ==== БД ====
def init_db():
    with get_db() as db:
        db.executescript("""
        PRAGMA journal_mode=WAL;

        CREATE TABLE IF NOT EXISTS users (
            telegram_id   INTEGER PRIMARY KEY,
            username      TEXT,
            balance       INTEGER NOT NULL DEFAULT 0,
            turbo_level   INTEGER NOT NULL DEFAULT 0,
            auto_tap_end  INTEGER NOT NULL DEFAULT 0,
            last_tap_at   REAL    NOT NULL DEFAULT 0,
            last_seen     REAL    NOT NULL DEFAULT 0,
            active_skin   TEXT    NOT NULL DEFAULT 'base'
        );

        CREATE TABLE IF NOT EXISTS skins (
            telegram_id  INTEGER NOT NULL,
            skin_id      TEXT NOT NULL,
            purchased_at REAL NOT NULL,
            PRIMARY KEY (telegram_id, skin_id)
        );
        """)


@contextmanager
def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


# ==== ВАЛИДАЦИЯ initData ====
def validate_init_data(init_data: str) -> Optional[dict]:
    if not init_data:
        return None
    try:
        parsed = dict(parse_qsl(init_data, strict_parsing=True))
    except ValueError:
        return None

    received_hash = parsed.pop("hash", None)
    if not received_hash:
        return None

    data_check_string = "\n".join(f"{k}={v}" for k, v in sorted(parsed.items()))
    secret_key = hmac.new(b"WebAppData", BOT_TOKEN.encode(), hashlib.sha256).digest()
    calculated = hmac.new(secret_key, data_check_string.encode(), hashlib.sha256).hexdigest()

    if not hmac.compare_digest(calculated, received_hash):
        return None

    try:
        auth_date = int(parsed.get("auth_date", "0"))
    except ValueError:
        return None
    if time.time() - auth_date > 3600:
        return None

    return parsed


def get_user_id(init_data: str) -> int:
    data = validate_init_data(init_data)
    if not data:
        raise HTTPException(status_code=401, detail="Invalid initData")
    try:
        user = json.loads(data["user"])
        return int(user["id"])
    except (KeyError, ValueError, json.JSONDecodeError):
        raise HTTPException(status_code=401, detail="Invalid user payload")


# ==== ЭКОНОМИКА ====
def turbo_price(level: int) -> int:
    return int(TURBO_BASE_PRICE * (TURBO_GROWTH ** level))


def per_tap(user_row) -> int:
    return 1 + user_row["turbo_level"]


def apply_offline_income(db, user_row) -> None:
    now = time.time()
    last = user_row["last_seen"] or now
    auto_end = user_row["auto_tap_end"] or 0

    if auto_end <= last:
        return

    active_until = min(now, auto_end)
    elapsed = max(0, active_until - last)
    elapsed = min(elapsed, MAX_OFFLINE_SEC)

    if elapsed > 0:
        earned = int(elapsed * per_tap(user_row))
        db.execute(
            "UPDATE users SET balance = balance + ?, last_seen = ? WHERE telegram_id = ?",
            (earned, now, user_row["telegram_id"]),
        )
    else:
        db.execute(
            "UPDATE users SET last_seen = ? WHERE telegram_id = ?",
            (now, user_row["telegram_id"]),
        )


# ==== МОДЕЛИ ====
class TapRequest(BaseModel):
    taps: int = 1


class BuyRequest(BaseModel):
    item: str
    skin: Optional[str] = None


# ==== ХЕЛПЕРЫ ====
def fetch_user(db, telegram_id: int):
    return db.execute("SELECT * FROM users WHERE telegram_id = ?", (telegram_id,)).fetchone()


def ensure_user(db, telegram_id: int, username: str = ""):
    now = time.time()
    row = fetch_user(db, telegram_id)
    if row is None:
        db.execute(
            "INSERT INTO users (telegram_id, username, last_seen) VALUES (?, ?, ?)",
            (telegram_id, username, now),
        )
        row = fetch_user(db, telegram_id)
    return row


def state_payload(db, user_row) -> dict:
    skins = db.execute(
        "SELECT skin_id FROM skins WHERE telegram_id = ?", (user_row["telegram_id"],)
    ).fetchall()
    owned = [s["skin_id"] for s in skins] or ["base"]

    return {
        "balance": user_row["balance"],
        "perTap": per_tap(user_row),
        "turboLevel": user_row["turbo_level"],
        "turboPrice": turbo_price(user_row["turbo_level"]),
        "autoTapEnd": user_row["auto_tap_end"],
        "activeSkin": user_row["active_skin"],
        "ownedSkins": owned,
    }


# ==== ЭНДПОИНТЫ ====
@app.on_event("startup")
def on_startup():
    init_db()


@app.get("/state")
def get_state(x_init_data: str = Header(...)):
    telegram_id = get_user_id(x_init_data)
    with get_db() as db:
        user = ensure_user(db, telegram_id)
        apply_offline_income(db, user)
        user = fetch_user(db, telegram_id)
        return state_payload(db, user)


@app.post("/tap")
def post_tap(req: TapRequest, x_init_data: str = Header(...)):
    telegram_id = get_user_id(x_init_data)
    now = time.time()

    with get_db() as db:
        user = ensure_user(db, telegram_id)
        apply_offline_income(db, user)
        user = fetch_user(db, telegram_id)

        last = user["last_tap_at"] or (now - 1)
        allowed = int((now - last) * MAX_TAPS_PER_SEC) + 1
        granted = min(max(1, req.taps), max(1, allowed))

        earned = granted * per_tap(user)
        db.execute(
            "UPDATE users SET balance = balance + ?, last_tap_at = ?, last_seen = ? WHERE telegram_id = ?",
            (earned, now, now, telegram_id),
        )
        user = fetch_user(db, telegram_id)
        return {"granted": granted, **state_payload(db, user)}


@app.post("/buy")
def post_buy(req: BuyRequest, x_init_data: str = Header(...)):
    telegram_id = get_user_id(x_init_data)
    now = time.time()

    with get_db() as db:
        user = ensure_user(db, telegram_id)
        apply_offline_income(db, user)
        user = fetch_user(db, telegram_id)

        if req.item == "turbo":
            price = turbo_price(user["turbo_level"])
            if user["balance"] < price:
                raise HTTPException(status_code=400, detail="Not enough money")
            db.execute(
                "UPDATE users SET balance = balance - ?, turbo_level = turbo_level + 1 WHERE telegram_id = ?",
                (price, telegram_id),
            )
        elif req.item == "auto":
            price = AUTO_TAP_PRICE
            if user["balance"] < price:
                raise HTTPException(status_code=400, detail="Not enough money")
            end = max(now, user["auto_tap_end"] or 0) + AUTO_TAP_DURATION_SEC
            db.execute(
                "UPDATE users SET balance = balance - ?, auto_tap_end = ? WHERE telegram_id = ?",
                (price, end, telegram_id),
            )
        else:
            raise HTTPException(status_code=400, detail="Unknown item")

        user = fetch_user(db, telegram_id)
        return state_payload(db, user)


@app.get("/health")
def health():
    return {"ok": True}