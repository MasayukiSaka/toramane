import io
import os
import re
import hmac
import json
import math
import time
import uuid
import base64
import hashlib
import sqlite3
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import List, Dict, Any

from fastapi import FastAPI, UploadFile, File, Form, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse
from google import genai
from google.genai import types

try:
    import stripe  # type: ignore
    HAS_STRIPE = True
except ImportError:
    stripe = None  # type: ignore
    HAS_STRIPE = False

try:
    from PIL import Image  # type: ignore
    HAS_PIL = True
except ImportError:
    Image = None  # type: ignore
    HAS_PIL = False

app = FastAPI(title="トラブルマネジメント（トラマネ）")

API_KEY = os.environ.get("GEMINI_API_KEY")
client = genai.Client(api_key=API_KEY) if API_KEY else None

# =========================
# 基本設定・定数
# =========================
JST = timezone(timedelta(hours=9))
BASE_DIR = Path(__file__).resolve().parent
DB_PATH = os.environ.get("DB_PATH", str(BASE_DIR / "usage_data.db"))
SOURCE_ICON_ENV = os.environ.get("SOURCE_ICON", "")
ICON_DIR = BASE_DIR / "static" / "icons"

EMBEDDED_ICON_B64 = os.environ.get("EMBEDDED_ICON_B64", "").strip()

MODEL_NAME = os.environ.get("GEMINI_MODEL", "gemini-3.5-flash-lite")
FALLBACK_MODELS = [
    m.strip()
    for m in os.environ.get(
        "GEMINI_FALLBACK_MODELS",
        "gemini-2.5-flash,gemini-2.5-flash-lite",
    ).split(",")
    if m.strip()
]
SUPPORT_EMAIL = os.environ.get("SUPPORT_EMAIL", "securitysupport53@gmail.com")

# 特商法表記用（画面上は原則「請求時開示」を維持。内部控え：TEL 070-4456-8995 / 住所 神奈川県横浜市鶴見区東寺尾2-22-18）
OPERATOR_NAME = os.environ.get("OPERATOR_NAME", "トラブルマネジメント運営事務局（請求があった場合、遅滞なく開示いたします）")
OPERATOR_ADDRESS = os.environ.get("OPERATOR_ADDRESS", "請求があった場合、遅滞なく開示いたします")
OPERATOR_TEL = os.environ.get("OPERATOR_TEL", "請求があった場合、遅滞なく開示いたします（お問い合わせはメールにて承ります）")

APP_NAME_FULL = "トラブルマネジメント"
APP_NAME_SHORT = "トラマネ"
ICON_VERSION = os.environ.get("ICON_VERSION", "20261229-1")

def _env_clean(name: str) -> str:
    return (os.environ.get(name) or "").strip().strip('"').strip("'")

# Stripe 設定（リクエスト時にも再取得できるよう関数化）
STRIPE_SECRET_KEY = _env_clean("STRIPE_SECRET_KEY")
STRIPE_WEBHOOK_SECRET = _env_clean("STRIPE_WEBHOOK_SECRET")
STRIPE_PRICE_TRIAL = _env_clean("STRIPE_PRICE_TRIAL")
STRIPE_PRICE_PRO = _env_clean("STRIPE_PRICE_PRO")
STRIPE_PRICE_FAMILY = _env_clean("STRIPE_PRICE_FAMILY")
STRIPE_PRICE_ADDON = _env_clean("STRIPE_PRICE_ADDON")
APP_BASE_URL = _env_clean("APP_BASE_URL").rstrip("/")


def get_stripe_secret_key() -> str:
    key = _env_clean("STRIPE_SECRET_KEY") or STRIPE_SECRET_KEY
    if HAS_STRIPE and key:
        stripe.api_key = key
    return key


def get_stripe_webhook_secret() -> str:
    return _env_clean("STRIPE_WEBHOOK_SECRET") or STRIPE_WEBHOOK_SECRET


def get_app_base_url() -> str:
    return (_env_clean("APP_BASE_URL") or APP_BASE_URL).rstrip("/")


if HAS_STRIPE and STRIPE_SECRET_KEY:
    stripe.api_key = STRIPE_SECRET_KEY

FREE_DAILY_LIMIT = 2
FREE_TEXT_LIMIT = 300
FREE_MAX_IMAGES = 1
PAID_MAX_IMAGES = 10
AD_WAIT_SECONDS = 20

# プラン別料金・月間クレジット上限・単価・追加パック設定
FAMILY_MONTHLY_PRICE_YEN = 2500
PAID_MONTHLY_BASE_CREDITS = 300
TRIAL_MONTHLY_CREDITS = 150
FAMILY_MEMBER_BASE_CREDITS = 200

ADDON_PACK_CREDITS = 100
ADDON_PACK_PRICE_YEN = 300

CREDIT_COST_TEXT = 1
CREDIT_COST_IMAGE = 5
AUDIO_BASE_WINDOW_SECONDS = 30 * 60

MAX_IMAGE_BYTES = 10 * 1024 * 1024
MAX_AUDIO_BYTES = 300 * 1024 * 1024
MAX_AUDIO_SECONDS = 30 * 60
MAX_TOTAL_UPLOAD_BYTES = 350 * 1024 * 1024

# テスト期間中はデフォルト true（公開時に環境変数 TEST_MODE=false へ変更可）
TEST_MODE = os.environ.get("TEST_MODE", "true").lower() == "true"
COOKIE_SECURE = os.environ.get("COOKIE_SECURE", "false").lower() == "true"

# 管理者テストモード認証（ステップ1確定：Cookie有効期限は7日）
ADMIN_KEY = os.environ.get("ADMIN_KEY", "").strip()
ADMIN_COOKIE_NAME = "risk_admin_session"
ADMIN_COOKIE_MAX_AGE = 60 * 60 * 24 * 7
ADMIN_SECRET = os.environ.get("ADMIN_SECRET", "") or (
    hashlib.sha256((ADMIN_KEY + "|toramane-admin").encode("utf-8")).hexdigest() if ADMIN_KEY else ""
)


def now_jst() -> datetime:
    return datetime.now(JST)


def today_jst() -> str:
    return now_jst().strftime("%Y-%m-%d")


def month_jst() -> str:
    return now_jst().strftime("%Y-%m")


def _sign_admin_token(uid: str) -> str:
    sig = hmac.new(ADMIN_SECRET.encode("utf-8"), uid.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{uid}.{sig}"


def verify_admin_request(request: Request) -> bool:
    if not ADMIN_KEY or not ADMIN_SECRET:
        return False
    token = request.cookies.get(ADMIN_COOKIE_NAME, "")
    if "." not in token:
        return False
    uid, sig = token.rsplit(".", 1)
    expected = hmac.new(ADMIN_SECRET.encode("utf-8"), uid.encode("utf-8"), hashlib.sha256).hexdigest()
    return hmac.compare_digest(sig, expected)


def is_test_allowed(request: Request) -> bool:
    return TEST_MODE or verify_admin_request(request)


def is_stripe_enabled() -> bool:
    return bool(HAS_STRIPE and get_stripe_secret_key())


def resolve_base_url(request: Request) -> str:
    base = get_app_base_url()
    if base:
        return base
    proto = request.headers.get("x-forwarded-proto") or request.url.scheme or "https"
    host = request.headers.get("x-forwarded-host") or request.headers.get("host") or "127.0.0.1:8000"
    return f"{proto}://{host}".rstrip("/")


def extract_response_text(response: Any) -> str:
    txt = getattr(response, "text", None)
    if txt:
        return txt.strip()
    parts = []
    for cand in getattr(response, "candidates", None) or []:
        content = getattr(cand, "content", None)
        for p in getattr(content, "parts", None) or []:
            t = getattr(p, "text", None)
            if t:
                parts.append(t)
    return "\n".join(parts).strip()


def generate_with_fallback(contents: List[Any], system_instruction: str):
    candidates = []
    for m in [MODEL_NAME] + FALLBACK_MODELS:
        if m and m not in candidates:
            candidates.append(m)

    last_err = None
    for model_id in candidates:
        for attempt in range(2):
            try:
                resp = client.models.generate_content(
                    model=model_id,
                    contents=contents,
                    config=types.GenerateContentConfig(system_instruction=system_instruction),
                )
                text = extract_response_text(resp)
                if text:
                    return text, model_id, None
                last_err = RuntimeError("empty response")
            except Exception as e:
                last_err = e
                time.sleep(min(1.5, 0.4 * (attempt + 1)))
    return "", candidates[-1] if candidates else MODEL_NAME, last_err


# =========================
# アイコン読み込み
# =========================
FALLBACK_SVG_ICON = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512">'
    '<rect width="512" height="512" rx="96" fill="#c2410c"/>'
    '<rect x="24" y="24" width="464" height="464" rx="76" fill="#ea580c"/>'
    '<text x="256" y="225" text-anchor="middle" fill="#ffffff" '
    'font-family="sans-serif" font-size="136" font-weight="900">トラ</text>'
    '<text x="256" y="385" text-anchor="middle" fill="#fff7ed" '
    'font-family="sans-serif" font-size="136" font-weight="900">マネ</text>'
    '</svg>'
).encode("utf-8")


def find_source_icon() -> Path | None:
    candidates: List[Path] = []
    if SOURCE_ICON_ENV:
        candidates.append(Path(SOURCE_ICON_ENV))

    names = (
        "image_872afc.jpg.jpeg",
        "image_872afc.jpg",
        "image_872afc.jpeg",
        "image_872afc.png",
        "image_872afc.webp",
        "icon.png",
        "icon.jpg",
        "icon.jpeg",
        "icon.webp",
    )
    for name in names:
        candidates.append(BASE_DIR / name)

    seen = set()
    for p in candidates:
        try:
            rp = p.resolve()
        except Exception:
            rp = p
        if rp in seen:
            continue
        seen.add(rp)
        try:
            if p.exists() and p.is_file() and p.stat().st_size > 100:
                return p
        except Exception:
            continue
    return None


def _resize_png_bytes(img: Any, size: tuple[int, int]) -> bytes:
    buf = io.BytesIO()
    img.resize(size, Image.Resampling.LANCZOS).save(buf, format="PNG", optimize=True)
    return buf.getvalue()


def _load_raw_icon_bytes() -> tuple[bytes | None, str]:
    src = find_source_icon()
    if src is not None:
        try:
            data = src.read_bytes()
            if len(data) > 100:
                suffix = src.suffix.lower()
                if suffix == ".png":
                    mime = "image/png"
                elif suffix == ".webp":
                    mime = "image/webp"
                else:
                    mime = "image/jpeg"
                return data, mime
        except Exception:
            pass

    if EMBEDDED_ICON_B64:
        try:
            raw = base64.b64decode(EMBEDDED_ICON_B64, validate=False)
            if len(raw) > 100:
                return raw, "image/png"
        except Exception:
            pass

    return None, "image/svg+xml"


def ensure_icon_assets() -> Dict[str, Any]:
    raw_bytes, mime_type = _load_raw_icon_bytes()

    if raw_bytes and HAS_PIL and Image is not None:
        try:
            with Image.open(io.BytesIO(raw_bytes)) as raw:
                raw.load()
                img = raw.convert("RGBA")
                png_192 = _resize_png_bytes(img, (192, 192))
                png_512 = _resize_png_bytes(img, (512, 512))
                apple_180 = _resize_png_bytes(img, (180, 180))

                try:
                    ico_buf = io.BytesIO()
                    img.resize((32, 32), Image.Resampling.LANCZOS).save(
                        ico_buf, format="ICO", sizes=[(16, 16), (32, 32)]
                    )
                    ico_bytes = ico_buf.getvalue()
                    ico_mime = "image/x-icon"
                except Exception:
                    ico_bytes = png_192
                    ico_mime = "image/png"

                try:
                    ICON_DIR.mkdir(parents=True, exist_ok=True)
                    (ICON_DIR / "icon-192.png").write_bytes(png_192)
                    (ICON_DIR / "icon-512.png").write_bytes(png_512)
                    (ICON_DIR / "apple-touch-icon.png").write_bytes(apple_180)
                    (ICON_DIR / "favicon.ico").write_bytes(ico_bytes)
                except Exception:
                    pass

                return {
                    "icon-192.png": (png_192, "image/png"),
                    "icon-512.png": (png_512, "image/png"),
                    "apple-touch-icon.png": (apple_180, "image/png"),
                    "favicon.ico": (ico_bytes, ico_mime),
                }
        except Exception:
            pass

    if raw_bytes:
        return {
            "icon-192.png": (raw_bytes, mime_type),
            "icon-512.png": (raw_bytes, mime_type),
            "apple-touch-icon.png": (raw_bytes, mime_type),
            "favicon.ico": (raw_bytes, mime_type),
        }

    return {
        "icon-192.png": (FALLBACK_SVG_ICON, "image/svg+xml"),
        "icon-512.png": (FALLBACK_SVG_ICON, "image/svg+xml"),
        "apple-touch-icon.png": (FALLBACK_SVG_ICON, "image/svg+xml"),
        "favicon.ico": (FALLBACK_SVG_ICON, "image/svg+xml"),
    }


ICON_ASSETS = ensure_icon_assets()
PNG_192, MIME_192 = ICON_ASSETS["icon-192.png"]
PNG_512, MIME_512 = ICON_ASSETS["icon-512.png"]
APPLE_ICON, MIME_APPLE = ICON_ASSETS["apple-touch-icon.png"]
FAVICON_ICO, MIME_ICO = ICON_ASSETS["favicon.ico"]


# =========================
# SQLite 初期化・WAL・マイグレーション
# =========================
def get_conn():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA busy_timeout=5000;")
    return conn


def init_db():
    with get_conn() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                user_id TEXT PRIMARY KEY,
                plan TEXT DEFAULT 'free',
                trial_used INTEGER DEFAULT 0,
                trial_started_at TEXT,
                trial_expires_at TEXT,
                family_group_id TEXT,
                stripe_customer_id TEXT,
                stripe_subscription_id TEXT,
                created_at TEXT
            )
        """)
        user_cols = [r["name"] for r in conn.execute("PRAGMA table_info(users)").fetchall()]
        if "stripe_customer_id" not in user_cols:
            conn.execute("ALTER TABLE users ADD COLUMN stripe_customer_id TEXT")
        if "stripe_subscription_id" not in user_cols:
            conn.execute("ALTER TABLE users ADD COLUMN stripe_subscription_id TEXT")

        conn.execute("""
            CREATE TABLE IF NOT EXISTS daily_usage (
                user_id TEXT,
                date_jst TEXT,
                count INTEGER DEFAULT 0,
                PRIMARY KEY (user_id, date_jst)
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS monthly_credits (
                user_id TEXT,
                month_jst TEXT,
                plan TEXT DEFAULT 'pro',
                used_credits INTEGER DEFAULT 0,
                bonus_credits INTEGER DEFAULT 0,
                PRIMARY KEY (user_id, month_jst, plan)
            )
        """)
        cols = [r["name"] for r in conn.execute("PRAGMA table_info(monthly_credits)").fetchall()]
        if "plan" not in cols:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS monthly_credits_v2 (
                    user_id TEXT,
                    month_jst TEXT,
                    plan TEXT DEFAULT 'pro',
                    used_credits INTEGER DEFAULT 0,
                    bonus_credits INTEGER DEFAULT 0,
                    PRIMARY KEY (user_id, month_jst, plan)
                )
            """)
            conn.execute("""
                INSERT OR IGNORE INTO monthly_credits_v2 (user_id, month_jst, plan, used_credits, bonus_credits)
                SELECT user_id, month_jst, 'pro', used_credits, bonus_credits FROM monthly_credits
            """)
            conn.execute("DROP TABLE monthly_credits")
            conn.execute("ALTER TABLE monthly_credits_v2 RENAME TO monthly_credits")

        conn.execute("""
            CREATE TABLE IF NOT EXISTS family_groups (
                group_id TEXT PRIMARY KEY,
                invite_code TEXT UNIQUE,
                owner_user_id TEXT,
                max_members INTEGER DEFAULT 4,
                created_at TEXT
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS family_members (
                group_id TEXT,
                user_id TEXT PRIMARY KEY,
                joined_at TEXT
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS family_addon_requests (
                req_id TEXT PRIMARY KEY,
                group_id TEXT,
                requester_user_id TEXT,
                payer_mode TEXT,
                credits INTEGER,
                price_yen INTEGER,
                status TEXT DEFAULT 'pending',
                created_at TEXT,
                approved_at TEXT
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS family_removal_notices (
                notice_id TEXT PRIMARY KEY,
                user_id TEXT,
                group_id TEXT,
                message TEXT,
                created_at TEXT,
                acknowledged INTEGER DEFAULT 0
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS subscription_cancellations (
                cancel_id TEXT PRIMARY KEY,
                user_id TEXT,
                previous_plan TEXT,
                reason TEXT,
                other_text TEXT,
                created_at TEXT
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS pending_ads (
                token TEXT PRIMARY KEY,
                user_id TEXT,
                unlock_at REAL,
                expires_at REAL,
                payload_json TEXT
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS stripe_events (
                event_id TEXT PRIMARY KEY,
                event_type TEXT,
                processed_at TEXT
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS credit_compensations (
                comp_id TEXT PRIMARY KEY,
                user_id TEXT,
                plan TEXT,
                credits INTEGER,
                reason TEXT,
                created_at TEXT
            )
        """)
        conn.commit()


init_db()


def save_pending_ad(token: str, user_id: str, unlock_at: float, expires_at: float, payload: Dict[str, Any]):
    now_ts = time.time()
    with get_conn() as conn:
        conn.execute("DELETE FROM pending_ads WHERE expires_at < ?", (now_ts,))
        conn.execute(
            """
            INSERT OR REPLACE INTO pending_ads (token, user_id, unlock_at, expires_at, payload_json)
            VALUES (?, ?, ?, ?, ?)
            """,
            (token, user_id, unlock_at, expires_at, json.dumps(payload, ensure_ascii=False)),
        )
        conn.commit()


def pop_pending_ad(token: str, user_id: str):
    now_ts = time.time()
    with get_conn() as conn:
        conn.execute("DELETE FROM pending_ads WHERE expires_at < ?", (now_ts,))
        row = conn.execute("SELECT * FROM pending_ads WHERE token = ?", (token,)).fetchone()
        if not row:
            conn.commit()
            return "expired", None
        if row["user_id"] != user_id:
            conn.commit()
            return "forbidden", None
        if now_ts < row["unlock_at"]:
            remain = int(row["unlock_at"] - now_ts) + 1
            conn.commit()
            return "locked", remain
        conn.execute("DELETE FROM pending_ads WHERE token = ?", (token,))
        conn.commit()
        return "ok", json.loads(row["payload_json"])


def get_or_create_user(user_id: str) -> sqlite3.Row:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM users WHERE user_id = ?", (user_id,)).fetchone()
        if not row:
            conn.execute(
                "INSERT INTO users (user_id, plan, trial_used, created_at) VALUES (?, 'free', 0, ?)",
                (user_id, now_jst().isoformat()),
            )
            conn.commit()
            row = conn.execute("SELECT * FROM users WHERE user_id = ?", (user_id,)).fetchone()

        if row["plan"] == "trial" and row["trial_expires_at"] and not row["stripe_subscription_id"]:
            try:
                exp = datetime.fromisoformat(row["trial_expires_at"])
                if now_jst() > exp:
                    conn.execute("UPDATE users SET plan = 'free' WHERE user_id = ?", (user_id,))
                    conn.commit()
                    row = conn.execute("SELECT * FROM users WHERE user_id = ?", (user_id,)).fetchone()
            except ValueError:
                pass
        return row


def get_daily_count(user_id: str) -> int:
    with get_conn() as conn:
        row = conn.execute(
            "SELECT count FROM daily_usage WHERE user_id = ? AND date_jst = ?",
            (user_id, today_jst()),
        ).fetchone()
        return row["count"] if row else 0


def increment_daily_count(user_id: str):
    d = today_jst()
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO daily_usage (user_id, date_jst, count) VALUES (?, ?, 1)
            ON CONFLICT(user_id, date_jst) DO UPDATE SET count = count + 1
            """,
            (user_id, d),
        )
        conn.commit()


def get_base_credits_for_plan(plan: str) -> int:
    if plan == "trial":
        return TRIAL_MONTHLY_CREDITS
    if plan == "family":
        return FAMILY_MEMBER_BASE_CREDITS
    return PAID_MONTHLY_BASE_CREDITS


def get_monthly_credit_state(user_id: str, plan: str) -> Dict[str, Any]:
    m = month_jst()
    credit_plan = plan if plan in ("trial", "pro", "family") else "pro"
    base = get_base_credits_for_plan(credit_plan)
    with get_conn() as conn:
        row = conn.execute(
            "SELECT used_credits, bonus_credits FROM monthly_credits WHERE user_id = ? AND month_jst = ? AND plan = ?",
            (user_id, m, credit_plan),
        ).fetchone()
        if not row:
            conn.execute(
                "INSERT INTO monthly_credits (user_id, month_jst, plan, used_credits, bonus_credits) VALUES (?, ?, ?, 0, 0)",
                (user_id, m, credit_plan),
            )
            conn.commit()
            used, bonus = 0, 0
        else:
            used, bonus = row["used_credits"], row["bonus_credits"]
    limit = base + bonus
    return {
        "month": m,
        "plan": credit_plan,
        "base_credits": base,
        "used_credits": used,
        "bonus_credits": bonus,
        "credit_limit": limit,
        "remaining_credits": max(0, limit - used),
    }


def add_bonus_credits(user_id: str, plan: str, credits: int):
    m = month_jst()
    credit_plan = plan if plan in ("trial", "pro", "family") else "pro"
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO monthly_credits (user_id, month_jst, plan, used_credits, bonus_credits) VALUES (?, ?, ?, 0, ?)
            ON CONFLICT(user_id, month_jst, plan) DO UPDATE SET bonus_credits = bonus_credits + ?
            """,
            (user_id, m, credit_plan, credits, credits),
        )
        conn.commit()


def reset_monthly_used_credits(user_id: str, plan: str):
    m = month_jst()
    credit_plan = plan if plan in ("trial", "pro", "family") else "pro"
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO monthly_credits (user_id, month_jst, plan, used_credits, bonus_credits) VALUES (?, ?, ?, 0, 0)
            ON CONFLICT(user_id, month_jst, plan) DO UPDATE SET used_credits = 0
            """,
            (user_id, m, credit_plan),
        )
        conn.commit()


def consume_monthly_credits(user_id: str, plan: str, cost: int):
    m = month_jst()
    credit_plan = plan if plan in ("trial", "pro", "family") else "pro"
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO monthly_credits (user_id, month_jst, plan, used_credits, bonus_credits) VALUES (?, ?, ?, ?, 0)
            ON CONFLICT(user_id, month_jst, plan) DO UPDATE SET used_credits = used_credits + ?
            """,
            (user_id, m, credit_plan, cost, cost),
        )
        conn.commit()


def calculate_audio_credit_cost(seconds: float) -> int:
    sec = max(0.0, float(seconds or 0.0))
    if sec <= AUDIO_BASE_WINDOW_SECONDS:
        return max(1, math.ceil(sec / 60.0))
    base_pt = math.ceil(AUDIO_BASE_WINDOW_SECONDS / 60.0)
    over_sec = sec - AUDIO_BASE_WINDOW_SECONDS
    over_pt = max(1, math.ceil(over_sec / 60.0))
    return base_pt + over_pt


def estimate_credit_cost_by_tab(input_tab: str, num_images: int, has_audio: bool, audio_seconds: float = 0.0) -> int:
    if input_tab == "image":
        return max(0, num_images) * CREDIT_COST_IMAGE
    if input_tab in ("audio", "record"):
        return calculate_audio_credit_cost(audio_seconds) if has_audio else 0
    return CREDIT_COST_TEXT


def is_paid_plan(plan: str) -> bool:
    return plan in ("trial", "pro", "family")


def get_family_members_list(group_id: str, owner_user_id: str) -> List[Dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT user_id, joined_at FROM family_members WHERE group_id = ? ORDER BY joined_at ASC",
            (group_id,),
        ).fetchall()
    return [
        {
            "user_id": r["user_id"],
            "short_id": r["user_id"][:8],
            "joined_at": (r["joined_at"] or "")[:10],
            "is_owner": r["user_id"] == owner_user_id,
        }
        for r in rows
    ]


def get_family_addon_requests(group_id: str) -> List[Dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute(
            """
            SELECT req_id, requester_user_id, payer_mode, credits, price_yen, status, created_at
            FROM family_addon_requests
            WHERE group_id = ? AND status = 'pending'
            ORDER BY created_at DESC
            """,
            (group_id,),
        ).fetchall()
    return [
        {
            "req_id": r["req_id"],
            "requester_user_id": r["requester_user_id"],
            "requester_short_id": r["requester_user_id"][:8],
            "payer_mode": r["payer_mode"],
            "credits": r["credits"],
            "price_yen": r["price_yen"],
            "status": r["status"],
        }
        for r in rows
    ]


def get_removal_notices(user_id: str) -> List[Dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute(
            """
            SELECT notice_id, message, created_at
            FROM family_removal_notices
            WHERE user_id = ? AND acknowledged = 0
            ORDER BY created_at DESC
            """,
            (user_id,),
        ).fetchall()
    return [
        {
            "notice_id": r["notice_id"],
            "message": r["message"],
            "created_at": (r["created_at"] or "")[:16].replace("T", " "),
        }
        for r in rows
    ]


def get_user_status(user_id: str, is_admin: bool = False) -> Dict[str, Any]:
    user = get_or_create_user(user_id)
    plan = user["plan"]
    used = get_daily_count(user_id)
    credits = get_monthly_credit_state(user_id, plan)
    removal_notices = get_removal_notices(user_id)

    trial_days_left = None
    trial_expires_display = None
    if plan == "trial" and user["trial_expires_at"]:
        try:
            exp = datetime.fromisoformat(user["trial_expires_at"])
            delta = exp - now_jst()
            trial_days_left = max(0, delta.days + (1 if delta.seconds > 0 else 0))
            trial_expires_display = exp.strftime("%Y/%m/%d")
        except ValueError:
            pass

    family_info = None
    if plan == "family" and user["family_group_id"]:
        with get_conn() as conn:
            g = conn.execute(
                "SELECT * FROM family_groups WHERE group_id = ?",
                (user["family_group_id"],),
            ).fetchone()
            if g:
                members = get_family_members_list(g["group_id"], g["owner_user_id"])
                pending_reqs = get_family_addon_requests(g["group_id"]) if g["owner_user_id"] == user_id else []
                my_pending = conn.execute(
                    """
                    SELECT req_id, payer_mode, credits, price_yen, status
                    FROM family_addon_requests
                    WHERE group_id = ? AND requester_user_id = ? AND status = 'pending'
                    ORDER BY created_at DESC LIMIT 1
                    """,
                    (g["group_id"], user_id),
                ).fetchone()
                family_info = {
                    "invite_code": g["invite_code"],
                    "member_count": len(members),
                    "max_members": g["max_members"],
                    "is_owner": g["owner_user_id"] == user_id,
                    "members": members,
                    "pending_requests": pending_reqs,
                    "my_pending_request": dict(my_pending) if my_pending else None,
                }

    return {
        "user_id": user_id,
        "plan": plan,
        "is_paid": is_paid_plan(plan),
        "stripe_enabled": is_stripe_enabled(),
        "has_stripe_customer": bool(user["stripe_customer_id"]),
        "daily_used": used,
        "daily_limit": FREE_DAILY_LIMIT,
        "remaining": max(0, FREE_DAILY_LIMIT - used),
        "max_images": PAID_MAX_IMAGES if is_paid_plan(plan) else FREE_MAX_IMAGES,
        "credits": credits,
        "credit_costs": {
            "text": CREDIT_COST_TEXT,
            "image": CREDIT_COST_IMAGE,
            "audio_per_min": 1,
            "followup": CREDIT_COST_TEXT,
        },
        "addon_pack_credits": ADDON_PACK_CREDITS,
        "addon_pack_price_yen": ADDON_PACK_PRICE_YEN,
        "family_monthly_price_yen": FAMILY_MONTHLY_PRICE_YEN,
        "max_audio_minutes": MAX_AUDIO_SECONDS // 60,
        "trial_used": bool(user["trial_used"]),
        "trial_days_left": trial_days_left,
        "trial_expires_display": trial_expires_display,
        "family_info": family_info,
        "removal_notices": removal_notices,
        "test_mode": TEST_MODE,
        "is_admin": is_admin,
        "test_enabled": TEST_MODE or is_admin,
        "admin_configured": bool(ADMIN_KEY),
        "cookie_secure": COOKIE_SECURE,
        "model": MODEL_NAME,
        "support_email": SUPPORT_EMAIL,
        "operator_name": OPERATOR_NAME,
        "operator_address": OPERATOR_ADDRESS,
        "operator_tel": OPERATOR_TEL,
        "app_name_full": APP_NAME_FULL,
        "app_name_short": APP_NAME_SHORT,
        "api_key_configured": bool(API_KEY),
        "pil_installed": HAS_PIL,
    }


def resolve_user_id(request: Request) -> str:
    uid = request.cookies.get("risk_app_uid")
    if not uid or not re.match(r"^[a-f0-9-]{36}$", uid):
        uid = str(uuid.uuid4())
    return uid


def attach_uid_cookie(response: Response, uid: str):
    response.set_cookie(
        key="risk_app_uid",
        value=uid,
        max_age=60 * 60 * 24 * 365,
        httponly=True,
        samesite="lax",
        secure=COOKIE_SECURE,
    )


# =========================
# Stripe ヘルパー
# =========================
def _price_id_for_target(target: str) -> str:
    mapping = {
        "trial": "STRIPE_PRICE_TRIAL",
        "pro": "STRIPE_PRICE_PRO",
        "family": "STRIPE_PRICE_FAMILY",
        "addon": "STRIPE_PRICE_ADDON",
    }
    env_name = mapping.get(target, "")
    if not env_name:
        return ""
    return _env_clean(env_name) or globals().get(env_name, "")


def _target_from_price_id(price_id: str) -> str:
    if price_id and price_id == _price_id_for_target("trial"):
        return "trial"
    if price_id and price_id == _price_id_for_target("pro"):
        return "pro"
    if price_id and price_id == _price_id_for_target("family"):
        return "family"
    if price_id and price_id == _price_id_for_target("addon"):
        return "addon"
    return "pro"


def _find_user_by_stripe_ids(customer_id: str = "", subscription_id: str = "") -> sqlite3.Row | None:
    with get_conn() as conn:
        if subscription_id:
            row = conn.execute("SELECT * FROM users WHERE stripe_subscription_id = ?", (subscription_id,)).fetchone()
            if row:
                return row
        if customer_id:
            row = conn.execute("SELECT * FROM users WHERE stripe_customer_id = ?", (customer_id,)).fetchone()
            if row:
                return row
    return None


def _apply_plan_activation(user_id: str, target_plan: str, customer_id: str = "", subscription_id: str = ""):
    get_or_create_user(user_id)
    with get_conn() as conn:
        if target_plan == "trial":
            started = now_jst()
            expires = started + timedelta(days=31)
            conn.execute(
                """
                UPDATE users
                SET plan = 'trial', trial_used = 1, trial_started_at = ?, trial_expires_at = ?,
                    stripe_customer_id = COALESCE(?, stripe_customer_id),
                    stripe_subscription_id = COALESCE(?, stripe_subscription_id)
                WHERE user_id = ?
                """,
                (started.isoformat(), expires.isoformat(), customer_id or None, subscription_id or None, user_id),
            )
        else:
            conn.execute(
                """
                UPDATE users
                SET plan = ?,
                    stripe_customer_id = COALESCE(?, stripe_customer_id),
                    stripe_subscription_id = COALESCE(?, stripe_subscription_id)
                WHERE user_id = ?
                """,
                (target_plan, customer_id or None, subscription_id or None, user_id),
            )
        conn.commit()


def _downgrade_to_free_by_stripe(customer_id: str = "", subscription_id: str = ""):
    row = _find_user_by_stripe_ids(customer_id=customer_id, subscription_id=subscription_id)
    if not row:
        return
    uid = row["user_id"]
    with get_conn() as conn:
        if row["plan"] == "family" and row["family_group_id"]:
            conn.execute(
                "DELETE FROM family_members WHERE group_id = ? AND user_id = ?",
                (row["family_group_id"], uid),
            )
        conn.execute(
            "UPDATE users SET plan = 'free', family_group_id = NULL, stripe_subscription_id = NULL WHERE user_id = ?",
            (uid,),
        )
        conn.commit()


# =========================
# Stripe Checkout / Portal / Webhook
# =========================
@app.post("/api/billing/checkout")
def create_stripe_checkout(request: Request, target: str = Form(...)):
    secret_key = get_stripe_secret_key()
    if not HAS_STRIPE or not secret_key:
        return JSONResponse({"error": "Stripeが未設定です（STRIPE_SECRET_KEY を確認してください）。"}, status_code=400)
    if target not in ("trial", "pro", "family", "addon"):
        return JSONResponse({"error": "不正な決済対象です。"}, status_code=400)
    price_id = _price_id_for_target(target)
    if not price_id:
        return JSONResponse({"error": f"対象（{target}）の Stripe Price ID が環境変数に未設定です。"}, status_code=400)

    uid = resolve_user_id(request)
    user = get_or_create_user(uid)
    base_url = resolve_base_url(request)
    mode = "payment" if target == "addon" else "subscription"

    params: Dict[str, Any] = {
        "mode": mode,
        "line_items": [{"price": price_id, "quantity": 1}],
        "success_url": f"{base_url}/?checkout=success",
        "cancel_url": f"{base_url}/?checkout=cancel",
        "client_reference_id": uid,
        "metadata": {"user_id": uid, "target_plan": target},
    }
    if user["stripe_customer_id"]:
        params["customer"] = user["stripe_customer_id"]
    if mode == "subscription":
        params["subscription_data"] = {"metadata": {"user_id": uid, "target_plan": target}}

    try:
        session = stripe.checkout.Session.create(**params)
        out = JSONResponse({"checkout_url": session.url})
        attach_uid_cookie(out, uid)
        return out
    except Exception as e:
        return JSONResponse({"error": f"Checkout作成エラー: {e}"}, status_code=400)


@app.post("/api/billing/portal")
def create_stripe_portal(request: Request):
    secret_key = get_stripe_secret_key()
    if not HAS_STRIPE or not secret_key:
        return JSONResponse({"error": "Stripeが未設定です（STRIPE_SECRET_KEY を確認してください）。"}, status_code=400)
    uid = resolve_user_id(request)
    user = get_or_create_user(uid)
    customer_id = user["stripe_customer_id"]
    if not customer_id:
        return JSONResponse({"error": "Stripe顧客情報がまだ紐づいていません。"}, status_code=400)
    base_url = resolve_base_url(request)
    try:
        portal = stripe.billing_portal.Session.create(
            customer=customer_id,
            return_url=f"{base_url}/",
        )
        out = JSONResponse({"portal_url": portal.url})
        attach_uid_cookie(out, uid)
        return out
    except Exception as e:
        return JSONResponse({"error": f"Portal作成エラー: {e}"}, status_code=400)


@app.post("/api/billing/webhook")
async def stripe_webhook(request: Request):
    webhook_secret = get_stripe_webhook_secret()
    get_stripe_secret_key()
    if not HAS_STRIPE or not webhook_secret:
        return JSONResponse({"error": "Webhookシークレットが未設定です。"}, status_code=400)

    payload = await request.body()
    sig_header = request.headers.get("stripe-signature", "")
    try:
        event = stripe.Webhook.construct_event(payload, sig_header, webhook_secret)
    except Exception as e:
        return JSONResponse({"error": f"署名検証失敗: {e}"}, status_code=400)

    event_id = event.get("id", "")
    event_type = event.get("type", "")
    data_obj = (event.get("data") or {}).get("object") or {}

    with get_conn() as conn:
        inserted = conn.execute(
            "INSERT OR IGNORE INTO stripe_events (event_id, event_type, processed_at) VALUES (?, ?, ?)",
            (event_id, event_type, now_jst().isoformat()),
        ).rowcount
        conn.commit()
        if inserted == 0:
            return JSONResponse({"ok": True, "duplicate": True})

    if event_type == "checkout.session.completed":
        meta = data_obj.get("metadata") or {}
        uid = meta.get("user_id") or data_obj.get("client_reference_id") or ""
        target = meta.get("target_plan") or "pro"
        customer_id = data_obj.get("customer") or ""
        subscription_id = data_obj.get("subscription") or ""
        if uid:
            if target == "addon":
                user = get_or_create_user(uid)
                plan = user["plan"] if is_paid_plan(user["plan"]) else "pro"
                if customer_id:
                    with get_conn() as conn:
                        conn.execute("UPDATE users SET stripe_customer_id = ? WHERE user_id = ?", (customer_id, uid))
                        conn.commit()
                add_bonus_credits(uid, plan, ADDON_PACK_CREDITS)
            else:
                _apply_plan_activation(uid, target, customer_id=customer_id, subscription_id=subscription_id)

    elif event_type == "invoice.paid":
        customer_id = data_obj.get("customer") or ""
        subscription_id = data_obj.get("subscription") or ""
        lines = ((data_obj.get("lines") or {}).get("data")) or []
        price_id = ""
        if lines:
            price_id = ((lines[0].get("price") or {}).get("id")) or ""
        user = _find_user_by_stripe_ids(customer_id=customer_id, subscription_id=subscription_id)
        if user:
            uid = user["user_id"]
            mapped_plan = _target_from_price_id(price_id) if price_id else user["plan"]
            if mapped_plan in ("trial", "pro", "family"):
                _apply_plan_activation(uid, mapped_plan, customer_id=customer_id, subscription_id=subscription_id)
                reset_monthly_used_credits(uid, mapped_plan)

    elif event_type in ("customer.subscription.deleted", "invoice.payment_failed"):
        customer_id = data_obj.get("customer") or ""
        subscription_id = data_obj.get("id") if event_type == "customer.subscription.deleted" else (data_obj.get("subscription") or "")
        _downgrade_to_free_by_stripe(customer_id=customer_id, subscription_id=subscription_id)

    return JSONResponse({"ok": True})
