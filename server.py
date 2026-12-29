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
ADSENSE_CLIENT_ID = "ca-pub-6822772804243165"
ADSENSE_SCRIPT_TAG = (
    f'<script async src="https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js?client={ADSENSE_CLIENT_ID}" '
    f'crossorigin="anonymous"></script>'
)


def _env_clean(name: str) -> str:
    return (os.environ.get(name) or "").strip().strip('"').strip("'")


# Stripe 設定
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
# システムプロンプト（非弁行為・名誉毀損ガードレール強化済み）
# =========================
LEGAL_GUARDRAIL = """
【厳守：法的リスク回避ルール】
1. あなたは弁護士ではなく、一般的な情報整理・注意点チェックを行うAIアシスタントです。
2. 個別の事案について「違法である」「違法ではない」「勝訴できる」「慰謝料・返金が確定で取れる」「詐欺に違いない」などの法的断定・権利義務の確定を行わないでください。必ず「〜の可能性があります」「一般的に確認される傾向があります」「気になる点として挙げられます」といった中立・一般的な表現を使用してください。
3. 特定の企業・団体・個人を「悪徳」「詐欺会社」「ブラック企業だ」と断定・誹謗中傷する表現は絶対に使わないでください。事実確認や条件比較の視点に留めてください。
4. 最終的な判断・契約解除・交渉・法的対応は、必ず公的窓口（消費生活センター188、警察相談専用電話#9110、労働条件相談ほっとライン、法テラス等）や弁護士等の専門家へ相談するよう案内してください。
"""

SYSTEM_INSTRUCTIONS = {
    "harassment": f"""
あなたはハラスメントや悪質な訪問販売・勧誘などのリスクを整理するアシスタントです。
相談者が「どこに注意し、次に何を確認すべきか」を3秒で理解できるよう、以下の見出しで簡潔に出力してください。
{LEGAL_GUARDRAIL}

【ジャンル一致チェック】
明らかに「就職・労働契約」だけの相談であれば、1行目に「[[MISMATCH:job]]」と出力してください。

【出力フォーマット】
🚨 **リスク傾向の目安**：【低／中／高／要確認】＋ ひと言の結論（断定しない表現）
⚠️ **確認・要注意ポイント**
・要点1
・要点2
🛡️ **次に確認すべき行動**
・具体的な行動1
・具体的な行動2
※ AIによる一般的な情報整理であり、法的判断ではありません。最終判断は消費生活センターや専門家へご確認ください。
""",
    "job": f"""
あなたは就職・転職時の労働条件について、一般的な注意ポイントを整理するアシスタントです。
相談者が「サイン前に確認すべき点」をすぐ判断できるよう、以下の見出しで簡潔に出力してください。
{LEGAL_GUARDRAIL}

【ジャンル一致チェック】
明らかに「訪問販売・悪質勧誘・ハラスメント」だけの相談であれば、1行目に「[[MISMATCH:harassment]]」と出力してください。

【出力フォーマット】
🚨 **労働条件の注意点目安**：【低／中／高／要確認】＋ ひと言の結論（断定しない表現）
⚠️ **確認・要注意ポイント**
・基本給・固定残業代・転勤・社保などの引っかかる点
🛡️ **次に確認すべき行動**
・入社・サイン前に確認すべき質問や行動
※ AIによる一般的な情報整理であり、法的判断ではありません。労働トラブル等は労働基準監督署・総合労働相談コーナー・専門家へご確認ください。
""",
    "compare": f"""
あなたは消費者目線で「1社から提案された商品・契約」を、一般的な相場目安や代表プランの観点で比較整理するアシスタントです。
特定企業を貶めず、中立・客観的に確認ポイントを提示してください。
{LEGAL_GUARDRAIL}

【出力フォーマット】
🏷️ **コスパ・条件目安**：【お得寄り／相場並み／やや割高寄り／要比較検討】＋ ひと言の結論
⚠️ **見落としやすい確認点**
・縛り期間・違約金・不要オプションなど
📊 **一般的な比較・相場目安**
・比較ポイント1
・比較ポイント2
🏢 **比較時の確認先（公式情報）**
・公式サイトおよび公式サポート窓口で最新条件をご確認ください
💡 **次に確認すべき行動**
・交渉・比較検討前に確認すべきこと
※ 価格やプランはキャンペーン・地域・時期により変動します。最終契約前に各社公式サイトで最新条件をご確認ください。
""",
    "unsure": f"""
あなたは「これって詐欺なの？」「これって普通？ちょっと違和感がある」という日頃のもやもや・グレーゾーンの相談を整理するアシスタントです。
特定の相手や企業を詐欺と断定せず、一般的な詐欺・フィッシング・架空請求・悪質勧誘の典型パターンと照らし合わせて注意点を整理してください。
{LEGAL_GUARDRAIL}

【出力フォーマット】
🤔 **違和感・注意度チェック**：【強い警戒が必要／要注意／様子見／安心寄り】＋ ひと言の結論（断定しない表現）
⚠️ **引っかかるポイント**
・要点1（典型パターンと似ている点があれば客観的に記載）
🛡️ **次に確認すべき行動**
・具体的な行動1
※ AIによる一般的な情報整理であり、法的判断ではありません。状況に応じて公的窓口（#9110 / 188 / 法テラス等）や専門家への相談もご検討ください。
""",
}

SUPPORT_CONTACTS = {
    "harassment": [
        {"name": "消費者ホットライン（契約・勧誘トラブル）", "tel": "188", "url": "https://www.caa.go.jp/policies/policy/consumer_consultation/hotline/", "note": "最寄りの消費生活センターへつながります"},
        {"name": "警察相談専用電話", "tel": "#9110", "url": "https://www.gov-online.go.jp/useful/article/201309/3.html", "note": "脅迫・つきまとい・身の危険を感じるとき"},
        {"name": "法テラス（法的相談・弁護士紹介）", "tel": "0570-078374", "url": "https://www.houterasu.or.jp/", "note": "平日9:00〜21:00 / 土曜9:00〜17:00"},
    ],
    "job": [
        {"name": "労働条件相談ほっとライン", "tel": "0120-811-610", "url": "https://www.mhlw.go.jp/stf/seisakunitsuite/bunya/koyou_roudou/roudoukijun/faq/index.html", "note": "労働条件・残業・賃金等の相談"},
        {"name": "総合労働相談コーナー", "tel": "最寄りの労働局・労基署", "url": "https://www.mhlw.go.jp/general/seido/chihou/kaiketu/soudan.html", "note": "解雇・ハラスメント・労働条件トラブル"},
        {"name": "法テラス", "tel": "0570-078374", "url": "https://www.houterasu.or.jp/", "note": "法的対処を検討する場合"},
    ],
    "compare": [
        {"name": "消費者ホットライン", "tel": "188", "url": "https://www.caa.go.jp/policies/policy/consumer_consultation/hotline/", "note": "クーリング・オフや契約条件の相談"},
        {"name": "国民生活センター 各種相談窓口", "tel": "公式HPで確認", "url": "https://www.kokusen.go.jp/", "note": "保険・通信・宅配水等の契約トラブル事例"},
    ],
    "unsure": [
        {"name": "警察相談専用電話（詐欺・不審連絡）", "tel": "#9110", "url": "https://www.gov-online.go.jp/useful/article/201309/3.html", "note": "詐欺・フィッシング・架空請求の疑いがあるとき"},
        {"name": "消費者ホットライン", "tel": "188", "url": "https://www.caa.go.jp/policies/policy/consumer_consultation/hotline/", "note": "契約や勧誘の違和感があるとき"},
        {"name": "法テラス", "tel": "0570-078374", "url": "https://www.houterasu.or.jp/", "note": "どこに相談すべきか迷うとき"},
    ],
}

# =========================
# AdSense審査用・静的解説ページ（/about, /guide, /cases, /faq, /hotlines）
# =========================
INFO_PAGE_STYLE = """
<style>
  :root {
    --bg: #fff7ed;
    --card: #ffffff;
    --text: #292524;
    --muted: #78716c;
    --accent: #ea580c;
    --border: #fed7aa;
  }
  *, *::before, *::after { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "Hiragino Kaku Gothic ProN", "Yu Gothic", sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.75;
  }
  .wrap { max-width: 820px; margin: 0 auto; padding: 20px 16px 48px; }
  header {
    display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
    gap: 12px; margin-bottom: 20px; padding-bottom: 12px; border-bottom: 1px solid var(--border);
  }
  .brand { font-weight: 800; font-size: 1.15rem; color: #c2410c; text-decoration: none; }
  nav { display: flex; flex-wrap: wrap; gap: 10px; font-size: 0.9rem; }
  nav a { color: var(--text); text-decoration: none; padding: 4px 8px; border-radius: 6px; }
  nav a:hover { background: #ffedd5; color: #c2410c; }
  main {
    background: var(--card); border: 1px solid var(--border); border-radius: 14px;
    padding: 24px 20px; box-shadow: 0 3px 12px rgba(234,88,12,0.07);
  }
  h1 { font-size: 1.42rem; margin: 0 0 14px; }
  h2 { font-size: 1.12rem; margin: 24px 0 10px; border-left: 4px solid var(--accent); padding-left: 10px; }
  h3 { font-size: 1.0rem; margin: 18px 0 6px; }
  p, li { font-size: 0.95rem; }
  ul { padding-left: 20px; }
  table { width: 100%; border-collapse: collapse; margin: 14px 0; font-size: 0.92rem; }
  th, td { border: 1px solid var(--border); padding: 10px; text-align: left; vertical-align: top; }
  th { background: #ffedd5; color: #9a3412; }
  .note {
    background: #fffbeb; border: 1px solid #fde68a; border-radius: 10px;
    padding: 12px 14px; margin: 16px 0; font-size: 0.9rem; color: #78350f;
  }
  footer {
    margin-top: 28px; padding-top: 16px; border-top: 1px solid var(--border);
    font-size: 0.85rem; color: var(--muted); text-align: center;
  }
  footer a { color: #c2410c; text-decoration: none; margin: 0 6px; }
  .btn-top {
    display: inline-block; margin-top: 18px; background: linear-gradient(135deg, #f97316, #ea580c);
    color: #fff; text-decoration: none; padding: 10px 18px; border-radius: 8px; font-weight: 700; font-size: 0.94rem;
  }
</style>
"""


def _render_info_page(title: str, body_html: str) -> HTMLResponse:
    html = f"""<!DOCTYPE html>
<html lang="ja">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>{title}｜トラマネ（トラブルマネジメント）</title>
  {ADSENSE_SCRIPT_TAG}
  {INFO_PAGE_STYLE}
</head>
<body>
  <div class="wrap">
    <header>
      <a class="brand" href="/">トラマネ（トラブルマネジメント）</a>
      <nav>
        <a href="/about">トラマネとは</a>
        <a href="/guide">使い方</a>
        <a href="/cases">相談事例・解説</a>
        <a href="/faq">よくある質問</a>
        <a href="/hotlines">公的窓口</a>
      </nav>
    </header>
    <main>
      {body_html}
      <p><a class="btn-top" href="/">← アプリ（判定画面）に戻る</a></p>
    </main>
    <footer>
      <div>
        <a href="/">トップ</a>｜
        <a href="/about">トラマネとは</a>｜
        <a href="/guide">使い方ガイド</a>｜
        <a href="/cases">よくある相談事例</a>｜
        <a href="/faq">FAQ</a>｜
        <a href="/hotlines">公的相談窓口</a>
      </div>
      <p style="margin-top:8px;">© トラマネ（トラブルマネジメント） / お問い合わせ: {SUPPORT_EMAIL}</p>
    </footer>
  </div>
</body>
</html>"""
    return HTMLResponse(content=html)


HTML_PAGE = r"""
<!DOCTYPE html>
<html lang="ja">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover">
<meta name="theme-color" content="#ea580c">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-status-bar-style" content="default">
<meta name="apple-mobile-web-app-title" content="トラマネ">
<meta name="application-name" content="トラマネ">
<link rel="manifest" href="/manifest.webmanifest?v=__ICON_V__">
<link rel="icon" href="/favicon.ico?v=__ICON_V__">
<link rel="icon" type="image/png" sizes="192x192" href="/icon-192.png?v=__ICON_V__">
<link rel="apple-touch-icon" sizes="180x180" href="/apple-touch-icon.png?v=__ICON_V__">
<title>トラブルマネジメント（トラマネ）</title>
__ADSENSE_SCRIPT__
<style>
  :root {
    --bg:#fff7ed; --card:#ffffff; --primary:#ea580c; --primary-dark:#c2410c;
    --accent:#f97316; --danger:#dc2626; --text:#292524; --muted:#78716c; --border:#fed7aa;
  }
  *, *::before, *::after { box-sizing: border-box; }
  body {
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    margin: 0;
    padding: 98px 10px calc(108px + env(safe-area-inset-bottom, 0px));
    background: var(--bg); color: var(--text);
  }
  .sticky-bar {
    position: fixed; top: 0; left: 0; right: 0; z-index: 100;
    background: linear-gradient(90deg, #ea580c, #f97316); color: #fff; padding: 8px 12px;
    display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 6px;
    font-size: 0.78rem; box-shadow: 0 2px 8px rgba(194,65,12,0.22);
  }
  .sticky-bar .bar-brand { display: flex; align-items: center; gap: 7px; min-width: 0; flex: 1 1 auto; }
  .sticky-bar .bar-brand span { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .sticky-bar .bar-icon { width: 20px; height: 20px; border-radius: 5px; object-fit: cover; display: block; flex-shrink: 0; background: #ffedd5; }
  .sticky-bar .badge { background: rgba(255,255,255,0.24); padding: 3px 9px; border-radius: 99px; font-weight: 800; white-space: nowrap; flex-shrink: 0; }

  .free-banner-ad {
    position: fixed; left: 0; right: 0; z-index: 99;
    background: linear-gradient(90deg, #ffedd5, #fed7aa); color: #7c2d12;
    border-bottom: 1.5px solid #fb923c; padding: 6px 12px;
    display: none; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 6px;
    font-size: 0.76rem; font-weight: 700; line-height: 1.3;
  }
  .free-banner-ad .ad-copy { min-width: 0; flex: 1 1 200px; }
  .free-banner-ad .ad-tag {
    background: #c2410c; color: #fff; font-size: 0.68rem; padding: 1px 6px; border-radius: 4px; margin-right: 6px;
  }
  .free-banner-ad .ad-cta {
    background: #9a3412; color: #fff; border: none; border-radius: 99px; padding: 4px 10px; font-size: 0.74rem; cursor: pointer; white-space: nowrap;
  }

  .removal-notice-box {
    display: none;
    background: #fef2f2; border: 2px solid #ef4444; border-radius: 14px;
    padding: 12px 14px; margin-bottom: 10px; color: #7f1d1d; font-size: 0.86rem;
  }
  .removal-notice-item {
    display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap;
    background: #fff; border: 1px solid #fecaca; border-radius: 10px; padding: 9px 11px; margin-top: 6px;
  }

  .ad-slot-card {
    display: none;
    background: linear-gradient(135deg, #fff7ed, #ffedd5);
    border: 1.5px dashed #f97316;
    border-radius: 14px;
    padding: 12px 14px;
    margin-bottom: 12px;
  }
  .ad-slot-head { font-size: 0.72rem; font-weight: 900; color: #c2410c; margin-bottom: 4px; }
  .ad-slot-body { display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap; font-size: 0.84rem; }

  .container { max-width: 740px; margin: 0 auto; }

  .quick-test-bar {
    display: none; background: #fffbeb; border: 1.5px solid #f59e0b;
    border-radius: 12px; padding: 8px 10px; margin-bottom: 10px;
    align-items: center; justify-content: space-between; gap: 6px; flex-wrap: wrap;
  }
  .quick-test-label { font-size: 0.78rem; font-weight: 800; color: #b45309; }
  .quick-test-btns { display: flex; gap: 5px; flex-wrap: wrap; }
  .quick-btn {
    padding: 5px 9px; border-radius: 99px; border: 1px solid #f59e0b;
    background: #fff; color: #292524; font-size: 0.76rem; font-weight: 700; cursor: pointer;
  }
  .quick-btn.active { background: #ea580c; color: #fff; border-color: #ea580c; }
  .quick-btn.reset { border-color: #dc2626; color: #dc2626; }

  .page-tabs { display: grid; grid-template-columns: repeat(3, 1fr); gap: 8px; margin-bottom: 12px; }
  .page-tab-btn {
    padding: 11px 6px; border: 1.5px solid var(--border); background: #fff;
    border-radius: 12px; font-size: 0.88rem; font-weight: 800; cursor: pointer; color: var(--text);
  }
  .page-tab-btn.active { background: linear-gradient(135deg, #ea580c, #c2410c); color: #fff; border-color: #ea580c; }
  .page-section { display: none; }
  .page-section.active { display: block; }
  .card { background: var(--card); border-radius: 16px; padding: 15px; box-shadow: 0 3px 12px rgba(234,88,12,0.07); border: 1px solid #ffedd5; margin-bottom: 12px; }
  .brand-head { display: flex; align-items: center; gap: 10px; min-width: 0; }
  .brand-icon { width: 44px; height: 44px; border-radius: 11px; object-fit: cover; flex-shrink: 0; background: #ffedd5; box-shadow: 0 3px 8px rgba(234,88,12,0.25); }
  h1 { font-size: 1.14rem; margin: 0 0 2px; }
  h2 { font-size: 1.02rem; margin: 0 0 8px; }
  .muted { font-size: 0.84rem; color: var(--muted); }
  label { display: block; font-weight: 700; margin: 12px 0 6px; font-size: 0.92rem; }

  .genre-grid { display: grid; grid-template-columns: repeat(2, 1fr); gap: 8px; margin-top: 10px; }
  .genre-card {
    text-align: left; padding: 12px 10px; border-radius: 14px;
    border: 2px solid transparent; cursor: pointer; color: #fff;
    transition: transform 0.08s ease, box-shadow 0.15s ease, filter 0.15s ease;
    box-shadow: 0 3px 8px rgba(0,0,0,0.1);
  }
  .genre-card[data-cat="harassment"] { background: linear-gradient(135deg, #f97316, #dc2626); }
  .genre-card[data-cat="job"] { background: linear-gradient(135deg, #ea580c, #9a3412); }
  .genre-card[data-cat="compare"] { background: linear-gradient(135deg, #f59e0b, #d97706); }
  .genre-card[data-cat="unsure"] { background: linear-gradient(135deg, #fb923c, #c2410c); }
  .genre-card:not(.active) { opacity: 0.78; filter: saturate(0.8); }
  .genre-card.active {
    opacity: 1; filter: saturate(1.12);
    border-color: #fff;
    box-shadow: 0 0 0 3px #9a3412, 0 6px 14px rgba(194,65,12,0.28);
    transform: translateY(-1px);
  }
  .genre-card .g-icon { font-size: 1.3rem; display: block; margin-bottom: 3px; }
  .genre-card .g-title { font-size: 0.88rem; font-weight: 800; line-height: 1.25; }
  .genre-card .g-sub { font-size: 0.72rem; opacity: 0.94; margin-top: 2px; line-height: 1.25; }

  textarea, input[type="text"], input[type="password"], input[type="file"], select {
    width: 100%; padding: 10px; border: 1px solid var(--border); border-radius: 10px; font-size: 0.96rem; background: #fff;
  }
  textarea { min-height: 96px; resize: vertical; }
  .tabs { display: grid; grid-template-columns: repeat(4, 1fr); gap: 5px; margin-top: 12px; }
  .tab-btn {
    padding: 9px 2px; border: 1px solid var(--border); background: #fff7ed;
    border-radius: 9px; font-size: 0.78rem; font-weight: 700; cursor: pointer; color: #7c2d12;
    display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 2px;
  }
  .tab-btn.active { background: var(--primary); color: #fff; border-color: var(--primary); }
  .tab-btn.locked { opacity: 0.65; background: #f5f5f4; color: #78716c; border-color: #d6d3d1; }
  .tab-lock-badge {
    font-size: 0.64rem; padding: 1px 5px; border-radius: 999px;
    background: #fef3c7; color: #92400e; font-weight: 800;
  }
  .tab-btn.active .tab-lock-badge { background: rgba(255,255,255,0.28); color: #fff; }
  .tab-panel { display: none; margin-top: 10px; }
  .tab-panel.active { display: block; }

  .plan-grid { display: grid; grid-template-columns: repeat(2, 1fr); gap: 8px; margin-top: 8px; }
  .plan-card {
    border: 2px solid transparent; border-radius: 14px; padding: 11px; color: #fff;
    font-size: 0.8rem; line-height: 1.4; box-shadow: 0 3px 8px rgba(0,0,0,0.1);
  }
  .plan-card[data-plan="free"] { background: linear-gradient(135deg, #78716c, #57534e); }
  .plan-card[data-plan="trial"] { background: linear-gradient(135deg, #f59e0b, #d97706); }
  .plan-card[data-plan="pro"] { background: linear-gradient(135deg, #f97316, #ea580c); }
  .plan-card[data-plan="family"] { background: linear-gradient(135deg, #c2410c, #9a3412); }
  .plan-card:not(.active) { opacity: 0.78; }
  .plan-card.active {
    opacity: 1; border-color: #fff;
    box-shadow: 0 0 0 3px #9a3412, 0 6px 14px rgba(194,65,12,0.28);
  }
  .plan-card .price { font-size: 1.08rem; font-weight: 800; margin: 3px 0; }

  .diff-strip {
    background: #fff7ed; border: 1px solid #fdba74; border-radius: 10px;
    padding: 8px 11px; margin-top: 10px; font-size: 0.78rem; color: #7c2d12; font-weight: 700;
  }
  .credit-box {
    background: #fff7ed; border: 1.5px solid #fdba74; border-radius: 12px;
    padding: 11px 13px; margin-top: 10px; font-size: 0.86rem;
  }
  .cost-breakdown { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 8px; }
  .cost-chip {
    background: #fff; border: 1px solid #fed7aa; border-radius: 999px;
    padding: 2px 8px; font-size: 0.76rem; font-weight: 700; color: #7c2d12;
  }
  .policy-note {
    background: #fffbeb; border: 1px solid #fde68a; border-radius: 10px;
    padding: 9px 11px; margin-top: 10px; font-size: 0.79rem; color: #78350f; line-height: 1.5;
  }
  .mask-note {
    background: #fefce8; border: 1px solid #fde047; border-radius: 10px;
    padding: 8px 11px; margin-top: 10px; font-size: 0.78rem; color: #713f12;
  }
  .member-row {
    display: flex; justify-content: space-between; align-items: center; gap: 8px;
    padding: 7px 10px; border: 1px solid #fed7aa; border-radius: 8px; background: #fff; margin-top: 6px; font-size: 0.84rem;
  }
  .check-label {
    display: flex; align-items: flex-start; gap: 10px;
    font-size: 0.9rem; font-weight: 700; color: #7c2d12;
    margin-top: 10px; padding: 10px 12px;
    background: #fff; border: 1.5px solid #fdba74; border-radius: 10px;
    cursor: pointer; line-height: 1.45;
  }
  .check-label input[type="checkbox"] {
    flex: 0 0 24px; width: 24px; height: 24px; min-width: 24px;
    margin: 0; accent-color: #ea580c; cursor: pointer;
    -webkit-appearance: checkbox; appearance: checkbox;
  }
  .disclaimer-label {
    display: flex; align-items: flex-start; gap: 12px;
    margin-top: 14px; padding: 12px;
    background: #fff7ed; border: 1.5px solid #fdba74; border-radius: 12px;
    cursor: pointer; font-weight: 600;
  }
  .disclaimer-label input[type="checkbox"] {
    flex: 0 0 24px; width: 24px; height: 24px; min-width: 24px;
    margin: 2px 0 0; accent-color: #ea580c; cursor: pointer;
    -webkit-appearance: checkbox; appearance: checkbox;
  }
  .disclaimer-label span {
    font-size: 0.86rem; line-height: 1.5; color: #44403c;
  }

  .menu-grid { display: grid; grid-template-columns: repeat(2, 1fr); gap: 8px; margin-bottom: 12px; }
  .menu-item-btn {
    text-align: left; padding: 12px; border-radius: 12px; border: 1.5px solid var(--border);
    background: #fff; color: var(--text); font-size: 0.86rem; font-weight: 800; cursor: pointer;
  }
  .menu-item-btn.active { background: #ffedd5; border-color: var(--primary); color: #9a3412; }
  .menu-panel { display: none; }
  .menu-panel.active { display: block; }

  .legal-table { width: 100%; border-collapse: collapse; margin-top: 8px; font-size: 0.82rem; }
  .legal-table th, .legal-table td {
    border: 1px solid #fed7aa; padding: 8px 10px; text-align: left; vertical-align: top; line-height: 1.45;
  }
  .legal-table th { background: #fff7ed; color: #9a3412; width: 32%; font-weight: 800; }

  .cancel-flow-box {
    display: none; background: #fff7ed; border: 1.5px solid #f97316; border-radius: 12px;
    padding: 13px; margin-top: 10px;
  }
  .reason-radio-list { display: flex; flex-direction: column; gap: 6px; margin-top: 8px; }
  .reason-radio-item {
    display: flex; align-items: center; gap: 8px; background: #fff; border: 1px solid #fed7aa;
    border-radius: 8px; padding: 8px 10px; font-size: 0.86rem; font-weight: 700; cursor: pointer;
  }
  .reason-radio-item input { width: auto; margin: 0; }

  button { padding: 10px 12px; border: none; border-radius: 10px; font-size: 0.92rem; cursor: pointer; font-weight: 700; }
  .btn-primary { background: linear-gradient(135deg, #f97316, #ea580c); color: #fff; }
  .btn-secondary { background: #ffedd5; color: #7c2d12; }
  .btn-danger { background: linear-gradient(135deg, #ef4444, #b91c1c); color: #fff; }
  button:disabled { opacity: 0.45; cursor: not-allowed; }
  #submitBtn { width: 100%; padding: 14px; font-size: 1.02rem; margin-top: 14px; box-shadow: 0 4px 12px rgba(234,88,12,0.25); }
  .rec-box { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
  .rec-timer { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-weight: 900; color: #b91c1c; font-size: 0.92rem; }
  .thumb-grid { display: flex; gap: 8px; flex-wrap: wrap; margin-top: 8px; }
  .thumb { width: 74px; height: 74px; object-fit: cover; border-radius: 8px; border: 1px solid var(--border); cursor: zoom-in; }
  audio { width: 100%; margin-top: 10px; }
  .warn { color: #b00020; font-size: 0.84rem; margin-top: 6px; font-weight: 600; }

  .chip-row { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 8px; }
  .preset-chip {
    padding: 6px 10px; border-radius: 999px; border: 1px solid #fdba74;
    background: #fff7ed; color: #9a3412; font-size: 0.78rem; font-weight: 700; cursor: pointer;
  }
  .preset-chip:hover { background: #ffedd5; }

  .upsell-box {
    display: none; background: #fff1f2; border: 1.5px solid #fb7185; border-radius: 12px;
    padding: 12px 14px; margin-bottom: 10px; color: #881337; font-size: 0.86rem;
  }

  .result-head-row { display: flex; justify-content: space-between; align-items: center; gap: 8px; margin-bottom: 8px; flex-wrap: wrap; }
  .verdict-banner {
    padding: 13px 15px; border-radius: 14px; font-weight: 900; font-size: 1.02rem;
    margin-bottom: 10px; border: 2px solid transparent;
  }
  .verdict-high { background: #fee2e2; color: #7f1d1d; border-color: #ef4444; }
  .verdict-mid { background: #ffedd5; color: #7c2d12; border-color: #f97316; }
  .verdict-low { background: #dcfce7; color: #14532d; border-color: #22c55e; }
  .verdict-neutral { background: #fff7ed; color: #9a3412; border-color: #fb923c; }

  .tldr-box {
    background: #ffffff; border: 2px dashed #ea580c; border-radius: 12px;
    padding: 10px 12px; margin-bottom: 10px; font-size: 0.9rem; font-weight: 700; color: #9a3412;
  }
  .tldr-tag {
    display: inline-block; background: #ea580c; color: #fff; font-size: 0.7rem;
    padding: 2px 8px; border-radius: 99px; margin-right: 6px;
  }

  .sec-card { border-radius: 12px; padding: 12px 13px; margin-bottom: 10px; line-height: 1.65; font-size: 0.91rem; white-space: pre-wrap; border-left: 6px solid #94a3b8; }
  .sec-danger { background: #fef2f2; border-left-color: #dc2626; border-top: 1px solid #fecaca; border-right: 1px solid #fecaca; border-bottom: 1px solid #fecaca; color: #7f1d1d; }
  .sec-point  { background: #fefce8; border-left-color: #eab308; border-top: 1px solid #fef08a; border-right: 1px solid #fef08a; border-bottom: 1px solid #fef08a; color: #713f12; }
  .sec-action { background: #f0fdf4; border-left-color: #16a34a; border-top: 1px solid #bbf7d0; border-right: 1px solid #bbf7d0; border-bottom: 1px solid #bbf7d0; color: #14532d; }
  .sec-compare{ background: #fff7ed; border-left-color: #ea580c; border-top: 1px solid #fed7aa; border-right: 1px solid #fed7aa; border-bottom: 1px solid #fed7aa; color: #7c2d12; }
  .sec-other  { background: #fafaf9; border-left-color: #a8a29e; border-top: 1px solid #e7e5e4; border-right: 1px solid #e7e5e4; border-bottom: 1px solid #e7e5e4; color: #292524; }
  .sec-title  { font-weight: 900; font-size: 0.94rem; margin-bottom: 4px; }

  .company-card {
    background: #fff7ed; border: 1.5px solid #fb923c; border-radius: 12px;
    padding: 11px 13px; margin-bottom: 8px; font-size: 0.88rem;
  }
  .company-card a { color: #c2410c; font-weight: 700; word-break: break-all; }

  .action-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 8px; margin-top: 10px; }
  .action-grid button, .action-grid a { width: 100%; text-align: center; font-size: 0.84rem; padding: 11px 8px; }
  .action-row { display: flex; gap: 8px; flex-wrap: wrap; margin-top: 10px; }

  .contact-item { border-left: 4px solid var(--primary); padding: 8px 12px; margin-bottom: 8px; background: #fff7ed; border-radius: 6px; font-size: 0.86rem; }
  .contact-item.urgent { border-left-color: #dc2626; background: #fef2f2; }
  .contact-item a { color: #c2410c; font-size: 0.8rem; word-break: break-all; }
  .history-toolbar { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-top: 8px; }
  .history-item { border: 1px solid var(--border); border-radius: 8px; padding: 10px; margin-bottom: 8px; background: #fff; cursor: pointer; }
  .history-item:hover { background: #fff7ed; }
  .modal { display: none; position: fixed; inset: 0; background: rgba(0,0,0,0.85); z-index: 999; align-items: center; justify-content: center; padding: 16px; }
  .modal img { max-width: 100%; max-height: 90vh; border-radius: 8px; }

  .camera-modal {
    display: none; position: fixed; inset: 0; background: rgba(28,25,23,0.92); z-index: 1250;
    align-items: center; justify-content: center; padding: 16px;
  }
  .camera-modal-card {
    width: 100%; max-width: 480px; background: #fff; border-radius: 18px;
    padding: 16px; box-shadow: 0 14px 36px rgba(0,0,0,0.35);
  }
  .camera-video {
    width: 100%; max-height: 55vh; border-radius: 12px; background: #1c1917; object-fit: cover;
  }

  .ad-modal {
    display: none; position: fixed; inset: 0; background: rgba(28,25,23,0.92); z-index: 1200;
    align-items: center; justify-content: center; padding: 16px;
  }
  .ad-modal-card {
    width: 100%; max-width: 440px; background: #fff; border-radius: 18px;
    padding: 20px; text-align: center; box-shadow: 0 14px 36px rgba(0,0,0,0.35);
  }
  .ad-creative {
    background: linear-gradient(135deg, #ea580c, #f59e0b); color: #fff;
    border-radius: 14px; padding: 20px 14px; margin: 12px 0;
  }
  .ad-skip-btn {
    width: 100%; padding: 13px; border-radius: 12px; font-size: 0.98rem;
    background: #16a34a; color: #fff; font-weight: 900;
  }

  .float-nav {
    position: fixed; right: 12px; bottom: calc(14px + env(safe-area-inset-bottom, 0px)); z-index: 110;
    display: flex; flex-direction: column; gap: 6px;
  }
  .float-btn {
    padding: 9px 12px; border-radius: 999px; font-size: 0.8rem; font-weight: 800;
    background: #c2410c; color: #fff; box-shadow: 0 4px 12px rgba(194,65,12,0.28);
  }
  .float-btn.sub { background: #f59e0b; color: #292524; }

  .support-mail-card { background: linear-gradient(135deg, #fff7ed, #ffedd5); border: 1.5px solid #fdba74; border-radius: 14px; padding: 15px; }
  .footer { text-align: center; font-size: 0.78rem; color: var(--muted); padding: 12px 0; }
  .footer-links { margin-bottom: 6px; font-size: 0.82rem; }
  .footer-links a { color: #c2410c; text-decoration: none; font-weight: 700; margin: 0 4px; }
  .footer-links a:hover { text-decoration: underline; }

  @media (max-width: 540px) {
    .action-grid { grid-template-columns: 1fr; }
    .menu-grid { grid-template-columns: 1fr; }
    .card { padding: 13px; }
  }
</style>
</head>
<body>

<div class="sticky-bar" id="stickyBar">
  <div class="bar-brand">
    <img src="/icon-192.png?v=__ICON_V__" alt="トラマネ" class="bar-icon">
    <strong>トラマネ</strong>
    <span id="barPlanName" style="opacity:0.96;">無料プラン</span>
    <span id="barDetail" style="color:#ffedd5;"></span>
  </div>
  <div class="badge" id="barBadge">残り 2/2回</div>
</div>

<div class="free-banner-ad" id="freeBannerAd">
  <div class="ad-copy"><span class="ad-tag">PR</span> 広告なしで無制限＆追質問：初月¥500→翌月¥900（いつでも解約可）</div>
  <button type="button" class="ad-cta" id="bannerPlanBtn">プランを見る</button>
</div>

<div class="ad-modal" id="adSkipModal">
  <div class="ad-modal-card">
    <div style="display:flex; justify-content:space-between; align-items:center; font-size:0.82rem; color:#78716c; font-weight:700;">
      <span>スポンサー広告</span>
      <span id="adSkipTimerBadge">20秒後にスキップ可能</span>
    </div>
    <div class="ad-creative">
      <img src="/icon-192.png?v=__ICON_V__" alt="トラマネ" style="width:56px;height:56px;border-radius:14px;object-fit:cover;margin-bottom:8px;background:#ffedd5;">
      <div style="font-size:1.25rem; font-weight:900;">契約・職場の不安をすぐ整理</div>
      <div style="font-size:0.88rem; margin-top:6px; opacity:0.96;">有料プランなら広告なし・音声1分1pt・深掘り追質問</div>
    </div>
    <div class="muted" style="margin-bottom:10px;">判定結果の準備が完了しました。スキップすると表示されます。</div>
    <button type="button" class="ad-skip-btn" id="adSkipBtn" disabled>あと 20 秒でスキップ</button>
  </div>
</div>

<div class="camera-modal" id="cameraModal">
  <div class="camera-modal-card">
    <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:8px;">
      <strong>📷 その場で撮影</strong>
      <button type="button" id="cameraCloseBtn" class="btn-secondary" style="font-size:0.8rem; padding:5px 10px;">閉じる</button>
    </div>
    <video id="cameraVideo" class="camera-video" autoplay playsinline muted></video>
    <div class="action-row">
      <button type="button" id="cameraSnapBtn" class="btn-primary" style="flex:1;">シャッター（追加）</button>
    </div>
  </div>
</div>

<div class="container">
  <div class="removal-notice-box" id="removalNoticeBox">
    <div style="font-weight:900;">🔔 ファミリーグループから削除された通知</div>
    <div id="removalNoticeList"></div>
  </div>

  <div class="quick-test-bar" id="quickTestBar">
    <span class="quick-test-label">🛠 テスト切替：</span>
    <div class="quick-test-btns">
      <button type="button" class="quick-btn test-plan-btn" data-set="free">無料</button>
      <button type="button" class="quick-btn test-plan-btn" data-set="trial">お試し¥500</button>
      <button type="button" class="quick-btn test-plan-btn" data-set="pro">有料¥900</button>
      <button type="button" class="quick-btn test-plan-btn" data-set="family">ファミリー¥2,500</button>
      <button type="button" class="quick-btn reset" id="quickResetBtn">回数リセット</button>
    </div>
  </div>

  <div class="page-tabs">
    <button type="button" class="page-tab-btn active" data-page="analyze">🔍 判定・比較</button>
    <button type="button" class="page-tab-btn" data-page="billing">💳 プラン・招待</button>
    <button type="button" class="page-tab-btn" data-page="menu">☰ メニュー</button>
  </div>

  <div id="page-analyze" class="page-section active">
    <div class="card" id="inputCard">
      <div class="brand-head">
        <img src="/icon-192.png?v=__ICON_V__" alt="トラマネ アイコン" class="brand-icon">
        <div style="min-width:0;">
          <h1>トラブルマネジメント（トラマネ）</h1>
          <div class="muted">選択した相談方法のみで判定・pt消費を行います（他タブの入力と混合しません）</div>
        </div>
      </div>

      <div class="genre-grid" id="genreGrid">
        <button type="button" class="genre-card active" data-cat="harassment">
          <span class="g-icon">🚨</span>
          <div class="g-title">ハラスメント・悪質勧誘</div>
          <div class="g-sub">訪問販売・電話営業・圧のある発言</div>
        </button>
        <button type="button" class="genre-card" data-cat="job">
          <span class="g-icon">🏢</span>
          <div class="g-title">就職・労働契約</div>
          <div class="g-sub">求人票・固定残業・面接の違和感</div>
        </button>
        <button type="button" class="genre-card" data-cat="compare">
          <span class="g-icon">🏷️</span>
          <div class="g-title">他社価格・内容比較</div>
          <div class="g-sub">保険・ウォーターサーバー・通信等</div>
        </button>
        <button type="button" class="genre-card" data-cat="unsure">
          <span class="g-icon">🤔</span>
          <div class="g-title">どっちか迷う相談</div>
          <div class="g-sub">「これって詐欺なの？」日頃のもやもや</div>
        </button>
      </div>

      <div class="diff-strip" id="trialDiffStrip">
        ⚡ 無料（1日2回・300字・画像1枚・20秒広告）→ お試し¥500（月150pt・画像10枚・音声1分1pt・広告なし・翌月¥900自動更新）
      </div>

      <div class="tabs">
        <button type="button" class="tab-btn active" data-tab="text"><span>テキスト</span></button>
        <button type="button" class="tab-btn" data-tab="image"><span>写真・画像</span></button>
        <button type="button" class="tab-btn" data-tab="audio"><span>音声ファイル</span><span class="tab-lock-badge" id="audioTabBadge" style="display:none;">🔒 有料</span></button>
        <button type="button" class="tab-btn" data-tab="record"><span>その場で録音</span><span class="tab-lock-badge" id="recordTabBadge" style="display:none;">🔒 有料</span></button>
      </div>

      <div id="tab-text" class="tab-panel active">
        <label for="mainText">相談内容・契約文面・提案内容（テキストのみ・1pt）</label>
        <textarea id="mainText"></textarea>
        <div class="muted" id="charCount">0文字</div>
      </div>

      <div id="tab-image" class="tab-panel">
        <label for="imageFiles">写真・画像のアップロード（画像のみ・無料1枚／有料最大10枚・5pt/枚）</label>
        <input type="file" id="imageFiles" accept="image/*" multiple>
        <input type="file" id="cameraCaptureInput" accept="image/*" capture="environment" style="display:none;">
        <div class="action-row">
          <button type="button" id="openCameraBtn" class="btn-primary" style="font-size:0.86rem;">📷 その場で撮影</button>
          <button type="button" id="clearImageBtn" class="btn-secondary">画像の選択を解除</button>
        </div>
        <div class="muted" id="imageCountLabel" style="margin-top:4px;">選択中：0枚</div>
        <div id="imageWarn" class="warn"></div>
        <div id="thumbGrid" class="thumb-grid"></div>
        <label for="imageNote">補足メモ（任意・画像判定にのみ付与）</label>
        <textarea id="imageNote"></textarea>
      </div>

      <div id="tab-audio" class="tab-panel">
        <label for="audioFile">音声ファイルのアップロード（音声のみ・1分=1pt切上・30分超は超過分加算）</label>
        <input type="file" id="audioFile" accept="audio/*">
        <div class="action-row">
          <button type="button" id="clearAudioBtn" class="btn-secondary">音声の選択を解除</button>
          <button type="button" id="audioUnlockBtn" class="btn-primary" style="display:none; font-size:0.82rem;">有料プランを見る</button>
        </div>
        <div id="audioWarn" class="warn"></div>
        <div id="audioEst" class="muted"></div>
        <label for="audioNote">補足メモ（任意・音声判定にのみ付与）</label>
        <textarea id="audioNote"></textarea>
      </div>

      <div id="tab-record" class="tab-panel">
        <label>その場で録音する（録音のみ・1分=1pt切上・30分超は超過分加算・自動停止なし）</label>
        <div class="rec-box">
          <button type="button" id="recStartBtn" class="btn-danger">● 録音開始</button>
          <button type="button" id="recStopBtn" class="btn-secondary" disabled>■ 停止</button>
          <button type="button" id="recSaveBtn" class="btn-primary" disabled>💾 録音を保存</button>
          <button type="button" id="recResetBtn" class="btn-secondary" disabled>録音をリセット</button>
          <button type="button" id="recordUnlockBtn" class="btn-primary" style="display:none; font-size:0.82rem;">有料プランを見る</button>
          <span class="rec-timer" id="recTimer">00:00</span>
          <span id="recStatus" class="muted">待機中</span>
        </div>
        <div class="muted" style="margin-top:4px;">※ 「録音を保存」は端末への保存のみでpt消費なし。AI判定に送ったときのみ音声ptを消費します。</div>
        <audio id="audioPreview" controls style="display:none;"></audio>
        <div id="recordWarn" class="warn"></div>
        <div id="recordEst" class="muted"></div>
        <label for="recordNote">補足メモ（任意・録音判定にのみ付与）</label>
        <textarea id="recordNote"></textarea>
      </div>

      <div class="mask-note">
        🛡 <strong>証拠保全・匿名化ヒント：</strong>送信前に、氏名・住所・口座番号・マイナンバー・カード番号などは黒塗りや伏せ字にするのがおすすめです。また、違法に取得した録音・画像データのアップロードはご遠慮ください。
      </div>

      <label class="disclaimer-label" for="disclaimerCheck">
        <input type="checkbox" id="disclaimerCheck">
        <span>利用規約・プライバシーポリシーに同意します。本アプリの判定はAIによる一般的な参考情報であり法的助言ではありません。入力データはAI解析のため外部API（Google Gemini API）へ送信されます。</span>
      </label>

      <button type="button" id="submitBtn" class="btn-primary">選択した方法で判定する</button>
    </div>

    <div class="ad-slot-card" id="freeMidAdSlot">
      <div class="ad-slot-head">PR / スポンサー枠（無料プラン）</div>
      <div class="ad-slot-body">
        <div><strong>契約書・面談の長時間録音</strong>は有料プランへ。広告もすべて非表示になります。</div>
        <button type="button" class="btn-secondary ad-open-billing" style="font-size:0.78rem; padding:6px 10px;">詳細を見る</button>
      </div>
    </div>

    <div class="card" id="loadingCard" style="display:none;">
      <div id="loadingText" class="muted">AIが分析中です。しばらくお待ちください...</div>
    </div>

    <div class="upsell-box" id="creditUpsellBox">
      <div style="font-weight:900; margin-bottom:4px;">💳 今月のクレジット残高が不足しています</div>
      <div id="creditUpsellMsg">追加パック（¥300 / +100pt）で今すぐ判定を続けられます。</div>
      <div class="action-row" id="creditUpsellActions"></div>
    </div>

    <div class="card" id="resultCard" style="display:none;">
      <div class="result-head-row">
        <h2 style="margin:0;">診断結果</h2>
        <button type="button" id="backToInputBtn" class="btn-secondary" style="font-size:0.8rem; padding:6px 10px;">↑ 入力へ戻る</button>
      </div>

      <div id="mismatchBox" style="display:none; margin-bottom:10px; padding:10px; background:#fff3e0; border-radius:8px;">
        <div id="mismatchMsg" style="font-size:0.9rem; margin-bottom:6px;"></div>
        <button type="button" id="mismatchSwitchBtn" class="btn-primary" style="font-size:0.85rem;">推奨ジャンルに切り替える（入力・録音・画像を保持）</button>
      </div>

      <div id="verdictBanner" class="verdict-banner verdict-neutral" style="display:none;"></div>
      <div id="tldrBox" class="tldr-box" style="display:none;"></div>
      <div id="resultSections"></div>

      <div class="ad-slot-card" id="freeResultAdSlot">
        <div class="ad-slot-head">PR / 関連サービス案内（無料プラン）</div>
        <div class="ad-slot-body">
          <div><strong>深掘り追質問・証拠保全メモの強化</strong>は初月¥500（翌月¥900自動更新・いつでも解約可）から。</div>
          <button type="button" class="btn-primary ad-open-billing" style="font-size:0.78rem; padding:6px 10px;">プラン比較</button>
        </div>
      </div>

      <div id="companyBox" style="display:none; margin-top:10px;">
        <h2>🏢 比較時の確認先（公式情報）</h2>
        <div id="companyList"></div>
      </div>

      <div class="action-grid">
        <button type="button" id="copyResultBtn" class="btn-secondary">全文をコピー</button>
        <button type="button" id="copySummaryBtn" class="btn-secondary">短文要約コピー</button>
        <button type="button" id="downloadTxtBtn" class="btn-secondary">証拠メモ保存</button>
      </div>

      <div id="supportBox" style="margin-top:14px;">
        <h2>相談窓口・公的機関のご案内（状況優先）</h2>
        <div id="supportList"></div>
      </div>

      <div id="followupBox" style="margin-top:14px; padding-top:12px; border-top:1px solid var(--border);">
        <h2>深掘り追質問（有料プラン限定・1pt）</h2>
        <div class="muted" id="followupHint"></div>
        <div class="chip-row" id="followupChips"></div>
        <textarea id="followupInput" placeholder="追質問を入力..." style="min-height:68px; margin-top:6px;"></textarea>
        <div class="action-row">
          <button type="button" id="followupBtn" class="btn-primary" style="width:100%;">追質問を送る</button>
        </div>
        <div id="followupHistory" style="margin-top:10px;"></div>
        <div class="action-row" style="margin-top:12px;">
          <button type="button" id="completeQuestionBtn" class="btn-secondary" style="width:100%;">✅ 質問完了（入力・結果をクリア）</button>
        </div>
      </div>
    </div>
  </div>

  <div id="page-billing" class="page-section">
    <div class="card">
      <div class="brand-head" style="margin-bottom:8px;">
        <img src="/icon-192.png?v=__ICON_V__" alt="トラマネ" class="brand-icon">
        <div style="min-width:0;">
          <h1>料金プラン・招待コード</h1>
          <div class="muted">2×2レイアウトでプラン比較・自動更新と解約ルールを確認できます</div>
        </div>
      </div>

      <div class="policy-note">
        <strong>🔄 自動更新・解約について（最終確認事項）：</strong>
        1ヶ月お試しは<strong>初月¥500（1ヶ月分）→ 翌月以降¥900/月で自動更新</strong>、有料プランは<strong>月額¥900</strong>、ファミリーは<strong>月額¥2,500</strong>です。いずれも<strong>いつでも解約可能</strong>で、次回更新日前に解約すれば翌月の請求は発生しません（当月分の残クレジットは期間終了まで利用可）。
      </div>

      <div class="plan-grid" id="planGrid">
        <div class="plan-card" data-plan="free">
          <strong>無料プラン</strong>
          <div class="price">¥0</div>
          1日2回・300文字・画像1枚（広告多め・音声不可）
        </div>
        <div class="plan-card" data-plan="trial">
          <strong>1ヶ月有料お試し</strong>
          <div class="price">初月 ¥500</div>
          月150pt・画像10枚・音声1分1pt・翌月¥900自動更新
        </div>
        <div class="plan-card" data-plan="pro">
          <strong>有料プラン</strong>
          <div class="price">月額 ¥900</div>
          月300pt・画像10枚・音声1分1pt・追質問
        </div>
        <div class="plan-card" data-plan="family">
          <strong>ファミリー・フレンド</strong>
          <div class="price">月額 ¥2,500</div>
          1人月200pt・画像10枚・音声1分1pt・最大4人
        </div>
      </div>

      <div id="trialBanner" class="muted" style="margin-top:10px; display:none; color:#9a3412; font-weight:700;"></div>

      <div class="action-row" id="stripeCheckoutRow" style="display:flex;">
        <button type="button" class="btn-primary stripe-checkout-btn" data-target="trial" style="flex:1 1 180px; font-size:0.84rem;">お試し¥500へ進む</button>
        <button type="button" class="btn-primary stripe-checkout-btn" data-target="pro" style="flex:1 1 180px; font-size:0.84rem;">有料¥900へ進む</button>
        <button type="button" class="btn-secondary stripe-checkout-btn" data-target="family" style="flex:1 1 180px; font-size:0.84rem;">ファミリー¥2,500へ進む</button>
        <button type="button" class="btn-secondary" id="openPortalBtn" style="flex:1 1 180px; font-size:0.84rem; display:none;">契約管理・解約（Portal）</button>
      </div>

      <div class="credit-box" id="creditBox">
        <div style="font-weight:800; color:#9a3412;">📊 月間クレジット枠・消費内訳（選択した相談方法のみで消費）</div>
        <div class="muted" id="creditStatusText" style="margin-top:4px;"></div>
        <div class="cost-breakdown" id="creditBreakdown">
          <span class="cost-chip">テキストのみ：1pt</span>
          <span class="cost-chip">画像のみ：5pt / 枚</span>
          <span class="cost-chip">音声・録音のみ：1分=1pt（切上・30分超加算）</span>
          <span class="cost-chip">追質問：1pt</span>
          <span class="cost-chip">追加パック：¥300 / +100pt</span>
        </div>

        <div id="proAddonBox" style="display:none; margin-top:8px;">
          <label class="check-label">
            <input type="checkbox" id="proAddonConfirmCheck">
            <span>¥300（+100pt）を現在のプラン枠のみに追加課金することに同意します（買い切り・自動更新なし）</span>
          </label>
          <div class="action-row">
            <button type="button" id="buyAddonBtn" class="btn-primary" style="font-size:0.84rem;" disabled>追加パックを購入（¥300 / +100pt）</button>
          </div>
        </div>

        <div id="familyMemberAddonBox" style="display:none; margin-top:8px;">
          <div class="muted" style="font-weight:700; color:#7c2d12;">上限超過時の追加パック申請（オーナー承認後に反映）</div>
          <div class="action-row">
            <button type="button" id="reqMemberPayBtn" class="btn-secondary" style="font-size:0.82rem;">自分が払う（¥300/100pt）を申請</button>
            <button type="button" id="reqOwnerPayBtn" class="btn-secondary" style="font-size:0.82rem;">オーナー払いを依頼</button>
          </div>
          <div id="myPendingReqText" class="muted" style="margin-top:6px;"></div>
        </div>
      </div>

      <div id="trialActionRow" class="action-row" style="display:none;">
        <button type="button" id="startTrialBtn" class="btn-primary" style="width:100%; font-size:0.88rem;">お試し¥500を開始（月150pt・翌月¥900自動更新・いつでも解約可）</button>
      </div>

      <div id="familyJoinBox" class="credit-box" style="display:none;">
        <div style="font-weight:800; color:#9a3412;">👨‍👩‍👧‍👦 招待コードで参加（ファミリー枠・自分含む最大4人・各200pt）</div>
        <div class="action-row" id="familyCreateRow" style="display:none;">
          <button type="button" id="createFamilyBtn" class="btn-secondary" style="font-size:0.84rem;">招待コードを発行（オーナー）</button>
        </div>
        <div class="action-row">
          <input type="text" id="inviteCodeInput" placeholder="招待コード（FAM-XXXXXX）" style="flex:1 1 180px; padding:8px; font-size:0.88rem;">
          <button type="button" id="joinFamilyBtn" class="btn-secondary" style="font-size:0.84rem;">コードで参加</button>
        </div>
      </div>

      <div id="familyOwnerBox" class="credit-box" style="display:none;">
        <div style="display:flex; justify-content:space-between; align-items:center; gap:8px; flex-wrap:wrap;">
          <strong id="familyOwnerTitle">👨‍👩‍👧‍👦 ファミリー管理（最大4人）</strong>
          <button type="button" id="rotateInviteBtn" class="btn-secondary" style="font-size:0.78rem; padding:6px 10px;">コード再発行</button>
        </div>
        <div id="familyPendingRequests"></div>
        <div id="familyMembersList" style="margin-top:6px;"></div>
      </div>

      <div class="policy-note">
        <strong>解約方法：</strong>メニューの「利用規約・免責・解約」または Stripe Customer Portal からいつでも解約手続きが可能です（サポートメール <span id="cancelSupportMail">securitysupport53@gmail.com</span>）。
      </div>
    </div>

    <div class="card" id="testModeInfoCard" style="display:none;">
      <h2>🛠 テスト情報</h2>
      <div class="muted" id="testStatusMsg"></div>
    </div>

    <div class="card">
      <h2>🔐 管理者テストモード</h2>
      <div class="muted" id="adminStatusText">未ログイン（TEST_MODE=false でも管理者キーでテスト切替できます）</div>
      <div class="action-row" id="adminLoginRow">
        <input type="password" id="adminKeyInput" placeholder="管理者キー（ADMIN_KEY）" style="flex:1 1 200px; padding:8px; font-size:0.88rem;">
        <button type="button" id="adminLoginBtn" class="btn-secondary">管理者ログイン</button>
      </div>
      <div class="action-row" id="adminLogoutRow" style="display:none;">
        <button type="button" id="adminLogoutBtn" class="btn-secondary">管理者ログアウト</button>
      </div>
    </div>
  </div>

  <div id="page-menu" class="page-section">
    <div class="card">
      <h1 style="margin-bottom:8px;">☰ メニュー</h1>
      <div class="muted" style="margin-bottom:10px;">履歴・サポート・規約・特商法・プライバシーポリシーをまとめています。</div>
      <div class="menu-grid" id="menuGrid">
        <button type="button" class="menu-item-btn active" data-menu="history">🕘 相談履歴</button>
        <button type="button" class="menu-item-btn" data-menu="support">✉️ 不具合サポート</button>
        <button type="button" class="menu-item-btn" data-menu="pwa">📲 ホーム画面に追加</button>
        <button type="button" class="menu-item-btn" data-menu="rules">📊 ポイント＆証拠保全</button>
        <button type="button" class="menu-item-btn" data-menu="terms">📄 利用規約・免責・解約</button>
        <button type="button" class="menu-item-btn" data-menu="tokusho">⚖️ 特商法表記</button>
        <button type="button" class="menu-item-btn" data-menu="privacy">🔒 プライバシー</button>
        <button type="button" class="menu-item-btn" data-menu="hotlines">☎️ 公的相談窓口</button>
      </div>

      <div id="menu-history" class="menu-panel active">
        <div style="display:flex; justify-content:space-between; align-items:center; gap:8px; flex-wrap:wrap;">
          <h2 style="margin:0;">相談履歴（この端末内のみ）</h2>
          <div style="display:flex; gap:6px;">
            <button type="button" id="exportHistoryBtn" class="btn-secondary" style="font-size:0.78rem; padding:6px 10px;">一括保存</button>
            <button type="button" id="clearHistoryBtn" class="btn-secondary" style="font-size:0.78rem; padding:6px 10px;">履歴を全削除</button>
          </div>
        </div>
        <div class="history-toolbar">
          <select id="historyFilterCat" style="flex:1 1 180px; padding:7px 10px; font-size:0.84rem;">
            <option value="all">すべてのジャンル</option>
            <option value="harassment">🚨 ハラスメント・悪質勧誘</option>
            <option value="job">🏢 就職・労働契約</option>
            <option value="compare">🏷️ 他社価格・内容比較</option>
            <option value="unsure">🤔 どっちか迷う相談（詐欺チェック）</option>
          </select>
          <span class="muted" id="historyCountLabel">0件</span>
        </div>
        <div class="muted" style="margin-top:4px;">※ プライバシー保護のためサーバーには保存されません。ブラウザ削除や機種変更で消える場合があります。</div>
        <div id="historyList" style="margin-top:10px;" class="muted">まだ履歴はありません。</div>
      </div>

      <div id="menu-support" class="menu-panel">
        <div class="support-mail-card">
          <h2 style="margin:0 0 6px;">✉️ 不具合サポートセンター（メール専用）</h2>
          <div class="muted">電話対応はありません。不具合・表示崩れ・判定トラブルは以下のメール窓口へご連絡ください。</div>
          <div style="margin-top:8px; font-weight:700;">宛先：<span id="supportEmailText">securitysupport53@gmail.com</span></div>
          <div class="action-grid">
            <a id="supportMailtoLink" href="mailto:securitysupport53@gmail.com" class="btn-primary" style="text-decoration:none; display:inline-block;">メールを開く</a>
            <button type="button" id="copySupportMailBtn" class="btn-secondary">報告テンプレコピー</button>
            <button type="button" id="scrollTopBtn2" class="btn-secondary">上へ戻る</button>
          </div>
        </div>
      </div>

      <div id="menu-pwa" class="menu-panel">
        <h2>📲 スマホのホーム画面に追加方法</h2>
        <div class="contact-item">
          <strong>iPhone / iPad（Safari）</strong>
          <div class="muted">画面下の共有ボタン（□↑）→「ホーム画面に追加」→「追加」でアプリのように起動できます。</div>
        </div>
        <div class="contact-item">
          <strong>Android（Chrome）</strong>
          <div class="muted">右上のメニュー（⋮）→「ホーム画面に追加」または「アプリをインストール」を選択します。</div>
        </div>
      </div>

      <div id="menu-rules" class="menu-panel">
        <h2>📊 ポイント消費ルール＆証拠保全ガイド</h2>
        <div class="cost-breakdown" style="margin-bottom:10px;">
          <span class="cost-chip">テキストのみ：1pt</span>
          <span class="cost-chip">画像のみ：5pt / 枚（無料1枚・有料10枚）</span>
          <span class="cost-chip">音声・録音のみ：1分=1pt切上・30分超加算</span>
          <span class="cost-chip">追質問：1pt</span>
          <span class="cost-chip">追加パック：¥300 / +100pt</span>
        </div>
        <div class="mask-note">
          🛡 <strong>匿名化・証拠保全：</strong>送信前に氏名・住所・口座番号・マイナンバー・カード番号などは黒塗りや伏せ字にしてください。録音データの「端末保存」はptを消費しません。
        </div>
      </div>

      <div id="menu-terms" class="menu-panel">
        <h2>📄 利用規約・免責・解約</h2>
        <div class="policy-note">
          <strong>1. 免責事項（非弁行為の回避）</strong><br>
          本アプリはAIによる一般的な情報整理・注意ポイントの提示を目的としており、弁護士法上の法律相談・法的助言・代理交渉・価格保証を行うものではありません。回答の正確性・完全性を保証せず、最終判断は公的窓口や専門家へご確認ください。<br><br>
          <strong>2. 禁止事項</strong><br>
          ・違法に取得した録音・画像データ、他人の個人情報・営業秘密を無断でアップロードする行為<br>
          ・本アプリの出力を用いて第三者を誹謗中傷・名誉毀損する行為、不正アクセス・リバースエンジニアリング<br><br>
          <strong>3. 損害賠償責任の上限</strong><br>
          本アプリの利用に関連してユーザーに損害が生じた場合でも、運営者の責任は故意・重過失がある場合を除き、当該ユーザーが直近1ヶ月間に支払った利用料金の総額を上限とします。<br><br>
          <strong>4. 料金・自動更新・解約</strong><br>
          お試し初月¥500→翌月¥900自動更新、有料月額¥900、ファミリー月額¥2,500（最大4人・各200pt）。次回更新日前の解約で翌月請求は発生しません。相談履歴は端末内（localStorage）のみに保存されます。
        </div>

        <div id="cancelSection" style="margin-top:12px;">
          <div class="muted" id="cancelPlanStatus" style="font-weight:700; color:#7c2d12;"></div>
          <div class="action-row">
            <button type="button" id="openCancelConfirmBtn" class="btn-danger">プランを解約する</button>
          </div>

          <div class="cancel-flow-box" id="cancelStep1">
            <div style="font-weight:900; color:#9a3412;">本当に解約しますか？</div>
            <div class="muted" style="margin-top:4px;">解約すると次回更新以降の自動請求は停止され、無料プランへ切り替わります。</div>
            <div class="action-row">
              <button type="button" id="confirmCancelYesBtn" class="btn-danger" style="font-size:0.84rem;">はい、解約理由へ進む</button>
              <button type="button" id="cancelAbortBtn" class="btn-secondary" style="font-size:0.84rem;">やめる</button>
            </div>
          </div>

          <div class="cancel-flow-box" id="cancelStep2">
            <div style="font-weight:900; color:#9a3412;">解約理由をお聞かせください</div>
            <div class="reason-radio-list" id="cancelReasonList">
              <label class="reason-radio-item"><input type="radio" name="cancelReason" value="料金が高い"> 料金が高い</label>
              <label class="reason-radio-item"><input type="radio" name="cancelReason" value="利用頻度が低い"> 利用頻度が低い</label>
              <label class="reason-radio-item"><input type="radio" name="cancelReason" value="期待した精度・機能と違った"> 期待した精度・機能と違った</label>
              <label class="reason-radio-item"><input type="radio" name="cancelReason" value="音声・ポイント制が合わなかった"> 音声・ポイント制が合わなかった</label>
              <label class="reason-radio-item"><input type="radio" name="cancelReason" value="その他"> その他</label>
            </div>
            <label for="cancelOtherText" style="margin-top:10px;">その他の理由・ご意見（任意／「その他」の場合は記入推奨）</label>
            <textarea id="cancelOtherText" placeholder="改善してほしい点や解約理由をご記入ください..." style="min-height:64px;"></textarea>
            <div class="action-row">
              <button type="button" id="submitCancelBtn" class="btn-danger" style="font-size:0.84rem;">理由を送信して解約を確定</button>
              <button type="button" id="cancelAbortBtn2" class="btn-secondary" style="font-size:0.84rem;">やめる</button>
            </div>
          </div>
        </div>
      </div>

      <div id="menu-tokusho" class="menu-panel">
        <h2>⚖️ 特定商取引法に基づく表記</h2>
        <table class="legal-table">
          <tr><th>販売業者・運営責任者</th><td id="tokushoName">トラブルマネジメント運営事務局</td></tr>
          <tr><th>所在地</th><td id="tokushoAddress">請求があった場合、遅滞なく開示いたします</td></tr>
          <tr><th>電話番号</th><td id="tokushoTel">請求があった場合、遅滞なく開示いたします</td></tr>
          <tr><th>メールアドレス</th><td id="tokushoMail">securitysupport53@gmail.com</td></tr>
          <tr><th>販売価格</th><td>無料プラン：¥0<br>1ヶ月有料お試し：初月¥500（翌月以降¥900/月）<br>有料プラン：月額¥900<br>ファミリー・フレンド：月額¥2,500<br>追加パック：100pt ¥300（税込）</td></tr>
          <tr><th>商品代金以外の必要料金</th><td>インターネット接続料金・通信料金（お客様負担）</td></tr>
          <tr><th>支払方法・時期</th><td>クレジットカード決済（Stripe）。サブスクリプションは申込時および毎月の更新日に課金されます。</td></tr>
          <tr><th>サービス提供時期</th><td>決済完了後、直ちにご利用いただけます。</td></tr>
          <tr><th>解約・自動更新</th><td>メニュー「利用規約・免責・解約」または Stripe Customer Portal よりいつでも解約可能です。</td></tr>
          <tr><th>返品・返金</th><td>デジタルサービスの性質上、決済完了後の返品・返金はお受けしておりません。</td></tr>
        </table>
      </div>

      <div id="menu-privacy" class="menu-panel">
        <h2>🔒 プライバシーポリシー</h2>
        <div class="policy-note">
          <strong>1. 取得する情報と利用目的</strong><br>
          本アプリは、利用回数・月間クレジット・ファミリー管理・解約理由の集計のため、Cookieによる匿名ユーザーID、利用履歴（回数・pt消費）、解約アンケート内容をサーバー内DBに保存します。<br><br>
          <strong>2. 相談履歴の保存先</strong><br>
          相談内容および診断結果の履歴は、プライバシー保護のため<strong>ご利用の端末内（ブラウザのlocalStorage）のみ</strong>に保存され、運営サーバーには保存されません。<br><br>
          <strong>3. 外部APIへのデータ送信（重要）</strong><br>
          判定処理を行うため、ユーザーが入力・送信したテキスト・画像・音声データは、<strong>Google Gemini API（Google LLC）</strong>へ送信されます。決済処理には <strong>Stripe</strong> を利用します。<br><br>
          <strong>4. 広告配信について（Google AdSense）</strong><br>
          本サイトでは、第三者配信の広告サービス（Google AdSense）を利用する場合があります。Googleなどの第三者配信事業者は、ユーザーの過去のアクセス情報（Cookie）に基づいて広告を配信することがあります。ユーザーは広告設定からパーソナライズ広告を無効にできます。<br><br>
          <strong>5. お問い合わせ・削除請求</strong><br>
          データの取り扱いや削除に関するお問い合わせは <span id="privacySupportMail">securitysupport53@gmail.com</span> までご連絡ください。
        </div>
      </div>

      <div id="menu-hotlines" class="menu-panel">
        <h2>☎️ 公的相談窓口一覧</h2>
        <div class="contact-item urgent"><strong>警察相談専用電話（詐欺・不審連絡）</strong>：#9110</div>
        <div class="contact-item"><strong>消費者ホットライン（契約・勧誘）</strong>：188</div>
        <div class="contact-item"><strong>労働条件相談ほっとライン</strong>：0120-811-610</div>
        <div class="contact-item"><strong>法テラス</strong>：0570-078374</div>
      </div>
    </div>
  </div>

  <div class="footer">
    <div class="footer-links">
      <a href="/about">トラマネとは</a>｜
      <a href="/guide">使い方ガイド</a>｜
      <a href="/cases">よくある相談事例</a>｜
      <a href="/faq">FAQ</a>｜
      <a href="/hotlines">公的相談窓口</a>
    </div>
    © トラブルマネジメント（トラマネ） / 免責：AI参考判定であり法的助言・価格保証ではありません
  </div>
</div>

<div class="float-nav">
  <button type="button" class="float-btn sub" id="floatToResultBtn" style="display:none;">↓ 結果</button>
  <button type="button" class="float-btn" id="floatToTopBtn">↑ 上へ</button>
</div>

<div id="imgModal" class="modal">
  <img id="modalImg" src="" alt="拡大画像">
</div>

<script>
  const HISTORY_KEY = "toramane_history_v1";
  const PAID_MAX_IMAGES = 10;
  let currentStatus = null;
  let currentCategory = "harassment";
  let lastResultText = "";
  let lastCategory = "harassment";
  let activeTab = "text";
  let followupTurns = [];
  let selectedImageFiles = [];

  let mediaRecorder = null;
  let recordedChunks = [];
  let recordedBlob = null;
  let recordedSeconds = 0;
  let uploadedAudioSeconds = 0;
  let recTimerInterval = null;
  let recStartedAt = 0;

  let cameraStream = null;

  let pendingAdToken = null;
  let pendingAdCategory = "harassment";
  let adEndTimestamp = 0;
  let adTimerInterval = null;

  const followupPresets = {
    harassment: [
      "相手への角が立たない断り方・返信文面を作って",
      "証拠として残すべき記録・スクショのポイントは？",
      "クーリング・オフや契約解除の一般的な確認手順は？"
    ],
    job: [
      "入社前に確認すべき質問リストを作って",
      "固定残業代や契約書で確認すべき点はどこ？",
      "辞退・条件確認するときの文面案を出して"
    ],
    compare: [
      "見落としやすいオプション・違約金はどれ？",
      "他社と比較するときに見るべき条件は？",
      "条件確認で使える一言を教えて"
    ],
    unsure: [
      "詐欺・フィッシングの典型パターンと似ている点は？",
      "念のため確認すべき公的窓口・手順は？",
      "万が一URLを開いてしまった場合の一般的な対処は？"
    ]
  };

  function escapeHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function safeHttpUrl(url) {
    try {
      const u = new URL(url);
      return (u.protocol === "https:" || u.protocol === "http:") ? u.href : "";
    } catch {
      return "";
    }
  }

  function formatMMSS(sec) {
    const s = Math.max(0, Math.floor(sec));
    const m = Math.floor(s / 60);
    const r = s % 60;
    return `${String(m).padStart(2, "0")}:${String(r).padStart(2, "0")}`;
  }

  function estimateAudioPt(seconds) {
    const sec = Math.max(0, Number(seconds || 0));
    if (sec <= 1800) return Math.max(1, Math.ceil(sec / 60));
    const overPt = Math.max(1, Math.ceil((sec - 1800) / 60));
    return 30 + overPt;
  }

  if ("serviceWorker" in navigator) {
    window.addEventListener("load", () => {
      navigator.serviceWorker.register("/sw.js?v=__ICON_V__").catch(() => {});
    });
  }

  const categoryLabels = {
    harassment: "🚨 ハラスメント・悪質勧誘",
    job: "🏢 就職・労働契約",
    compare: "🏷️ 他社価格・内容比較",
    unsure: "🤔 どっちか迷う相談（詐欺チェック）"
  };

  const stickyBar = document.getElementById("stickyBar");
  const freeBannerAd = document.getElementById("freeBannerAd");

  function syncHeaderPadding() {
    const barH = stickyBar ? stickyBar.getBoundingClientRect().height : 40;
    const isFree = !(currentStatus && currentStatus.is_paid);
    const adH = (isFree && freeBannerAd) ? freeBannerAd.getBoundingClientRect().height : 0;
    if (freeBannerAd) freeBannerAd.style.top = `${Math.round(barH)}px`;
    document.body.style.paddingTop = `${Math.round(barH + adH + 14)}px`;
  }
  if (window.ResizeObserver) {
    const ro = new ResizeObserver(syncHeaderPadding);
    if (stickyBar) ro.observe(stickyBar);
    if (freeBannerAd) ro.observe(freeBannerAd);
  }
  window.addEventListener("resize", syncHeaderPadding);

  const mainText = document.getElementById("mainText");
  const charCount = document.getElementById("charCount");
  const imageFilesInput = document.getElementById("imageFiles");
  const cameraCaptureInput = document.getElementById("cameraCaptureInput");
  const openCameraBtn = document.getElementById("openCameraBtn");
  const cameraModal = document.getElementById("cameraModal");
  const cameraVideo = document.getElementById("cameraVideo");
  const cameraSnapBtn = document.getElementById("cameraSnapBtn");
  const cameraCloseBtn = document.getElementById("cameraCloseBtn");
  const imageCountLabel = document.getElementById("imageCountLabel");
  const thumbGrid = document.getElementById("thumbGrid");
  const imageWarn = document.getElementById("imageWarn");
  const imageNote = document.getElementById("imageNote");
  const audioFileInput = document.getElementById("audioFile");
  const audioWarn = document.getElementById("audioWarn");
  const audioEst = document.getElementById("audioEst");
  const audioNote = document.getElementById("audioNote");
  const recordNote = document.getElementById("recordNote");
  const recordWarn = document.getElementById("recordWarn");
  const recordEst = document.getElementById("recordEst");
  const recStartBtn = document.getElementById("recStartBtn");
  const recStopBtn = document.getElementById("recStopBtn");
  const recSaveBtn = document.getElementById("recSaveBtn");
  const recResetBtn = document.getElementById("recResetBtn");
  const recTimer = document.getElementById("recTimer");
  const recStatus = document.getElementById("recStatus");
  const audioPreview = document.getElementById("audioPreview");
  const submitBtn = document.getElementById("submitBtn");
  const disclaimerCheck = document.getElementById("disclaimerCheck");
  const loadingCard = document.getElementById("loadingCard");
  const loadingText = document.getElementById("loadingText");
  const creditUpsellBox = document.getElementById("creditUpsellBox");
  const creditUpsellMsg = document.getElementById("creditUpsellMsg");
  const creditUpsellActions = document.getElementById("creditUpsellActions");
  const resultCard = document.getElementById("resultCard");
  const verdictBanner = document.getElementById("verdictBanner");
  const tldrBox = document.getElementById("tldrBox");
  const resultSections = document.getElementById("resultSections");
  const companyBox = document.getElementById("companyBox");
  const companyList = document.getElementById("companyList");
  const mismatchBox = document.getElementById("mismatchBox");
  const mismatchMsg = document.getElementById("mismatchMsg");
  const mismatchSwitchBtn = document.getElementById("mismatchSwitchBtn");
  const supportList = document.getElementById("supportList");
  const imgModal = document.getElementById("imgModal");
  const modalImg = document.getElementById("modalImg");
  const adSkipModal = document.getElementById("adSkipModal");
  const adSkipBtn = document.getElementById("adSkipBtn");
  const adSkipTimerBadge = document.getElementById("adSkipTimerBadge");
  const floatToResultBtn = document.getElementById("floatToResultBtn");
  const followupHistoryEl = document.getElementById("followupHistory");
  const followupChipsEl = document.getElementById("followupChips");
  const proAddonConfirmCheck = document.getElementById("proAddonConfirmCheck");
  const buyAddonBtn = document.getElementById("buyAddonBtn");

  function switchPage(pageName) {
    document.querySelectorAll(".page-tab-btn").forEach(b => b.classList.toggle("active", b.dataset.page === pageName));
    document.querySelectorAll(".page-section").forEach(s => s.classList.toggle("active", s.id === "page-" + pageName));
    window.scrollTo({ top: 0, behavior: "smooth" });
  }
  document.querySelectorAll(".page-tab-btn").forEach(btn => {
    btn.addEventListener("click", () => switchPage(btn.dataset.page));
  });
  document.querySelectorAll(".menu-item-btn").forEach(btn => {
    btn.addEventListener("click", () => {
      const target = btn.dataset.menu;
      document.querySelectorAll(".menu-item-btn").forEach(b => b.classList.toggle("active", b.dataset.menu === target));
      document.querySelectorAll(".menu-panel").forEach(p => p.classList.toggle("active", p.id === "menu-" + target));
    });
  });
  document.getElementById("bannerPlanBtn").addEventListener("click", () => switchPage("billing"));
  document.querySelectorAll(".ad-open-billing").forEach(btn => {
    btn.addEventListener("click", () => switchPage("billing"));
  });
  document.getElementById("audioUnlockBtn").addEventListener("click", () => switchPage("billing"));
  document.getElementById("recordUnlockBtn").addEventListener("click", () => switchPage("billing"));

  document.querySelectorAll(".stripe-checkout-btn").forEach(btn => {
    btn.addEventListener("click", async () => {
      const target = btn.dataset.target;
      const fd = new FormData();
      fd.append("target", target);
      const res = await fetch("/api/billing/checkout", { method: "POST", body: fd, credentials: "same-origin" });
      const data = await res.json();
      if (data.checkout_url) {
        window.location.href = data.checkout_url;
      } else {
        alert(data.error || "Stripe決済画面を開けませんでした（本番公開時にStripeキーとPrice IDを設定してください）。");
      }
    });
  });

  document.getElementById("openPortalBtn").addEventListener("click", async () => {
    const res = await fetch("/api/billing/portal", { method: "POST", credentials: "same-origin" });
    const data = await res.json();
    if (data.portal_url) {
      window.location.href = data.portal_url;
    } else {
      alert(data.error || "契約管理画面を開けませんでした。");
    }
  });

  const cancelStep1 = document.getElementById("cancelStep1");
  const cancelStep2 = document.getElementById("cancelStep2");
  function resetCancelFlow() {
    cancelStep1.style.display = "none";
    cancelStep2.style.display = "none";
    document.querySelectorAll('input[name="cancelReason"]').forEach(r => { r.checked = false; });
    document.getElementById("cancelOtherText").value = "";
  }
  document.getElementById("openCancelConfirmBtn").addEventListener("click", async () => {
    if (currentStatus && currentStatus.stripe_enabled && currentStatus.has_stripe_customer) {
      const res = await fetch("/api/billing/portal", { method: "POST", credentials: "same-origin" });
      const data = await res.json();
      if (data.portal_url) {
        window.location.href = data.portal_url;
        return;
      }
    }
    if (!currentStatus || !currentStatus.is_paid) {
      alert("現在ご利用中の有料プランはありません。");
      return;
    }
    resetCancelFlow();
    cancelStep1.style.display = "block";
  });
  document.getElementById("confirmCancelYesBtn").addEventListener("click", () => {
    cancelStep1.style.display = "none";
    cancelStep2.style.display = "block";
  });
  document.getElementById("cancelAbortBtn").addEventListener("click", resetCancelFlow);
  document.getElementById("cancelAbortBtn2").addEventListener("click", resetCancelFlow);

  document.getElementById("submitCancelBtn").addEventListener("click", async () => {
    const selected = document.querySelector('input[name="cancelReason"]:checked');
    if (!selected) {
      alert("解約理由を1つ選択してください。");
      return;
    }
    const reason = selected.value;
    const otherText = document.getElementById("cancelOtherText").value.trim();
    if (reason === "その他" && !otherText) {
      alert("「その他」を選んだ場合は理由をご記入ください。");
      return;
    }
    const fd = new FormData();
    fd.append("reason", reason);
    fd.append("other_text", otherText);
    const res = await fetch("/api/plan/cancel", { method: "POST", body: fd, credentials: "same-origin" });
    const data = await res.json();
    alert(data.message || data.error);
    resetCancelFlow();
    await refreshStatus();
  });

  function renderFollowupChips(category) {
    followupChipsEl.innerHTML = "";
    const list = followupPresets[category] || followupPresets.unsure;
    list.forEach(q => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "preset-chip";
      btn.textContent = q;
      btn.addEventListener("click", () => {
        document.getElementById("followupInput").value = q;
        document.getElementById("followupInput").focus();
      });
      followupChipsEl.appendChild(btn);
    });
  }

  function getMaxImagesForCurrentPlan() {
    return (currentStatus && currentStatus.is_paid) ? PAID_MAX_IMAGES : 1;
  }

  function renderImageThumbs(files) {
    thumbGrid.innerHTML = "";
    imageCountLabel.textContent = `選択中：${files.length}枚（目安 ${files.length * 5}pt）`;
    for (const f of files) {
      const img = document.createElement("img");
      img.className = "thumb";
      img.src = URL.createObjectURL(f);
      img.addEventListener("click", () => {
        modalImg.src = img.src;
        imgModal.style.display = "flex";
      });
      thumbGrid.appendChild(img);
    }
  }

  function validateAndRenderImages(files) {
    selectedImageFiles = Array.from(files || []);
    imageWarn.textContent = "";
    const maxImages = getMaxImagesForCurrentPlan();
    if (selectedImageFiles.length > maxImages) {
      imageWarn.textContent = (currentStatus && currentStatus.is_paid)
        ? `有料プランの画像は最大${PAID_MAX_IMAGES}枚までです（送信時は先頭${maxImages}枚を超えるとエラーになります）。`
        : "無料プランは画像1枚までです（有料プランなら最大10枚まで対応）。";
    }
    for (const f of selectedImageFiles) {
      if (f.size > 10 * 1024 * 1024) {
        imageWarn.textContent = `「${f.name}」は10MBを超えています。送信時に自動圧縮を試みますが、失敗する場合は分割してください。`;
      }
    }
    renderImageThumbs(selectedImageFiles);
  }

  function stopCameraStream() {
    if (cameraStream) {
      cameraStream.getTracks().forEach(t => t.stop());
      cameraStream = null;
    }
    cameraVideo.srcObject = null;
    cameraModal.style.display = "none";
  }

  openCameraBtn.addEventListener("click", async () => {
    const isMobile = /iPhone|iPad|iPod|Android/i.test(navigator.userAgent || "");
    if (isMobile) {
      cameraCaptureInput.value = "";
      cameraCaptureInput.click();
      return;
    }
    if (navigator.mediaDevices && navigator.mediaDevices.getUserMedia) {
      try {
        cameraStream = await navigator.mediaDevices.getUserMedia({
          video: { facingMode: { ideal: "environment" } },
          audio: false,
        });
        cameraVideo.srcObject = cameraStream;
        cameraModal.style.display = "flex";
        return;
      } catch {}
    }
    cameraCaptureInput.value = "";
    cameraCaptureInput.click();
  });

  cameraCloseBtn.addEventListener("click", stopCameraStream);

  cameraSnapBtn.addEventListener("click", async () => {
    if (!cameraVideo.videoWidth || !cameraVideo.videoHeight) return;
    const canvas = document.createElement("canvas");
    canvas.width = cameraVideo.videoWidth;
    canvas.height = cameraVideo.videoHeight;
    const ctx = canvas.getContext("2d");
    ctx.drawImage(cameraVideo, 0, 0, canvas.width, canvas.height);
    const blob = await new Promise(resolve => canvas.toBlob(resolve, "image/jpeg", 0.88));
    if (!blob) return;
    const file = new File([blob], `camera_${Date.now()}.jpg`, { type: "image/jpeg" });
    validateAndRenderImages([...selectedImageFiles, file]);
    stopCameraStream();
  });

  cameraCaptureInput.addEventListener("change", () => {
    const shots = Array.from(cameraCaptureInput.files || []);
    if (!shots.length) return;
    validateAndRenderImages([...selectedImageFiles, ...shots]);
  });

  function captureDraftSnapshot() {
    return {
      tab: activeTab,
      text: mainText.value,
      imageNote: imageNote.value,
      audioNote: audioNote.value,
      recordNote: recordNote.value,
      images: [...selectedImageFiles],
      audioFile: (audioFileInput.files && audioFileInput.files[0]) || null,
      uploadedAudioSeconds,
      recordedBlob,
      recordedSeconds,
    };
  }

  function restoreDraftSnapshot(snap) {
    if (!snap) return;
    mainText.value = snap.text || "";
    imageNote.value = snap.imageNote || "";
    audioNote.value = snap.audioNote || "";
    recordNote.value = snap.recordNote || "";

    if (snap.images && snap.images.length > 0) {
      validateAndRenderImages(snap.images);
    }
    if (snap.audioFile && typeof DataTransfer !== "undefined") {
      try {
        const dt = new DataTransfer();
        dt.items.add(snap.audioFile);
        audioFileInput.files = dt.files;
        uploadedAudioSeconds = snap.uploadedAudioSeconds || 0;
        if (uploadedAudioSeconds > 0) {
          audioEst.textContent = `推定長さ：約${(uploadedAudioSeconds / 60).toFixed(1)}分 → 音声消費目安 ${estimateAudioPt(uploadedAudioSeconds)}pt`;
        }
      } catch {}
    }
    if (snap.recordedBlob) {
      recordedBlob = snap.recordedBlob;
      recordedSeconds = snap.recordedSeconds || 0;
      audioPreview.src = URL.createObjectURL(recordedBlob);
      audioPreview.style.display = "block";
      recTimer.textContent = formatMMSS(recordedSeconds);
      recordEst.textContent = `録音長さ：約${(recordedSeconds / 60).toFixed(1)}分 → 音声消費目安 ${estimateAudioPt(recordedSeconds)}pt`;
      recSaveBtn.disabled = false;
      recResetBtn.disabled = false;
      recStatus.textContent = "録音データを保持中（移行済み）";
    }
    if (snap.tab) {
      document.querySelectorAll(".tab-btn").forEach(b => b.classList.toggle("active", b.dataset.tab === snap.tab));
      document.querySelectorAll(".tab-panel").forEach(p => p.classList.toggle("active", p.id === "tab-" + snap.tab));
      activeTab = snap.tab;
    }
    updateCharCount();
  }

  function clearAllInputs() {
    stopCameraStream();
    mainText.value = "";
    imageNote.value = "";
    audioNote.value = "";
    recordNote.value = "";
    imageFilesInput.value = "";
    cameraCaptureInput.value = "";
    selectedImageFiles = [];
    imageCountLabel.textContent = "選択中：0枚";
    thumbGrid.innerHTML = "";
    imageWarn.textContent = "";
    audioFileInput.value = "";
    audioWarn.textContent = "";
    audioEst.textContent = "";
    uploadedAudioSeconds = 0;
    recordWarn.textContent = "";
    recordEst.textContent = "";
    creditUpsellBox.style.display = "none";
    resetRecording();
    updateCharCount();
  }

  function clearResultView() {
    lastResultText = "";
    followupTurns = [];
    followupHistoryEl.innerHTML = "";
    document.getElementById("followupInput").value = "";
    mismatchBox.style.display = "none";
    verdictBanner.style.display = "none";
    tldrBox.style.display = "none";
    resultSections.innerHTML = "";
    companyList.innerHTML = "";
    companyBox.style.display = "none";
    supportList.innerHTML = "";
    resultCard.style.display = "none";
    floatToResultBtn.style.display = "none";
  }

  document.getElementById("completeQuestionBtn").addEventListener("click", () => {
    const ok = confirm("本当にOKですか？\n質問方法（入力・画像・音声・録音）と判定結果を画面から削除します。\n※ 相談履歴からはいつでも確認できます。");
    if (!ok) return;
    clearAllInputs();
    clearResultView();
    document.getElementById("inputCard").scrollIntoView({ behavior: "smooth" });
  });

  function setCategory(cat, preserveSnapshot = null) {
    currentCategory = cat;
    document.querySelectorAll(".genre-card").forEach(c => {
      c.classList.toggle("active", c.dataset.cat === cat);
    });
    clearAllInputs();
    if (preserveSnapshot) {
      restoreDraftSnapshot(preserveSnapshot);
    }
    applyPlaceholders();
    renderFollowupChips(cat);
  }
  document.querySelectorAll(".genre-card").forEach(card => {
    card.addEventListener("click", () => setCategory(card.dataset.cat));
  });

  document.querySelectorAll(".tab-btn").forEach(btn => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".tab-btn").forEach(b => b.classList.remove("active"));
      document.querySelectorAll(".tab-panel").forEach(p => p.classList.remove("active"));
      btn.classList.add("active");
      activeTab = btn.dataset.tab;
      document.getElementById("tab-" + activeTab).classList.add("active");
    });
  });

  const placeholders = {
    harassment: {
      main: "例：玄関先で『今日契約しないと損』と強く迫られています。",
      image: "例：訪問販売の契約書や威圧的なLINE画面のスクショ・写真です。",
      audio: "例：営業電話の録音です（1分=1pt切上・30分超は超過分加算）。",
      record: "例：面談や通話の録音です（自動停止なし）。"
    },
    job: {
      main: "例：月給25万円（固定残業代60時間分を含む）と書かれていますが、超過分の記載がありません。",
      image: "例：求人票や雇用契約書・労働条件通知書の写真です。",
      audio: "例：面接・オファー面談の録音です（1分=1pt切上）。",
      record: "例：面談中に録った音声です（自動停止なし）。"
    },
    compare: {
      main: "例：ウォーターサーバーを月額4,200円（3年縛り）で提案されました。同等条件で他社と比較してほしい。",
      image: "例：保険・光回線・サーバー等の見積書やパンフレットの写真です。",
      audio: "例：プラン説明の録音です（1分=1pt切上）。",
      record: "例：営業担当者の説明録音です（自動停止なし）。"
    },
    unsure: {
      main: "例：『未払い料金があります』とSMSが来ました。これって詐欺なの？少しモヤもやしています。",
      image: "例：不審なSMS・DM・請求画面のスクショ・写真です。",
      audio: "例：怪しい勧誘や折り返し通話の録音です（1分=1pt切上）。",
      record: "例：違和感があった場面の録音です。"
    }
  };
  function applyPlaceholders() {
    const p = placeholders[currentCategory] || placeholders.harassment;
    mainText.placeholder = p.main;
    imageNote.placeholder = p.image;
    audioNote.placeholder = p.audio;
    recordNote.placeholder = p.record;
  }
  applyPlaceholders();
  renderFollowupChips(currentCategory);

  function updateCharCount() {
    const len = mainText.value.length;
    const isFree = currentStatus && !currentStatus.is_paid;
    charCount.textContent = isFree ? `${len} / 300文字（無料プラン上限）` : `${len}文字`;
    charCount.style.color = (isFree && len > 300) ? "#b00020" : "#78716c";
  }
  mainText.addEventListener("input", updateCharCount);

  async function optimizeImageFile(file, maxDim = 1600) {
    if (!file.type.startsWith("image/") || file.size < 1.5 * 1024 * 1024) return file;
    try {
      const bitmap = await createImageBitmap(file);
      const scale = Math.min(1, maxDim / Math.max(bitmap.width, bitmap.height));
      if (scale >= 1) return file;
      const canvas = document.createElement("canvas");
      canvas.width = Math.round(bitmap.width * scale);
      canvas.height = Math.round(bitmap.height * scale);
      const ctx = canvas.getContext("2d");
      ctx.drawImage(bitmap, 0, 0, canvas.width, canvas.height);
      const blob = await new Promise(resolve => canvas.toBlob(resolve, "image/jpeg", 0.85));
      if (!blob) return file;
      return new File([blob], file.name.replace(/\.[^.]+$/, "") + ".jpg", { type: "image/jpeg" });
    } catch {
      return file;
    }
  }

  imageFilesInput.addEventListener("change", () => {
    validateAndRenderImages(imageFilesInput.files);
  });
  imgModal.addEventListener("click", () => { imgModal.style.display = "none"; });
  document.getElementById("clearImageBtn").addEventListener("click", () => {
    imageFilesInput.value = "";
    cameraCaptureInput.value = "";
    selectedImageFiles = [];
    imageCountLabel.textContent = "選択中：0枚";
    thumbGrid.innerHTML = "";
    imageWarn.textContent = "";
  });

  function probeMediaDuration(blobOrFile) {
    return new Promise(resolve => {
      try {
        const el = document.createElement("audio");
        const url = URL.createObjectURL(blobOrFile);
        el.preload = "metadata";
        el.onloadedmetadata = () => {
          const d = Number.isFinite(el.duration) ? el.duration : 0;
          URL.revokeObjectURL(url);
          resolve(d);
        };
        el.onerror = () => {
          URL.revokeObjectURL(url);
          resolve(0);
        };
        el.src = url;
      } catch {
        resolve(0);
      }
    });
  }

  audioFileInput.addEventListener("change", async () => {
    audioWarn.textContent = "";
    audioEst.textContent = "";
    uploadedAudioSeconds = 0;
    const f = audioFileInput.files[0];
    if (f) {
      if (currentStatus && !currentStatus.is_paid) {
        audioWarn.textContent = "音声ファイルは有料プラン限定です。";
        return;
      }
      const dur = await probeMediaDuration(f);
      uploadedAudioSeconds = dur;
      if (dur > 0) {
        const pt = estimateAudioPt(dur);
        audioEst.textContent = `推定長さ：約${(dur / 60).toFixed(1)}分 → 音声消費目安 ${pt}pt（30分超は超過分も1分=1pt加算）`;
      } else {
        audioEst.textContent = "長さ未検出（送信時に最低1ptから計算）";
      }
    }
  });
  document.getElementById("clearAudioBtn").addEventListener("click", () => {
    audioFileInput.value = "";
    audioWarn.textContent = "";
    audioEst.textContent = "";
    uploadedAudioSeconds = 0;
  });

  function stopRecTimer() {
    if (recTimerInterval) {
      clearInterval(recTimerInterval);
      recTimerInterval = null;
    }
  }

  function resetRecording() {
    stopRecTimer();
    recordedBlob = null;
    recordedChunks = [];
    recordedSeconds = 0;
    recStartedAt = 0;
    audioPreview.pause();
    audioPreview.src = "";
    audioPreview.style.display = "none";
    recordEst.textContent = "";
    recTimer.textContent = "00:00";
    recSaveBtn.disabled = true;
    recResetBtn.disabled = true;
    recStatus.textContent = "待機中";
  }
  recResetBtn.addEventListener("click", resetRecording);

  recSaveBtn.addEventListener("click", () => {
    if (!recordedBlob) return;
    const ext = (recordedBlob.type || "").includes("mp4") ? "m4a" : "webm";
    const a = document.createElement("a");
    a.href = URL.createObjectURL(recordedBlob);
    a.download = `toramane_recording_${Date.now()}.${ext}`;
    a.click();
  });

  recStartBtn.addEventListener("click", async () => {
    if (currentStatus && !currentStatus.is_paid) {
      alert("その場で録音は有料プラン限定機能です。");
      return;
    }
    try {
      const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
      recordedChunks = [];
      recStartedAt = Date.now();
      mediaRecorder = new MediaRecorder(stream);
      mediaRecorder.ondataavailable = e => { if (e.data.size > 0) recordedChunks.push(e.data); };
      mediaRecorder.onstop = async () => {
        stopRecTimer();
        recordedBlob = new Blob(recordedChunks, { type: mediaRecorder.mimeType || "audio/webm" });
        audioPreview.src = URL.createObjectURL(recordedBlob);
        audioPreview.style.display = "block";
        const probed = await probeMediaDuration(recordedBlob);
        recordedSeconds = probed > 0 ? probed : Math.max(1, (Date.now() - recStartedAt) / 1000);
        recTimer.textContent = formatMMSS(recordedSeconds);
        const pt = estimateAudioPt(recordedSeconds);
        recordEst.textContent = `録音長さ：約${(recordedSeconds / 60).toFixed(1)}分 → 音声消費目安 ${pt}pt`;
        recSaveBtn.disabled = false;
        recResetBtn.disabled = false;
        recStatus.textContent = "録音完了（保存・送信できます）";
        stream.getTracks().forEach(t => t.stop());
      };
      mediaRecorder.start();
      recStartBtn.disabled = true;
      recStopBtn.disabled = false;
      recSaveBtn.disabled = true;
      recResetBtn.disabled = true;
      recStatus.textContent = "録音中...（自動停止なし）";
      stopRecTimer();
      recTimerInterval = setInterval(() => {
        const elapsed = (Date.now() - recStartedAt) / 1000;
        recTimer.textContent = formatMMSS(elapsed);
        recordEst.textContent = `リアルタイム目安：${estimateAudioPt(elapsed)}pt`;
      }, 500);
    } catch (err) {
      alert("マイクを使用できません: " + err.message);
    }
  });

  recStopBtn.addEventListener("click", () => {
    if (mediaRecorder && mediaRecorder.state !== "inactive") {
      mediaRecorder.stop();
      recStartBtn.disabled = false;
      recStopBtn.disabled = true;
    }
  });

  function planLabel(plan) {
    const famPrice = (currentStatus && currentStatus.family_monthly_price_yen) || 2500;
    if (plan === "trial") return "1ヶ月お試し（月150pt・翌月¥900）";
    if (plan === "pro") return "有料プラン（月額¥900・月300pt）";
    if (plan === "family") return `ファミリー（月額¥${famPrice.toLocaleString()}・各200pt）`;
    return "無料プラン（¥0）";
  }

  proAddonConfirmCheck.addEventListener("change", () => {
    buyAddonBtn.disabled = !proAddonConfirmCheck.checked;
  });

  function renderRemovalNotices(notices) {
    const box = document.getElementById("removalNoticeBox");
    const listEl = document.getElementById("removalNoticeList");
    if (!Array.isArray(notices) || notices.length === 0) {
      box.style.display = "none";
      listEl.innerHTML = "";
      return;
    }
    box.style.display = "block";
    listEl.innerHTML = "";
    notices.forEach(n => {
      const row = document.createElement("div");
      row.className = "removal-notice-item";
      row.innerHTML = `<div><div>${escapeHtml(n.message)}</div><div class="muted">${escapeHtml(n.created_at)}</div></div>`;
      const ackBtn = document.createElement("button");
      ackBtn.type = "button";
      ackBtn.className = "btn-secondary";
      ackBtn.style.cssText = "font-size:0.78rem; padding:6px 10px;";
      ackBtn.textContent = "確認した";
      ackBtn.addEventListener("click", async () => {
        const fd = new FormData();
        fd.append("notice_id", n.notice_id);
        await fetch("/api/family/removal-notice/ack", { method: "POST", body: fd, credentials: "same-origin" });
        await refreshStatus();
      });
      row.appendChild(ackBtn);
      listEl.appendChild(row);
    });
  }

  function renderUpsellBox(msg) {
    creditUpsellBox.style.display = "block";
    creditUpsellMsg.textContent = msg;
    creditUpsellActions.innerHTML = "";

    const fi = currentStatus && currentStatus.family_info;
    const isFamilyMember = currentStatus && currentStatus.plan === "family" && fi && !fi.is_owner;

    if (isFamilyMember) {
      const b1 = document.createElement("button");
      b1.type = "button";
      b1.className = "btn-primary";
      b1.style.fontSize = "0.82rem";
      b1.textContent = "オーナー払いを依頼（¥300/100pt）";
      b1.addEventListener("click", () => requestFamilyAddon("owner"));

      const b2 = document.createElement("button");
      b2.type = "button";
      b2.className = "btn-secondary";
      b2.style.fontSize = "0.82rem";
      b2.textContent = "自分が払う申請（¥300/100pt）";
      b2.addEventListener("click", () => requestFamilyAddon("member"));

      creditUpsellActions.appendChild(b1);
      creditUpsellActions.appendChild(b2);
    } else {
      const b = document.createElement("button");
      b.type = "button";
      b.className = "btn-primary";
      b.style.fontSize = "0.82rem";
      b.textContent = "プラン・追加パック画面へ";
      b.addEventListener("click", () => switchPage("billing"));
      creditUpsellActions.appendChild(b);
    }
  }

  function renderFamilyOwnerUI(fi) {
    const box = document.getElementById("familyOwnerBox");
    const listEl = document.getElementById("familyMembersList");
    const reqEl = document.getElementById("familyPendingRequests");
    const titleEl = document.getElementById("familyOwnerTitle");
    if (!fi) {
      box.style.display = "none";
      return;
    }
    box.style.display = "block";
    titleEl.textContent = `👨‍👩‍👧‍👦 招待コード：${fi.invite_code}（${fi.member_count}/${fi.max_members}人・各200pt）`;
    document.getElementById("rotateInviteBtn").style.display = fi.is_owner ? "inline-block" : "none";

    reqEl.innerHTML = "";
    if (fi.is_owner && Array.isArray(fi.pending_requests) && fi.pending_requests.length > 0) {
      const head = document.createElement("div");
      head.className = "muted";
      head.style.cssText = "margin-top:8px; font-weight:800; color:#9a3412;";
      head.textContent = "⏳ 追加パック承認待ち（チェック後に承認で課金反映）";
      reqEl.appendChild(head);

      fi.pending_requests.forEach(r => {
        const card = document.createElement("div");
        card.className = "member-row";
        card.style.flexDirection = "column";
        card.style.alignItems = "stretch";
        const payerText = r.payer_mode === "owner" ? "オーナー払い（¥300）" : "メンバー本人払い（¥300）";
        card.innerHTML = `
          <div><strong>メンバー ${escapeHtml(r.requester_short_id)}</strong>：+${escapeHtml(r.credits)}pt（${escapeHtml(payerText)}）</div>
          <label class="check-label">
            <input type="checkbox" class="approve-check">
            <span>追加課金（¥300）に同意して承認する</span>
          </label>
          <div class="action-row" style="margin-top:6px;">
            <button type="button" class="btn-primary approve-btn" data-req="${escapeHtml(r.req_id)}" style="font-size:0.78rem; padding:6px 10px;" disabled>✓ 承認して付与</button>
            <button type="button" class="btn-secondary reject-btn" data-req="${escapeHtml(r.req_id)}" style="font-size:0.78rem; padding:6px 10px;">却下</button>
          </div>
        `;
        const chk = card.querySelector(".approve-check");
        const appBtn = card.querySelector(".approve-btn");
        chk.addEventListener("change", () => { appBtn.disabled = !chk.checked; });
        appBtn.addEventListener("click", async () => {
          const fd = new FormData();
          fd.append("req_id", r.req_id);
          const res = await fetch("/api/family/addon-requests/approve", { method: "POST", body: fd, credentials: "same-origin" });
          const data = await res.json();
          alert(data.message || data.error);
          await refreshStatus();
        });
        card.querySelector(".reject-btn").addEventListener("click", async () => {
          const fd = new FormData();
          fd.append("req_id", r.req_id);
          const res = await fetch("/api/family/addon-requests/reject", { method: "POST", body: fd, credentials: "same-origin" });
          const data = await res.json();
          alert(data.message || data.error);
          await refreshStatus();
        });
        reqEl.appendChild(card);
      });
    }

    listEl.innerHTML = "";
    (fi.members || []).forEach(m => {
      const row = document.createElement("div");
      row.className = "member-row";
      const role = m.is_owner ? "オーナー（自分）" : `メンバー（${escapeHtml(m.short_id)}）`;
      const kickBtn = (fi.is_owner && !m.is_owner)
        ? `<button type="button" class="btn-danger kick-btn" data-uid="${escapeHtml(m.user_id)}" style="font-size:0.76rem; padding:4px 8px;">削除</button>`
        : "";
      row.innerHTML = `<span>${escapeHtml(role)} <span class="muted">参加:${escapeHtml(m.joined_at)}</span></span>${kickBtn}`;
      listEl.appendChild(row);
    });

    listEl.querySelectorAll(".kick-btn").forEach(btn => {
      btn.addEventListener("click", async () => {
        if (!confirm("このメンバーをファミリー枠から削除しますか？")) return;
        const fd = new FormData();
        fd.append("target_user_id", btn.dataset.uid);
        const res = await fetch("/api/family/kick", { method: "POST", body: fd, credentials: "same-origin" });
        const data = await res.json();
        alert(data.message || data.error);
        await refreshStatus();
      });
    });
  }

  function applyAudioTabLockUI(isFree) {
    const audioTabBtn = document.querySelector('.tab-btn[data-tab="audio"]');
    const recordTabBtn = document.querySelector('.tab-btn[data-tab="record"]');
    const audioBadge = document.getElementById("audioTabBadge");
    const recordBadge = document.getElementById("recordTabBadge");
    const audioUnlockBtn = document.getElementById("audioUnlockBtn");
    const recordUnlockBtn = document.getElementById("recordUnlockBtn");

    [audioTabBtn, recordTabBtn].forEach(b => {
      if (b) b.classList.toggle("locked", isFree);
    });
    if (audioBadge) audioBadge.style.display = isFree ? "inline-block" : "none";
    if (recordBadge) recordBadge.style.display = isFree ? "inline-block" : "none";
    if (audioUnlockBtn) audioUnlockBtn.style.display = isFree ? "inline-block" : "none";
    if (recordUnlockBtn) recordUnlockBtn.style.display = isFree ? "inline-block" : "none";

    audioFileInput.disabled = isFree;
    recStartBtn.disabled = isFree;
    if (isFree) {
      audioWarn.textContent = "🔒 音声ファイルは有料プラン限定です（補足メモのみの送信もできません）。";
      recordWarn.textContent = "🔒 その場で録音は有料プラン限定です（補足メモのみの送信もできません）。";
    } else {
      recordWarn.textContent = "";
      if (!audioFileInput.files[0]) audioWarn.textContent = "";
    }
  }

  async function refreshStatus() {
    const res = await fetch("/api/status", { credentials: "same-origin" });
    currentStatus = await res.json();

    renderRemovalNotices(currentStatus.removal_notices || []);

    if (currentStatus.support_email) {
      const mail = currentStatus.support_email;
      document.getElementById("supportEmailText").textContent = mail;
      document.getElementById("cancelSupportMail").textContent = mail;
      document.getElementById("tokushoMail").textContent = mail;
      document.getElementById("privacySupportMail").textContent = mail;
      const subject = encodeURIComponent("【不具合報告】トラブルマネジメント（トラマネ）");
      const body = encodeURIComponent(`プラン：${planLabel(currentStatus.plan)}\n端末：${navigator.userAgent}\n症状：\n`);
      document.getElementById("supportMailtoLink").href = `mailto:${mail}?subject=${subject}&body=${body}`;
    }
    if (currentStatus.operator_name) document.getElementById("tokushoName").textContent = currentStatus.operator_name;
    if (currentStatus.operator_address) document.getElementById("tokushoAddress").textContent = currentStatus.operator_address;
    if (currentStatus.operator_tel) document.getElementById("tokushoTel").textContent = currentStatus.operator_tel;

    document.getElementById("barPlanName").textContent = planLabel(currentStatus.plan);
    const barBadge = document.getElementById("barBadge");
    const barDetail = document.getElementById("barDetail");
    const trialBanner = document.getElementById("trialBanner");

    const isFree = !currentStatus.is_paid;
    freeBannerAd.style.display = isFree ? "flex" : "none";
    document.getElementById("freeMidAdSlot").style.display = isFree ? "block" : "none";
    document.getElementById("freeResultAdSlot").style.display = isFree ? "block" : "none";
    document.getElementById("trialDiffStrip").style.display = isFree ? "block" : "none";
    syncHeaderPadding();

    document.getElementById("stripeCheckoutRow").style.display = "flex";
    document.getElementById("openPortalBtn").style.display = (currentStatus.stripe_enabled && currentStatus.has_stripe_customer) ? "inline-block" : "none";

    const plan = currentStatus.plan;
    const cr = currentStatus.credits || { remaining_credits: 300, credit_limit: 300, used_credits: 0 };
    document.getElementById("creditBox").style.display = currentStatus.is_paid ? "block" : "none";
    document.getElementById("creditStatusText").textContent =
      `今月（${cr.month} / ${planLabel(plan)}）残り ${cr.remaining_credits} / ${cr.credit_limit} pt（ボーナス+${cr.bonus_credits || 0}pt）`;

    const fi = currentStatus.family_info;
    const isFamilyOwner = (plan === "family") && fi && fi.is_owner;
    const isFamilyMember = (plan === "family") && fi && !fi.is_owner;

    document.getElementById("proAddonBox").style.display = (plan === "trial" || plan === "pro" || isFamilyOwner) ? "block" : "none";
    document.getElementById("familyMemberAddonBox").style.display = isFamilyMember ? "block" : "none";

    const myReq = fi && fi.my_pending_request;
    document.getElementById("myPendingReqText").textContent = myReq
      ? `申請中：${myReq.payer_mode === "owner" ? "オーナー払い" : "本人払い"}（¥${myReq.price_yen} / +${myReq.credits}pt）※オーナー承認待ち`
      : "";

    if (plan === "trial") {
      barBadge.textContent = `残 ${cr.remaining_credits}pt`;
      barDetail.textContent = currentStatus.trial_expires_display ? `（期限: ${currentStatus.trial_expires_display}）` : "";
      trialBanner.style.display = "block";
      trialBanner.textContent = `お試し期間中：月150pt上限・残り ${currentStatus.trial_days_left ?? ""}日（翌月¥900自動更新／いつでも解約可）`;
    } else if (currentStatus.is_paid) {
      barBadge.textContent = `残 ${cr.remaining_credits}pt`;
      barDetail.textContent = "";
      trialBanner.style.display = "none";
    } else {
      barBadge.textContent = `残り ${currentStatus.remaining}/${currentStatus.daily_limit}回`;
      barDetail.textContent = "";
      trialBanner.style.display = "none";
    }

    const showTrialBtn = (plan === "free") && !currentStatus.trial_used && !currentStatus.stripe_enabled;
    document.getElementById("trialActionRow").style.display = showTrialBtn ? "flex" : "none";
    document.getElementById("startTrialBtn").disabled = !showTrialBtn;

    document.getElementById("familyJoinBox").style.display = (plan === "free" || plan === "trial" || plan === "family") ? "block" : "none";
    document.getElementById("familyCreateRow").style.display = (plan === "family") ? "flex" : "none";
    renderFamilyOwnerUI(plan === "family" ? fi : null);

    const cancelPlanStatus = document.getElementById("cancelPlanStatus");
    const openCancelBtn = document.getElementById("openCancelConfirmBtn");
    if (currentStatus.is_paid) {
      cancelPlanStatus.textContent = `現在の契約プラン：${planLabel(plan)}`;
      openCancelBtn.disabled = false;
    } else {
      cancelPlanStatus.textContent = "現在：無料プラン（解約対象となる有料契約はありません）";
      openCancelBtn.disabled = !currentStatus.has_stripe_customer;
      resetCancelFlow();
    }

    applyAudioTabLockUI(isFree);

    updateCharCount();
    document.querySelectorAll(".plan-card").forEach(c => {
      c.classList.toggle("active", c.dataset.plan === plan);
    });
    document.querySelectorAll(".test-plan-btn").forEach(b => {
      b.classList.toggle("active", b.dataset.set === plan);
    });

    const testEnabled = Boolean(currentStatus.test_enabled);
    document.getElementById("quickTestBar").style.display = testEnabled ? "flex" : "none";
    document.getElementById("testModeInfoCard").style.display = testEnabled ? "block" : "none";
    document.getElementById("testStatusMsg").textContent =
      `現在：${planLabel(plan)} / Stripe：${currentStatus.stripe_enabled ? "有効" : "未設定"} / TEST_MODE：${currentStatus.test_mode ? "ON" : "OFF"} / 管理者：${currentStatus.is_admin ? "認証済" : "未認証"}`;

    const isAdmin = Boolean(currentStatus.is_admin);
    document.getElementById("adminLoginRow").style.display = isAdmin ? "none" : "flex";
    document.getElementById("adminLogoutRow").style.display = isAdmin ? "flex" : "none";
    document.getElementById("adminStatusText").textContent = isAdmin
      ? "管理者認証済み（TEST_MODE=false でもテスト切替が有効です）"
      : (currentStatus.admin_configured
          ? "未ログイン（管理者キーを入力するとテスト切替が有効になります）"
          : "未ログイン（環境変数 ADMIN_KEY を設定すると管理者ログインが使えます）");

    document.getElementById("followupBtn").disabled = !currentStatus.is_paid;
    const famPrice = currentStatus.family_monthly_price_yen || 2500;
    document.getElementById("followupHint").textContent = currentStatus.is_paid
      ? "定型チップをタップするか、自由に入力して追質問できます（会話文脈を保持・1pt）。"
      : `※ 深掘り追質問は有料プラン（初月¥500→翌月¥900 / 月額¥900 / ファミリー¥${famPrice.toLocaleString()}）限定機能です。`;
  }

  buyAddonBtn.addEventListener("click", async () => {
    if (!proAddonConfirmCheck.checked) {
      alert("追加課金の確認チェックを入れてください。");
      return;
    }
    if (currentStatus && currentStatus.stripe_enabled) {
      const fd = new FormData();
      fd.append("target", "addon");
      const res = await fetch("/api/billing/checkout", { method: "POST", body: fd, credentials: "same-origin" });
      const data = await res.json();
      if (data.checkout_url) {
        window.location.href = data.checkout_url;
        return;
      }
      alert(data.error || "追加パック決済画面を開けませんでした。");
      return;
    }
    const fd = new FormData();
    fd.append("confirmed", "true");
    const res = await fetch("/api/plan/buy-addon", { method: "POST", body: fd, credentials: "same-origin" });
    const data = await res.json();
    alert(data.message || data.error);
    proAddonConfirmCheck.checked = false;
    buyAddonBtn.disabled = true;
    creditUpsellBox.style.display = "none";
    await refreshStatus();
  });

  async function requestFamilyAddon(payerMode) {
    const fd = new FormData();
    fd.append("payer_mode", payerMode);
    const res = await fetch("/api/family/addon-requests/create", { method: "POST", body: fd, credentials: "same-origin" });
    const data = await res.json();
    alert(data.message || data.error);
    creditUpsellBox.style.display = "none";
    await refreshStatus();
  }
  document.getElementById("reqMemberPayBtn").addEventListener("click", () => requestFamilyAddon("member"));
  document.getElementById("reqOwnerPayBtn").addEventListener("click", () => requestFamilyAddon("owner"));

  document.getElementById("rotateInviteBtn").addEventListener("click", async () => {
    if (!confirm("招待コードを再発行しますか？古いコードは使えなくなります。")) return;
    const res = await fetch("/api/family/rotate-code", { method: "POST", credentials: "same-origin" });
    const data = await res.json();
    alert(data.invite_code ? `新しい招待コード：${data.invite_code}` : (data.error || "再発行失敗"));
    await refreshStatus();
  });

  document.getElementById("adminLoginBtn").addEventListener("click", async () => {
    const key = document.getElementById("adminKeyInput").value.trim();
    if (!key) { alert("管理者キーを入力してください"); return; }
    const fd = new FormData();
    fd.append("admin_key", key);
    const res = await fetch("/api/admin/login", { method: "POST", body: fd, credentials: "same-origin" });
    const data = await res.json();
    if (!res.ok || data.error) alert(data.error || "ログイン失敗");
    else {
      document.getElementById("adminKeyInput").value = "";
      await refreshStatus();
      alert("管理者テストモードを有効化しました。");
    }
  });

  document.getElementById("adminLogoutBtn").addEventListener("click", async () => {
    await fetch("/api/admin/logout", { method: "POST", credentials: "same-origin" });
    await refreshStatus();
    alert("管理者ログアウトしました。");
  });

  document.querySelectorAll(".test-plan-btn").forEach(btn => {
    btn.addEventListener("click", async () => {
      const fd = new FormData();
      fd.append("plan", btn.dataset.set);
      const res = await fetch("/api/test/set-plan", { method: "POST", body: fd, credentials: "same-origin" });
      const data = await res.json();
      if (!res.ok || data.error) alert("切替失敗: " + (data.error || res.status));
      else await refreshStatus();
    });
  });

  document.getElementById("quickResetBtn").addEventListener("click", async () => {
    const res = await fetch("/api/test/reset-usage", { method: "POST", credentials: "same-origin" });
    const data = await res.json();
    if (!res.ok || data.error) alert("リセット失敗: " + (data.error || res.status));
    else { await refreshStatus(); alert("本日の利用回数・月間クレジット・お試しフラグをリセットしました。"); }
  });

  document.getElementById("startTrialBtn").addEventListener("click", async () => {
    const res = await fetch("/api/plan/start-trial", { method: "POST", credentials: "same-origin" });
    const data = await res.json();
    alert(data.message || data.error);
    await refreshStatus();
  });

  document.getElementById("createFamilyBtn").addEventListener("click", async () => {
    const res = await fetch("/api/family/create", { method: "POST", credentials: "same-origin" });
    const data = await res.json();
    alert(data.invite_code ? `招待コード：${data.invite_code}（自分含む最大4人・各200pt）` : (data.error || "発行失敗"));
    await refreshStatus();
  });

  document.getElementById("joinFamilyBtn").addEventListener("click", async () => {
    const code = document.getElementById("inviteCodeInput").value.trim();
    if (!code) { alert("招待コードを入力してください"); return; }
    const fd = new FormData();
    fd.append("invite_code", code);
    const res = await fetch("/api/family/join", { method: "POST", body: fd, credentials: "same-origin" });
    const data = await res.json();
    alert(data.message || data.error);
    document.getElementById("inviteCodeInput").value = "";
    await refreshStatus();
  });

  function loadHistory() {
    try { return JSON.parse(localStorage.getItem(HISTORY_KEY) || "[]"); }
    catch { return []; }
  }
  function saveHistory(item) {
    const list = loadHistory();
    list.unshift(item);
    localStorage.setItem(HISTORY_KEY, JSON.stringify(list.slice(0, 30)));
    renderHistory();
  }
  function renderHistory() {
    const container = document.getElementById("historyList");
    const filterCat = document.getElementById("historyFilterCat").value;
    const allList = loadHistory();
    const list = filterCat === "all" ? allList : allList.filter(i => i.category === filterCat);
    document.getElementById("historyCountLabel").textContent = `${list.length}件`;
    if (list.length === 0) {
      container.innerHTML = '<div class="muted">該当する履歴はありません。</div>';
      return;
    }
    container.innerHTML = "";
    list.forEach(item => {
      const div = document.createElement("div");
      div.className = "history-item";
      const modelBadge = item.used_model ? ` / ${escapeHtml(item.used_model)}` : "";
      div.innerHTML = `<div style="font-size:0.78rem; color:#78716c;">${escapeHtml(item.date)} / ${escapeHtml(item.categoryLabel)}${modelBadge}</div>
        <div style="font-weight:700; font-size:0.9rem; margin-top:2px;">${escapeHtml(item.summary)}</div>`;
      div.addEventListener("click", () => {
        switchPage("analyze");
        resultCard.style.display = "block";
        floatToResultBtn.style.display = "block";
        followupTurns = [];
        renderFollowupChips(item.category || "unsure");
        renderFollowupHistory();
        renderColoredResult(item.result, item.category, item.contacts || []);
        resultCard.scrollIntoView({ behavior: "smooth" });
      });
      container.appendChild(div);
    });
  }
  document.getElementById("historyFilterCat").addEventListener("change", renderHistory);
  document.getElementById("exportHistoryBtn").addEventListener("click", () => {
    const list = loadHistory();
    if (!list.length) { alert("保存できる履歴がありません。"); return; }
    const body = list.map((it, i) => [
      `[${i + 1}] ${it.date} / ${it.categoryLabel}`,
      it.result || ""
    ].join("\n")).join("\n\n==============================\n\n");
    const blob = new Blob([body], { type: "text/plain;charset=utf-8" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `toramane_history_${Date.now()}.txt`;
    a.click();
  });
  document.getElementById("clearHistoryBtn").addEventListener("click", () => {
    if (confirm("この端末に保存された相談履歴をすべて削除しますか？")) {
      localStorage.removeItem(HISTORY_KEY);
      renderHistory();
    }
  });

  function renderSupportContacts(contacts, isHighRisk) {
    supportList.innerHTML = "";
    const ordered = [...(contacts || [])];
    if (isHighRisk) {
      ordered.sort((a, b) => {
        const aUrg = /#9110|188|ほっとライン/.test(a.tel || "") ? 0 : 1;
        const bUrg = /#9110|188|ほっとライン/.test(b.tel || "") ? 0 : 1;
        return aUrg - bUrg;
      });
    }
    ordered.forEach((c, idx) => {
      const div = document.createElement("div");
      const isUrg = isHighRisk && idx === 0;
      div.className = isUrg ? "contact-item urgent" : "contact-item";
      const safeUrl = safeHttpUrl(c.url || "");
      const linkHtml = safeUrl ? `<div><a href="${escapeHtml(safeUrl)}" target="_blank" rel="noopener noreferrer">公式サイトを開く ↗</a></div>` : "";
      const tag = isUrg ? ' <span style="color:#b91c1c;font-weight:900;">【最優先】</span>' : "";
      div.innerHTML = `<strong>${escapeHtml(c.name)}</strong>${tag}：<span>${escapeHtml(c.tel)}</span>${linkHtml}<div class="muted">${escapeHtml(c.note)}</div>`;
      supportList.appendChild(div);
    });
  }

  function extractUrls(text) {
    const matches = text.match(/https?:\/\/[^\s）)」」>]+/g) || [];
    return [...new Set(matches.map(safeHttpUrl).filter(Boolean))];
  }

  function renderColoredResult(text, category, contacts) {
    lastResultText = text || "";
    lastCategory = category;
    resultSections.innerHTML = "";
    companyList.innerHTML = "";
    companyBox.style.display = "none";
    tldrBox.style.display = "none";

    const lines = (text || "").split("\n").filter(l => l.trim() !== "");
    const firstLine = (lines[0] || "判定結果").replace(/\*\*/g, "");

    let isHighRisk = false;
    verdictBanner.style.display = "block";
    verdictBanner.className = "verdict-banner verdict-neutral";
    if (/高|強い警戒|要確認|要比較検討|⚠️/.test(firstLine)) {
      verdictBanner.className = "verdict-banner verdict-high";
      isHighRisk = true;
    } else if (/中|要注意|やや割高|様子見/.test(firstLine)) {
      verdictBanner.className = "verdict-banner verdict-mid";
    } else if (/低|お得|安心寄り/.test(firstLine)) {
      verdictBanner.className = "verdict-banner verdict-low";
    }
    verdictBanner.textContent = firstLine;

    const blocks = [];
    let curTitle = "";
    let curLines = [];
    for (let i = 1; i < lines.length; i++) {
      const l = lines[i].trim();
      if (/^(⚠️|📌|🛡️|📊|📋|💡|🏢|🚨)/.test(l)) {
        if (curLines.length) blocks.push({ title: curTitle, body: curLines.join("\n") });
        curTitle = l.replace(/\*\*/g, "");
        curLines = [];
      } else {
        curLines.push(l);
      }
    }
    if (curLines.length) blocks.push({ title: curTitle, body: curLines.join("\n") });

    const actionBlock = blocks.find(b => /行動|確認|交渉|見直し/.test(b.title));
    const pointBlock = blocks.find(b => /危険|注意|ポイント/.test(b.title));
    const tldrText = (actionBlock && actionBlock.body.split("\n")[0]) || (pointBlock && pointBlock.body.split("\n")[0]) || "";
    if (tldrText) {
      tldrBox.style.display = "block";
      tldrBox.innerHTML = `<span class="tldr-tag">まずこれ</span>${escapeHtml(tldrText.replace(/^[・\-*]\s*/, "").replace(/\*\*/g, ""))}`;
    }

    blocks.forEach(b => {
      const div = document.createElement("div");
      let cls = "sec-other";
      if (/危険|高|警戒|詐欺/.test(b.title)) cls = "sec-danger";
      else if (/ポイント|注意|見落とし/.test(b.title)) cls = "sec-point";
      else if (/行動|確認|交渉|見直し/.test(b.title)) cls = "sec-action";
      else if (/比較|相場|おすすめ|公式/.test(b.title)) cls = "sec-compare";
      div.className = `sec-card ${cls}`;
      const header = b.title ? `<div class="sec-title">${escapeHtml(b.title)}</div>` : "";
      div.innerHTML = `${header}<div>${escapeHtml(b.body.replace(/\*\*/g, ""))}</div>`;
      resultSections.appendChild(div);
    });

    if (category === "compare" || /比較|相場/.test(text)) {
      const urls = extractUrls(text);
      companyBox.style.display = "block";
      if (urls.length > 0) {
        urls.forEach((u, idx) => {
          const card = document.createElement("div");
          card.className = "company-card";
          card.innerHTML = `<div><strong>比較先候補 ${idx + 1}</strong></div>
            <div>公式サイト：<a href="${escapeHtml(u)}" target="_blank" rel="noopener noreferrer">${escapeHtml(u)}</a></div>
            <div class="muted">連絡先：公式サイト内の「お問い合わせ／サポート窓口」をご確認ください。</div>`;
          companyList.appendChild(card);
        });
      } else {
        const card = document.createElement("div");
        card.className = "company-card";
        card.innerHTML = `<div class="muted">契約前に各社の<strong>公式サイト</strong>および<strong>公式サポート窓口</strong>で最新料金・連絡先をご確認ください。</div>`;
        companyList.appendChild(card);
      }
    }

    renderSupportContacts(contacts || [], isHighRisk);
  }

  function renderFollowupHistory() {
    followupHistoryEl.innerHTML = "";
    followupTurns.forEach(t => {
      const qDiv = document.createElement("div");
      qDiv.className = "sec-card sec-compare";
      qDiv.innerHTML = `<div class="sec-title">あなたの追質問</div><div>${escapeHtml(t.q)}</div>`;
      followupHistoryEl.appendChild(qDiv);

      const aDiv = document.createElement("div");
      aDiv.className = "sec-card sec-other";
      aDiv.innerHTML = `<div class="sec-title">回答</div><div>${escapeHtml(t.a)}</div>`;
      followupHistoryEl.appendChild(aDiv);
    });
  }

  function tickAdTimer() {
    if (!pendingAdToken) return;
    const sec = Math.max(0, Math.ceil((adEndTimestamp - Date.now()) / 1000));
    if (sec > 0) {
      adSkipBtn.disabled = true;
      adSkipBtn.textContent = `あと ${sec} 秒でスキップ`;
      adSkipTimerBadge.textContent = `${sec}秒後にスキップ可能`;
    } else {
      if (adTimerInterval) { clearInterval(adTimerInterval); adTimerInterval = null; }
      adSkipBtn.disabled = false;
      adSkipBtn.textContent = "広告をスキップして結果を見る ▶";
      adSkipTimerBadge.textContent = "スキップ可能です";
    }
  }

  function openAdSkipModal(token, waitSeconds, category) {
    pendingAdToken = token;
    pendingAdCategory = category;
    adEndTimestamp = Date.now() + (waitSeconds || AD_WAIT_SECONDS) * 1000;
    adSkipModal.style.display = "flex";
    tickAdTimer();
    if (adTimerInterval) clearInterval(adTimerInterval);
    adTimerInterval = setInterval(tickAdTimer, 500);
  }

  document.addEventListener("visibilitychange", () => {
    if (!document.hidden && pendingAdToken) tickAdTimer();
  });

  adSkipBtn.addEventListener("click", async () => {
    if (!pendingAdToken) return;
    adSkipBtn.disabled = true;
    const res = await fetch(`/api/result/${encodeURIComponent(pendingAdToken)}`, { credentials: "same-origin" });
    const data = await res.json();
    adSkipModal.style.display = "none";
    pendingAdToken = null;
    showFinalResult(data, pendingAdCategory);
  });

  function showFinalResult(data, category) {
    loadingCard.style.display = "none";
    resultCard.style.display = "block";
    floatToResultBtn.style.display = "block";
    mismatchBox.style.display = "none";
    followupTurns = [];
    renderFollowupChips(category);
    renderFollowupHistory();

    if (data.credit_shortage) {
      renderUpsellBox(data.result || "クレジット残高が不足しています。");
    } else {
      creditUpsellBox.style.display = "none";
    }

    if (data.mismatch_target) {
      const savedSnap = captureDraftSnapshot();
      mismatchBox.style.display = "block";
      mismatchMsg.textContent = data.result;
      mismatchSwitchBtn.onclick = () => {
        setCategory(data.mismatch_target, savedSnap);
        mismatchBox.style.display = "none";
      };
      verdictBanner.style.display = "none";
      tldrBox.style.display = "none";
      resultSections.innerHTML = '<div class="sec-card sec-other">（ジャンル不一致のため無料回数は消費されていません）</div>';
      companyBox.style.display = "none";
      return;
    }

    const resText = data.result || "（判定結果を取得できませんでした）";
    renderColoredResult(resText, category, data.contacts || []);

    if (!data.is_error) {
      const catLabel = categoryLabels[category] || category;
      const firstLine = (resText.split("\n")[0] || "").replace(/\*\*/g, "").slice(0, 42);
      saveHistory({
        date: new Date().toLocaleString("ja-JP"),
        category,
        categoryLabel: catLabel,
        used_model: data.used_model || "",
        summary: firstLine,
        result: resText,
        contacts: data.contacts || []
      });
    }
    resultCard.scrollIntoView({ behavior: "smooth" });
  }

  submitBtn.addEventListener("click", async () => {
    if (!disclaimerCheck.checked) {
      alert("利用規約・プライバシーポリシーおよび免責事項の同意チェックを入れてください。");
      return;
    }
    const isFree = !(currentStatus && currentStatus.is_paid);
    if (isFree && (activeTab === "audio" || activeTab === "record")) {
      alert("「音声ファイル」および「その場で録音」は有料プラン限定機能です（補足メモのみの送信もできません）。");
      return;
    }

    const category = currentCategory;
    const rawImages = [...selectedImageFiles];
    const audioFile = audioFileInput.files[0];

    let selectedText = "";
    let selectedImages = [];
    let selectedAudio = null;
    let audioSec = 0;

    if (activeTab === "text") {
      selectedText = mainText.value.trim();
      if (!selectedText) {
        alert("テキストを入力してください。");
        return;
      }
    } else if (activeTab === "image") {
      const maxImages = isFree ? 1 : PAID_MAX_IMAGES;
      if (rawImages.length === 0) {
        alert("写真・画像を選択または撮影してください。");
        return;
      }
      if (rawImages.length > maxImages) {
        alert(isFree
          ? "無料プランでアップロードできる画像は最大1枚までです。"
          : `有料プランでアップロードできる画像は最大${PAID_MAX_IMAGES}枚までです。`);
        return;
      }
      selectedImages = rawImages;
      selectedText = imageNote.value.trim();
    } else if (activeTab === "audio") {
      if (!audioFile) {
        alert("音声ファイルを選択してください。");
        return;
      }
      selectedAudio = audioFile;
      audioSec = uploadedAudioSeconds;
      selectedText = audioNote.value.trim();
    } else if (activeTab === "record") {
      if (!recordedBlob) {
        alert("録音してから送信してください。");
        return;
      }
      selectedAudio = recordedBlob;
      audioSec = recordedSeconds;
      selectedText = recordNote.value.trim();
    }

    submitBtn.disabled = true;
    creditUpsellBox.style.display = "none";
    resultCard.style.display = "none";
    loadingCard.style.display = "block";
    loadingText.textContent = "選択した相談方法でAI分析中です...";

    try {
      const optimizedImages = await Promise.all(selectedImages.map(f => optimizeImageFile(f)));
      const fd = new FormData();
      fd.append("category", category);
      fd.append("input_tab", activeTab);
      fd.append("text", selectedText);
      fd.append("audio_seconds", String(audioSec || 0));
      optimizedImages.forEach(f => fd.append("images", f));
      if (activeTab === "record" && selectedAudio) {
        fd.append("audio", selectedAudio, "recording.webm");
      } else if (activeTab === "audio" && selectedAudio) {
        fd.append("audio", selectedAudio);
      }

      const res = await fetch("/analyze", { method: "POST", body: fd, credentials: "same-origin" });
      const rawText = await res.text();
      let data;
      try { data = JSON.parse(rawText); }
      catch { data = { result: rawText || "応答が空でした。", is_error: true }; }

      if (data.ad_locked && data.token) {
        loadingCard.style.display = "none";
        openAdSkipModal(data.token, data.wait_seconds || AD_WAIT_SECONDS, category);
      } else {
        showFinalResult(data, category);
      }
      await refreshStatus();
    } catch (err) {
      showFinalResult({
        result: "⚠️ 判定処理中に問題が発生しました（回数消費なし）。メールサポートまでご連絡ください。\n詳細: " + err.message,
        is_error: true
      }, category);
    } finally {
      submitBtn.disabled = false;
    }
  });

  document.getElementById("backToInputBtn").addEventListener("click", () => {
    document.getElementById("inputCard").scrollIntoView({ behavior: "smooth" });
  });
  document.getElementById("floatToTopBtn").addEventListener("click", () => {
    window.scrollTo({ top: 0, behavior: "smooth" });
  });
  document.getElementById("scrollTopBtn2").addEventListener("click", () => {
    window.scrollTo({ top: 0, behavior: "smooth" });
  });
  floatToResultBtn.addEventListener("click", () => {
    resultCard.scrollIntoView({ behavior: "smooth" });
  });

  document.getElementById("copyResultBtn").addEventListener("click", async () => {
    await navigator.clipboard.writeText(lastResultText);
    alert("診断結果の全文をコピーしました");
  });

  document.getElementById("copySummaryBtn").addEventListener("click", async () => {
    const lines = lastResultText.split("\n").filter(Boolean).slice(0, 6).join("\n");
    const summary = `【共有用メモ／トラマネ】\n日時：${new Date().toLocaleString("ja-JP")}\n${lines}`;
    await navigator.clipboard.writeText(summary);
    alert("共有用の短文要約をコピーしました");
  });

  document.getElementById("downloadTxtBtn").addEventListener("click", () => {
    const content = [
      "=== トラブルマネジメント（トラマネ）証拠メモ ===",
      `作成日時：${new Date().toLocaleString("ja-JP")}`,
      `相談ジャンル：${categoryLabels[lastCategory] || lastCategory}`,
      "",
      "--- 診断結果 ---",
      lastResultText,
    ].join("\n");
    const blob = new Blob([content], { type: "text/plain;charset=utf-8" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `toramane_memo_${Date.now()}.txt`;
    a.click();
  });

  document.getElementById("followupBtn").addEventListener("click", async () => {
    const inputEl = document.getElementById("followupInput");
    const q = inputEl.value.trim();
    if (!q) { alert("追質問を入力してください"); return; }
    const fd = new FormData();
    fd.append("category", lastCategory);
    fd.append("prev_result", lastResultText);
    fd.append("question", q);
    fd.append("history_json", JSON.stringify(followupTurns.slice(-4)));

    const btn = document.getElementById("followupBtn");
    btn.disabled = true;
    try {
      const res = await fetch("/api/followup", { method: "POST", body: fd, credentials: "same-origin" });
      const data = await res.json();
      const answer = data.result || data.error || "回答を取得できませんでした。";
      if (data.credit_shortage) {
        renderUpsellBox(answer);
      }
      followupTurns.push({ q, a: answer });
      inputEl.value = "";
      renderFollowupHistory();
    } finally {
      btn.disabled = !(currentStatus && currentStatus.is_paid);
    }
  });

  document.getElementById("copySupportMailBtn").addEventListener("click", async () => {
    const mail = document.getElementById("supportEmailText").textContent;
    const plan = currentStatus ? planLabel(currentStatus.plan) : "不明";
    const tmpl = [
      `宛先: ${mail}`,
      `アプリ: トラブルマネジメント（トラマネ）`,
      `プラン: ${plan}`,
      `ジャンル: ${categoryLabels[currentCategory] || currentCategory}`,
      `日時: ${new Date().toLocaleString("ja-JP")}`,
      "発生した症状: ",
    ].join("\n");
    await navigator.clipboard.writeText(tmpl);
    alert("メール報告テンプレートをコピーしました");
  });

  const params = new URLSearchParams(window.location.search);
  if (params.get("checkout") === "success") {
    alert("Stripe決済が完了しました。反映まで数秒かかる場合があります。");
  } else if (params.get("checkout") === "cancel") {
    alert("決済はキャンセルされました。");
  }

  refreshStatus();
  renderHistory();
  syncHeaderPadding();
</script>
</body>
</html>
""".replace("__ICON_V__", ICON_VERSION).replace("__ADSENSE_SCRIPT__", ADSENSE_SCRIPT_TAG)

MANIFEST_JSON = {
    "name": APP_NAME_FULL,
    "short_name": APP_NAME_SHORT,
    "description": "ハラスメント・悪質勧誘・労働契約・詐欺チェックのリスク判定と他社比較アプリ",
    "start_url": f"/?v={ICON_VERSION}",
    "scope": "/",
    "display": "standalone",
    "background_color": "#fff7ed",
    "theme_color": "#ea580c",
    "icons": [
        {"src": f"/icon-192.png?v={ICON_VERSION}", "sizes": "192x192", "type": MIME_192, "purpose": "any maskable"},
        {"src": f"/icon-512.png?v={ICON_VERSION}", "sizes": "512x512", "type": MIME_512, "purpose": "any maskable"},
    ],
}

SW_JS = f"""
const CACHE_NAME = "toramane-shell-v{ICON_VERSION}";
self.addEventListener("install", event => {{
  event.waitUntil(
    caches.open(CACHE_NAME).then(cache => cache.addAll([
      "/",
      "/manifest.webmanifest?v={ICON_VERSION}",
      "/favicon.ico?v={ICON_VERSION}",
      "/icon-192.png?v={ICON_VERSION}",
      "/apple-touch-icon.png?v={ICON_VERSION}"
    ])).catch(() => {{}})
  );
  self.skipWaiting();
}});
self.addEventListener("activate", event => {{
  event.waitUntil(
    caches.keys().then(keys => Promise.all(keys.filter(k => k !== CACHE_NAME).map(k => caches.delete(k)))).then(() => self.clients.claim())
  );
}});
self.addEventListener("fetch", event => {{
  if (event.request.method !== "GET") return;
  event.respondWith(
    fetch(event.request).catch(() => caches.match(event.request))
  );
}});
"""


# =========================
# ルーティング
# =========================
@app.get("/about", response_class=HTMLResponse)
async def page_about():
    return _render_info_page(
        "トラマネとは",
        """
        <h1>トラブルマネジメント（トラマネ）とは</h1>
        <p>「これって本当に大丈夫かな？」「誰かに相談したいけれど、いきなり弁護士や公的窓口へ電話するのはハードルが高い」——トラマネは、そんな日常の小さな違和感を整理するためのAIサポートWebアプリです。</p>
        <p>訪問販売や電話勧誘、就職・転職時の労働条件、保険や通信プランの比較、そして「これって詐欺かも？」という不審な連絡まで、4つのジャンルに分けて注意すべきポイントや確認手順を分かりやすく整理します。</p>
        <h2>私たちの基本方針（中立性と透明性）</h2>
        <ul>
          <li><strong>特定の企業・サービスを推さない中立姿勢：</strong>AIの判定結果に特定の企業への誘導や宣伝を混ぜず、一般的な比較視点・確認ポイントのみを提示します。</li>
          <li><strong>法的判断は行わない参考情報：</strong>本アプリは弁護士法上の法律相談・代理交渉・法的断定を行うものではありません。最終的な判断や対応は、公的窓口や専門家へご相談いただくための「事前整理ツール」として設計しています。</li>
          <li><strong>プライバシー配慮：</strong>相談履歴はサーバーではなくご利用の端末内（ブラウザ）にのみ保存されます。</li>
        </ul>
        <div class="note">
          <strong>広告配信について（Google AdSense）：</strong><br />
          本サイトでは、第三者配信の広告サービス（Google AdSense）を利用する場合があります。Googleなどの第三者配信事業者は、ユーザーの過去のアクセス情報（Cookie）に基づいて広告を配信することがあります。ユーザーは広告設定からパーソナライズ広告を無効にできます。
        </div>
        """,
    )


@app.get("/guide", response_class=HTMLResponse)
async def page_guide():
    return _render_info_page(
        "使い方ガイド",
        """
        <h1>トラマネの使い方・安全な利用ガイド</h1>
        <h2>ステップ1：相談ジャンルを選ぶ</h2>
        <p>トップ画面の4つのカード（ハラスメント・悪質勧誘／就職・労働契約／他社価格・内容比較／どっちか迷う相談）から、状況に一番近いものを選びます。</p>
        <h2>ステップ2：相談方法を選ぶ</h2>
        <ul>
          <li><strong>テキスト：</strong>契約文面やSMS・LINEの内容を貼り付けて相談（1pt／無料プランは300文字まで）。</li>
          <li><strong>写真・画像：</strong>見積書、求人票、契約書、スクショをアップロードまたはその場で撮影（5pt/枚／無料1枚・有料最大10枚）。</li>
          <li><strong>音声ファイル／その場で録音（有料プラン限定）：</strong>営業電話や面談の録音を送信（1分=1pt切上・30分超は超過分加算）。</li>
        </ul>
        <h2>ステップ3：送信前の匿名化・証拠保全</h2>
        <p>氏名・住所・口座番号・マイナンバー・クレジットカード番号などの個人情報は、送信前に黒塗りや伏せ字にしておくことをおすすめします。違法に取得した録音・画像データのアップロードはご遠慮ください。</p>
        <h2>ステップ4：結果の活用と公的窓口の確認</h2>
        <p>診断結果の「まずこれ」「確認・要注意ポイント」「次に確認すべき行動」を読み、必要に応じてメモを保存したうえで、公的相談窓口（188 / #9110 / 労働条件相談ほっとライン / 法テラス等）へ相談しましょう。</p>
        """,
    )


@app.get("/cases", response_class=HTMLResponse)
async def page_cases():
    return _render_info_page(
        "よくある相談事例・解説",
        """
        <h1>よくある相談事例と確認すべきポイント</h1>
        <h2>① ハラスメント・悪質勧誘（訪問販売・電話営業）</h2>
        <p><strong>よくある状況：</strong>「今日中に契約しないと割引がなくなる」「今すぐ決めてほしい」と急かされる、断っているのに引き止められる。</p>
        <ul>
          <li>会社名・担当者名・商品名・総額（分割手数料含む）を明示しているか</li>
          <li>契約書面（法定書面）を受け取ったか、クーリング・オフの記載があるか</li>
          <li>やり取りの日時・相手の発言・SMSや通話履歴をメモで残しているか</li>
        </ul>
        <p><strong>相談の目安：</strong>契約の取り消しや強引な勧誘に迷ったときは、消費者ホットライン（188）や警察相談専用電話（#9110）への相談を検討しましょう。</p>

        <h2>② 就職・労働契約（求人票・固定残業代）</h2>
        <p><strong>よくある状況：</strong>「月給に固定残業代〇〇時間分を含む」と書かれているが、超過分の支払いや基本給の内訳が分かりにくい。</p>
        <ul>
          <li>基本給と固定残業代（金額・時間数）が明確に分けて記載されているか</li>
          <li>固定残業時間を超えた分は別途支給される旨が書かれているか</li>
          <li>雇用期間・試用期間・社会保険・休日・転勤範囲が求人票と一致しているか</li>
        </ul>
        <p><strong>相談の目安：</strong>サインする前に企業へ書面で確認し、違和感やトラブルがある場合は労働条件相談ほっとライン（0120-811-610）や総合労働相談コーナーへ相談しましょう。</p>

        <h2>③ 他社価格・内容比較（通信・ウォーターサーバー・保険）</h2>
        <p><strong>よくある状況：</strong>1社から「お得です」と提案されたが、月額料金以外の縛りやオプション費用が見えにくい。</p>
        <ul>
          <li>最低利用期間（縛り）と途中解約金・端末残債の有無</li>
          <li>初月・キャンペーン終了後の通常料金（実質月額）</li>
          <li>必須でないオプション（補償・サポートパック等）が含まれていないか</li>
        </ul>
        <p><strong>相談の目安：</strong>その場で契約せず、必ず各社の公式サイトや公式サポート窓口で最新条件を比較検討しましょう。</p>

        <h2>④ どっちか迷う相談（不審なSMS・架空請求・詐欺チェック）</h2>
        <p><strong>よくある状況：</strong>「未払い料金があります」「アカウントが停止されます」とSMSやメールが届き、URLが貼られている。</p>
        <ul>
          <li>リンク先のURLが公式サイトのドメインと一致しているか（むやみにタップしない）</li>
          <li>電話をかける前に、自分で検索した公式の問い合わせ番号か確認する</li>
          <li>電子マネー・暗号資産・個人口座への即時振込を求めていないか</li>
        </ul>
        <p><strong>相談の目安：</strong>少しでも不審に感じたら、URLは開かず警察相談専用電話（#9110）や消費生活センター（188）へ相談しましょう。</p>
        """,
    )


@app.get("/faq", response_class=HTMLResponse)
async def page_faq():
    return _render_info_page(
        "よくある質問（Q&A）",
        """
        <h1>よくある質問（Q&A）</h1>
        <h3>Q. AIの判定は法律的なアドバイスになりますか？</h3>
        <p>いいえ。本アプリの判定は一般的な情報整理・注意ポイントの提示を行う参考情報であり、弁護士法上の法的助言・代理交渉・法的断定ではありません。最終的な判断は公的窓口や弁護士等の専門家へご確認ください。</p>
        <h3>Q. 無料プランと有料プランの違いは何ですか？</h3>
        <p>無料プランは1日2回・300文字・画像1枚まで（広告あり・音声不可）です。お試しプラン（初月¥500・月150pt→翌月¥900自動更新）、有料プラン（月額¥900・月300pt）、ファミリー（月額¥2,500・最大4人・各200pt）では、画像最大10枚・音声1分=1pt・追質問・広告非表示が利用できます。</p>
        <h3>Q. 相談した内容はサーバーに保存されますか？</h3>
        <p>プライバシー保護のため、相談履歴はご利用の端末内（ブラウザのlocalStorage）のみに保存されます。判定処理のため、送信されたデータはGoogle Gemini APIへ送信されます。</p>
        <h3>Q. いつでも解約できますか？</h3>
        <p>はい。メニューの「利用規約・免責・解約」または Stripe Customer Portal からいつでも解約手続きが可能です。次回更新日前に解約すれば翌月の請求は発生しません。</p>
        """,
    )


@app.get("/hotlines", response_class=HTMLResponse)
async def page_hotlines():
    return _render_info_page(
        "公的相談窓口まとめ",
        """
        <h1>公的相談窓口のご案内（いつ・どこに相談すべきか）</h1>
        <p>トラマネの判定で不安が残る場合や、すでに契約・被害が発生している場合は、速やかに以下の公的窓口へご相談ください。</p>
        <table>
          <thead>
            <tr><th>窓口名</th><th>連絡先</th><th>主な相談内容</th></tr>
          </thead>
          <tbody>
            <tr><td><strong>消費者ホットライン</strong></td><td><strong>188</strong>（局番なし）</td><td>訪問販売・電話勧誘・契約条件・クーリング・オフ等の相談（最寄りの消費生活センターへ接続）</td></tr>
            <tr><td><strong>警察相談専用電話</strong></td><td><strong>#9110</strong></td><td>詐欺・フィッシング・架空請求の疑い、脅迫・つきまとい等、身の危険を感じるとき</td></tr>
            <tr><td><strong>労働条件相談ほっとライン</strong></td><td><strong>0120-811-610</strong></td><td>労働条件・残業代・賃金未払い・就業環境の相談</td></tr>
            <tr><td><strong>総合労働相談コーナー</strong></td><td>最寄りの労働局・労基署</td><td>解雇・ハラスメント・労働契約トラブルの相談</td></tr>
            <tr><td><strong>法テラス</strong></td><td><strong>0570-078374</strong></td><td>どこに相談すべきか迷うとき、法的対処や弁護士紹介を検討したいとき</td></tr>
          </tbody>
        </table>
        """,
    )


@app.get("/favicon.ico")
def favicon_ico():
    return Response(
        content=FAVICON_ICO,
        media_type=MIME_ICO,
        headers={"Cache-Control": "public, max-age=86400", "X-Icon-Version": ICON_VERSION},
    )


@app.get("/apple-touch-icon.png")
def apple_touch_icon():
    return Response(
        content=APPLE_ICON,
        media_type=MIME_APPLE,
        headers={"Cache-Control": "public, max-age=86400", "X-Icon-Version": ICON_VERSION},
    )


@app.get("/icon-192.png")
def icon_192():
    return Response(
        content=PNG_192,
        media_type=MIME_192,
        headers={"Cache-Control": "public, max-age=86400", "X-Icon-Version": ICON_VERSION},
    )


@app.get("/icon-512.png")
def icon_512():
    return Response(
        content=PNG_512,
        media_type=MIME_512,
        headers={"Cache-Control": "public, max-age=86400", "X-Icon-Version": ICON_VERSION},
    )


@app.get("/manifest.webmanifest")
def manifest():
    return JSONResponse(MANIFEST_JSON, media_type="application/manifest+json")


@app.get("/sw.js")
def service_worker():
    return Response(content=SW_JS, media_type="application/javascript")


@app.get("/", response_class=HTMLResponse)
def root(request: Request):
    uid = resolve_user_id(request)
    get_or_create_user(uid)
    res = HTMLResponse(content=HTML_PAGE)
    attach_uid_cookie(res, uid)
    return res


@app.get("/api/status")
def api_status(request: Request):
    try:
        uid = resolve_user_id(request)
        is_admin = verify_admin_request(request)
        data = get_user_status(uid, is_admin=is_admin)
        out = JSONResponse(data)
        attach_uid_cookie(out, uid)
        return out
    except Exception as e:
        return JSONResponse({"error": f"ステータス取得エラー: {e}"}, status_code=500)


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

    event_dict = event.to_dict() if hasattr(event, "to_dict") else dict(event)
    event_id = event_dict.get("id", "")
    event_type = event_dict.get("type", "")
    data_obj = ((event_dict.get("data") or {}).get("object")) or {}

    try:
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
                price_id = (((lines[0] or {}).get("price") or {}).get("id")) or ""
            user = _find_user_by_stripe_ids(customer_id=customer_id, subscription_id=subscription_id)
            if user:
                uid = user["user_id"]
                mapped_plan = _target_from_price_id(price_id) if price_id else user["plan"]
                if mapped_plan in ("trial", "pro", "family"):
                    _apply_plan_activation(uid, mapped_plan, customer_id=customer_id, subscription_id=subscription_id)
                    reset_monthly_used_credits(uid, mapped_plan)

        elif event_type in ("customer.subscription.deleted", "invoice.payment_failed"):
            customer_id = data_obj.get("customer") or ""
            subscription_id = (
                data_obj.get("id")
                if event_type == "customer.subscription.deleted"
                else (data_obj.get("subscription") or "")
            )
            _downgrade_to_free_by_stripe(customer_id=customer_id, subscription_id=subscription_id)

        return JSONResponse({"ok": True})
    except Exception as e:
        return JSONResponse({"error": f"Webhook処理エラー: {e}"}, status_code=500)


@app.post("/api/admin/login")
def admin_login(request: Request, admin_key: str = Form(...)):
    if not ADMIN_KEY:
        return JSONResponse({"error": "環境変数 ADMIN_KEY が未設定です"}, status_code=403)
    if not hmac.compare_digest(admin_key.strip(), ADMIN_KEY):
        return JSONResponse({"error": "管理者キーが正しくありません"}, status_code=401)
    uid = resolve_user_id(request)
    out = JSONResponse({"ok": True, "is_admin": True})
    attach_uid_cookie(out, uid)
    out.set_cookie(
        key=ADMIN_COOKIE_NAME,
        value=_sign_admin_token(uid),
        max_age=ADMIN_COOKIE_MAX_AGE,
        httponly=True,
        samesite="lax",
        secure=COOKIE_SECURE,
    )
    return out


@app.post("/api/admin/logout")
def admin_logout():
    out = JSONResponse({"ok": True, "is_admin": False})
    out.delete_cookie(ADMIN_COOKIE_NAME)
    return out


@app.post("/api/plan/start-trial")
def start_trial(request: Request):
    uid = resolve_user_id(request)
    user = get_or_create_user(uid)
    if user["plan"] != "free":
        return JSONResponse({"error": "お試しプランは無料プランのみ開始できます。"}, status_code=400)
    if user["trial_used"]:
        return JSONResponse({"error": "1ヶ月有料お試しプラン（初月¥500→翌月¥900自動更新）はお1人様1回限りです。"}, status_code=400)
    started = now_jst()
    expires = started + timedelta(days=31)
    with get_conn() as conn:
        conn.execute(
            """
            UPDATE users
            SET plan = 'trial', trial_used = 1, trial_started_at = ?, trial_expires_at = ?
            WHERE user_id = ?
            """,
            (started.isoformat(), expires.isoformat(), uid),
        )
        conn.commit()
    out = JSONResponse({
        "message": f"お試しプラン（月{TRIAL_MONTHLY_CREDITS}pt・初月¥500・翌月¥900自動更新・いつでも解約可）を開始しました！"
    })
    attach_uid_cookie(out, uid)
    return out


@app.post("/api/plan/cancel")
def cancel_plan(
    request: Request,
    reason: str = Form(...),
    other_text: str = Form(default=""),
):
    uid = resolve_user_id(request)
    user = get_or_create_user(uid)
    prev_plan = user["plan"]
    if prev_plan not in ("trial", "pro", "family"):
        return JSONResponse({"error": "解約対象となる有料プランがありません。"}, status_code=400)

    cancel_id = str(uuid.uuid4())
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO subscription_cancellations
            (cancel_id, user_id, previous_plan, reason, other_text, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (cancel_id, uid, prev_plan, reason.strip(), other_text.strip(), now_jst().isoformat()),
        )
        if prev_plan == "family" and user["family_group_id"]:
            conn.execute(
                "DELETE FROM family_members WHERE group_id = ? AND user_id = ?",
                (user["family_group_id"], uid),
            )
        conn.execute(
            "UPDATE users SET plan = 'free', family_group_id = NULL WHERE user_id = ?",
            (uid,),
        )
        conn.commit()

    out = JSONResponse({
        "message": "解約手続きと理由の送信が完了しました。次回更新以降の自動請求は発生せず、無料プランへ切り替わりました。"
    })
    attach_uid_cookie(out, uid)
    return out


@app.post("/api/plan/buy-addon")
def buy_addon_pack(request: Request, confirmed: str = Form(default="false")):
    if confirmed.lower() not in ("1", "true", "yes", "on"):
        return JSONResponse({"error": "課金前の確認チェックが必要です。"}, status_code=400)
    uid = resolve_user_id(request)
    status = get_user_status(uid, is_admin=verify_admin_request(request))
    plan = status["plan"]
    if not status["is_paid"]:
        return JSONResponse({"error": "追加単発パックは有料プラン限定です。"}, status_code=400)
    add_bonus_credits(uid, plan, ADDON_PACK_CREDITS)
    plan_names = {
        "trial": "1ヶ月お試し",
        "pro": "有料プラン",
        "family": "ファミリープラン",
    }
    out = JSONResponse({
        "message": f"{plan_names.get(plan, plan)}の枠のみに +{ADDON_PACK_CREDITS}pt（¥{ADDON_PACK_PRICE_YEN}）を付与しました。"
    })
    attach_uid_cookie(out, uid)
    return out


@app.post("/api/family/create")
def create_family(request: Request):
    uid = resolve_user_id(request)
    user = get_or_create_user(uid)
    if user["plan"] != "family":
        return JSONResponse({"error": "招待コードの発行はファミリープラン限定です。"}, status_code=403)
    group_id = str(uuid.uuid4())
    code = "FAM-" + secrets.token_hex(3).upper()
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO family_groups (group_id, invite_code, owner_user_id, max_members, created_at) VALUES (?, ?, ?, 4, ?)",
            (group_id, code, uid, now_jst().isoformat()),
        )
        conn.execute(
            "INSERT OR REPLACE INTO family_members (group_id, user_id, joined_at) VALUES (?, ?, ?)",
            (group_id, uid, now_jst().isoformat()),
        )
        conn.execute(
            "UPDATE users SET plan = 'family', family_group_id = ? WHERE user_id = ?",
            (group_id, uid),
        )
        conn.commit()
    out = JSONResponse({"invite_code": code, "max_members": 4})
    attach_uid_cookie(out, uid)
    return out


@app.post("/api/family/join")
def join_family(request: Request, invite_code: str = Form(...)):
    uid = resolve_user_id(request)
    user = get_or_create_user(uid)
    code = invite_code.strip().upper()
    with get_conn() as conn:
        g = conn.execute("SELECT * FROM family_groups WHERE invite_code = ?", (code,)).fetchone()
        if not g:
            return JSONResponse({"error": "招待コードが見つかりません。"}, status_code=404)
        cnt = conn.execute(
            "SELECT COUNT(*) AS c FROM family_members WHERE group_id = ?", (g["group_id"],)
        ).fetchone()["c"]
        already = conn.execute(
            "SELECT 1 FROM family_members WHERE group_id = ? AND user_id = ?", (g["group_id"], uid)
        ).fetchone()
        if not already and cnt >= g["max_members"]:
            return JSONResponse({"error": f"この招待コードは上限（自分含む{g['max_members']}人）に達しています。"}, status_code=400)
        if user["family_group_id"] and user["family_group_id"] != g["group_id"]:
            conn.execute(
                "DELETE FROM family_members WHERE group_id = ? AND user_id = ?",
                (user["family_group_id"], uid),
            )
        conn.execute(
            "INSERT OR REPLACE INTO family_members (group_id, user_id, joined_at) VALUES (?, ?, ?)",
            (g["group_id"], uid, now_jst().isoformat()),
        )
        conn.execute(
            "UPDATE users SET plan = 'family', family_group_id = ? WHERE user_id = ?",
            (g["group_id"], uid),
        )
        conn.commit()
    out = JSONResponse({"message": f"ファミリー・フレンドプランに参加しました（月額¥{FAMILY_MONTHLY_PRICE_YEN:,}・各月{FAMILY_MEMBER_BASE_CREDITS}pt）"})
    attach_uid_cookie(out, uid)
    return out


@app.post("/api/family/addon-requests/create")
def create_family_addon_request(request: Request, payer_mode: str = Form(...)):
    if payer_mode not in ("member", "owner"):
        return JSONResponse({"error": "支払い方法の指定が不正です。"}, status_code=400)
    uid = resolve_user_id(request)
    user = get_or_create_user(uid)
    gid = user["family_group_id"]
    if user["plan"] != "family" or not gid:
        return JSONResponse({"error": "ファミリーグループに所属していません。"}, status_code=400)
    with get_conn() as conn:
        g = conn.execute("SELECT * FROM family_groups WHERE group_id = ?", (gid,)).fetchone()
        if not g:
            return JSONResponse({"error": "グループが見つかりません。"}, status_code=404)
        if g["owner_user_id"] == uid:
            return JSONResponse({"error": "オーナーは上部から直接購入してください。"}, status_code=400)
        req_id = str(uuid.uuid4())
        conn.execute(
            """
            INSERT INTO family_addon_requests
            (req_id, group_id, requester_user_id, payer_mode, credits, price_yen, status, created_at)
            VALUES (?, ?, ?, ?, ?, ?, 'pending', ?)
            """,
            (req_id, gid, uid, payer_mode, ADDON_PACK_CREDITS, ADDON_PACK_PRICE_YEN, now_jst().isoformat()),
        )
        conn.commit()
    mode_label = "オーナー払い" if payer_mode == "owner" else "自分が払う"
    out = JSONResponse({"message": f"追加パック申請（{mode_label}・¥{ADDON_PACK_PRICE_YEN}/+{ADDON_PACK_CREDITS}pt）を送信しました。オーナー承認後に反映されます。"})
    attach_uid_cookie(out, uid)
    return out


@app.post("/api/family/addon-requests/approve")
def approve_family_addon_request(request: Request, req_id: str = Form(...)):
    uid = resolve_user_id(request)
    user = get_or_create_user(uid)
    gid = user["family_group_id"]
    if user["plan"] != "family" or not gid:
        return JSONResponse({"error": "ファミリーグループに所属していません。"}, status_code=400)
    with get_conn() as conn:
        g = conn.execute("SELECT * FROM family_groups WHERE group_id = ?", (gid,)).fetchone()
        if not g or g["owner_user_id"] != uid:
            return JSONResponse({"error": "オーナーのみ追加課金を承認できます。"}, status_code=403)
        req_row = conn.execute(
            "SELECT * FROM family_addon_requests WHERE req_id = ? AND group_id = ? AND status = 'pending'",
            (req_id, gid),
        ).fetchone()
        if not req_row:
            return JSONResponse({"error": "承認待ちの申請が見つかりません。"}, status_code=404)
        conn.execute(
            "UPDATE family_addon_requests SET status = 'approved', approved_at = ? WHERE req_id = ?",
            (now_jst().isoformat(), req_id),
        )
        conn.commit()
    add_bonus_credits(req_row["requester_user_id"], "family", int(req_row["credits"]))
    out = JSONResponse({"message": f"承認完了：ファミリー枠に +{req_row['credits']}pt を付与しました。"})
    attach_uid_cookie(out, uid)
    return out


@app.post("/api/family/addon-requests/reject")
def reject_family_addon_request(request: Request, req_id: str = Form(...)):
    uid = resolve_user_id(request)
    user = get_or_create_user(uid)
    gid = user["family_group_id"]
    if user["plan"] != "family" or not gid:
        return JSONResponse({"error": "ファミリーグループに所属していません。"}, status_code=400)
    with get_conn() as conn:
        g = conn.execute("SELECT * FROM family_groups WHERE group_id = ?", (gid,)).fetchone()
        if not g or g["owner_user_id"] != uid:
            return JSONResponse({"error": "オーナーのみ却下できます。"}, status_code=403)
        conn.execute(
            "UPDATE family_addon_requests SET status = 'rejected' WHERE req_id = ? AND group_id = ?",
            (req_id, gid),
        )
        conn.commit()
    out = JSONResponse({"message": "申請を却下しました。"})
    attach_uid_cookie(out, uid)
    return out


@app.post("/api/family/kick")
def kick_family_member(request: Request, target_user_id: str = Form(...)):
    uid = resolve_user_id(request)
    user = get_or_create_user(uid)
    gid = user["family_group_id"]
    if user["plan"] != "family" or not gid:
        return JSONResponse({"error": "ファミリーグループに所属していません。"}, status_code=400)
    with get_conn() as conn:
        g = conn.execute("SELECT * FROM family_groups WHERE group_id = ?", (gid,)).fetchone()
        if not g or g["owner_user_id"] != uid:
            return JSONResponse({"error": "オーナーのみメンバーを削除できます。"}, status_code=403)
        if target_user_id == uid:
            return JSONResponse({"error": "オーナー自身は削除できません。"}, status_code=400)
        conn.execute("DELETE FROM family_members WHERE group_id = ? AND user_id = ?", (gid, target_user_id))
        conn.execute("UPDATE users SET plan = 'free', family_group_id = NULL WHERE user_id = ?", (target_user_id,))
        notice_id = str(uuid.uuid4())
        conn.execute(
            """
            INSERT INTO family_removal_notices (notice_id, user_id, group_id, message, created_at, acknowledged)
            VALUES (?, ?, ?, ?, ?, 0)
            """,
            (
                notice_id,
                target_user_id,
                gid,
                "オーナーによりファミリーグループから削除されました。現在は無料プランに戻っています。",
                now_jst().isoformat(),
            ),
        )
        conn.commit()
    out = JSONResponse({"message": "メンバーを削除しました（対象ユーザーへ通知を送信しました）。"})
    attach_uid_cookie(out, uid)
    return out


@app.post("/api/family/removal-notice/ack")
def ack_removal_notice(request: Request, notice_id: str = Form(...)):
    uid = resolve_user_id(request)
    with get_conn() as conn:
        conn.execute(
            "UPDATE family_removal_notices SET acknowledged = 1 WHERE notice_id = ? AND user_id = ?",
            (notice_id, uid),
        )
        conn.commit()
    out = JSONResponse({"ok": True})
    attach_uid_cookie(out, uid)
    return out


@app.post("/api/family/rotate-code")
def rotate_family_code(request: Request):
    uid = resolve_user_id(request)
    user = get_or_create_user(uid)
    gid = user["family_group_id"]
    if user["plan"] != "family" or not gid:
        return JSONResponse({"error": "ファミリーグループに所属していません。"}, status_code=400)
    with get_conn() as conn:
        g = conn.execute("SELECT * FROM family_groups WHERE group_id = ?", (gid,)).fetchone()
        if not g or g["owner_user_id"] != uid:
            return JSONResponse({"error": "オーナーのみ招待コードを再発行できます。"}, status_code=403)
        new_code = "FAM-" + secrets.token_hex(3).upper()
        conn.execute("UPDATE family_groups SET invite_code = ? WHERE group_id = ?", (new_code, gid))
        conn.commit()
    out = JSONResponse({"invite_code": new_code})
    attach_uid_cookie(out, uid)
    return out


@app.post("/api/test/set-plan")
def test_set_plan(request: Request, plan: str = Form(...)):
    if not is_test_allowed(request):
        return JSONResponse({"error": "テストモードが無効です（管理者ログインが必要です）"}, status_code=403)
    if plan not in ("free", "trial", "pro", "family"):
        return JSONResponse({"error": "不正なプラン名です"}, status_code=400)
    try:
        uid = resolve_user_id(request)
        get_or_create_user(uid)
        with get_conn() as conn:
            if plan == "trial":
                started = now_jst()
                expires = started + timedelta(days=31)
                conn.execute(
                    "UPDATE users SET plan = 'trial', trial_used = 1, trial_started_at = ?, trial_expires_at = ? WHERE user_id = ?",
                    (started.isoformat(), expires.isoformat(), uid),
                )
            else:
                conn.execute("UPDATE users SET plan = ? WHERE user_id = ?", (plan, uid))
            conn.commit()
        out = JSONResponse({"ok": True, "plan": plan})
        attach_uid_cookie(out, uid)
        return out
    except Exception as e:
        return JSONResponse({"error": f"プラン切替エラー: {e}"}, status_code=500)


@app.post("/api/test/reset-usage")
def test_reset_usage(request: Request):
    if not is_test_allowed(request):
        return JSONResponse({"error": "テストモードが無効です（管理者ログインが必要です）"}, status_code=403)
    try:
        uid = resolve_user_id(request)
        with get_conn() as conn:
            conn.execute("DELETE FROM daily_usage WHERE user_id = ? AND date_jst = ?", (uid, today_jst()))
            conn.execute("DELETE FROM monthly_credits WHERE user_id = ? AND month_jst = ?", (uid, month_jst()))
            conn.execute("UPDATE users SET trial_used = 0 WHERE user_id = ?", (uid,))
            conn.commit()
        out = JSONResponse({"ok": True})
        attach_uid_cookie(out, uid)
        return out
    except Exception as e:
        return JSONResponse({"error": f"リセットエラー: {e}"}, status_code=500)


@app.post("/analyze")
async def analyze_risk(
    request: Request,
    category: str = Form(default="harassment"),
    input_tab: str = Form(default="text"),
    text: str = Form(default=""),
    audio_seconds: float = Form(default=0.0),
    images: List[UploadFile] = File(default=[]),
    audio: UploadFile | None = File(default=None),
):
    try:
        cl = request.headers.get("content-length")
        if cl and cl.isdigit() and int(cl) > MAX_TOTAL_UPLOAD_BYTES:
            return JSONResponse({
                "ad_locked": False,
                "is_error": True,
                "result": "送信データの合計サイズが上限（350MB）を超えています（回数消費なし）。",
                "contacts": SUPPORT_CONTACTS.get(category, SUPPORT_CONTACTS["unsure"]),
                "mismatch_target": None,
            })

        if client is None:
            return JSONResponse({
                "ad_locked": False,
                "is_error": True,
                "result": f"⚠️ GEMINI_API_KEY が未設定です（回数消費なし）。メールサポート（{SUPPORT_EMAIL}）へご連絡ください。",
                "contacts": SUPPORT_CONTACTS.get(category, SUPPORT_CONTACTS["unsure"]),
                "mismatch_target": None,
            })

        tab = input_tab if input_tab in ("text", "image", "audio", "record") else "text"
        uid = resolve_user_id(request)
        status = get_user_status(uid, is_admin=verify_admin_request(request))
        plan = status["plan"]
        is_paid = status["is_paid"]

        valid_images = [img for img in images if img is not None and img.filename] if tab == "image" else []
        has_audio = (audio is not None and bool(audio.filename)) if tab in ("audio", "record") else False
        effective_text = text if tab in ("text", "image", "audio", "record") else ""

        if not is_paid and tab in ("audio", "record"):
            return JSONResponse({
                "ad_locked": False,
                "is_error": True,
                "result": "音声ファイル・その場録音タブは有料プラン限定機能です（補足メモのみの送信も不可／回数消費なし）。",
                "contacts": SUPPORT_CONTACTS.get(category, SUPPORT_CONTACTS["unsure"]),
                "mismatch_target": None,
            })

        if tab == "text" and not effective_text.strip():
            return JSONResponse({
                "ad_locked": False,
                "is_error": True,
                "result": "テキストを入力してください（回数消費なし）。",
                "contacts": SUPPORT_CONTACTS.get(category, SUPPORT_CONTACTS["unsure"]),
                "mismatch_target": None,
            })
        if tab == "image" and not valid_images:
            return JSONResponse({
                "ad_locked": False,
                "is_error": True,
                "result": "写真・画像を選択または撮影してください（回数消費なし）。",
                "contacts": SUPPORT_CONTACTS.get(category, SUPPORT_CONTACTS["unsure"]),
                "mismatch_target": None,
            })
        if tab in ("audio", "record") and not has_audio:
            return JSONResponse({
                "ad_locked": False,
                "is_error": True,
                "result": "音声・録音データが見つかりません（回数消費なし）。",
                "contacts": SUPPORT_CONTACTS.get(category, SUPPORT_CONTACTS["unsure"]),
                "mismatch_target": None,
            })

        if not is_paid:
            if status["daily_used"] >= FREE_DAILY_LIMIT:
                return JSONResponse({
                    "ad_locked": False,
                    "is_error": True,
                    "result": f"本日の無料利用上限（{FREE_DAILY_LIMIT}回）に達しました。初月¥500（翌月¥900自動更新・いつでも解約可）等をご検討ください。",
                    "contacts": SUPPORT_CONTACTS.get(category, SUPPORT_CONTACTS["unsure"]),
                    "mismatch_target": None,
                })
            if tab == "text" and len(effective_text) > FREE_TEXT_LIMIT:
                return JSONResponse({
                    "ad_locked": False,
                    "is_error": True,
                    "result": f"無料プランのテキスト上限は{FREE_TEXT_LIMIT}文字です（現在 {len(effective_text)}文字／回数消費なし）。",
                    "contacts": SUPPORT_CONTACTS.get(category, SUPPORT_CONTACTS["unsure"]),
                    "mismatch_target": None,
                })
            if tab == "image" and len(valid_images) > FREE_MAX_IMAGES:
                return JSONResponse({
                    "ad_locked": False,
                    "is_error": True,
                    "result": f"無料プランの画像は{FREE_MAX_IMAGES}枚までです（回数消費なし）。",
                    "contacts": SUPPORT_CONTACTS.get(category, SUPPORT_CONTACTS["unsure"]),
                    "mismatch_target": None,
                })
        else:
            if tab == "image" and len(valid_images) > PAID_MAX_IMAGES:
                return JSONResponse({
                    "ad_locked": False,
                    "is_error": True,
                    "result": f"有料プランの画像は最大{PAID_MAX_IMAGES}枚までです（回数消費なし）。",
                    "contacts": SUPPORT_CONTACTS.get(category, SUPPORT_CONTACTS["unsure"]),
                    "mismatch_target": None,
                })
            cost = estimate_credit_cost_by_tab(tab, len(valid_images), has_audio, audio_seconds)
            cr = status["credits"]
            if cr["remaining_credits"] < cost:
                return JSONResponse({
                    "ad_locked": False,
                    "is_error": True,
                    "credit_shortage": True,
                    "result": (
                        f"今月のクレジット上限（残 {cr['remaining_credits']}pt / 必要 {cost}pt）に達しました。"
                        f"追加パック（¥{ADDON_PACK_PRICE_YEN} / +{ADDON_PACK_CREDITS}pt・要オーナー承認）をご検討ください。"
                    ),
                    "contacts": SUPPORT_CONTACTS.get(category, SUPPORT_CONTACTS["unsure"]),
                    "mismatch_target": None,
                })

        contents = []
        if tab == "text":
            contents.append(f"【相談テキスト】\n{effective_text}")
        elif tab == "image":
            if effective_text.strip():
                contents.append(f"【画像補足メモ】\n{effective_text}")
            for img in valid_images:
                img_bytes = await img.read()
                if len(img_bytes) > MAX_IMAGE_BYTES:
                    return JSONResponse({
                        "ad_locked": False,
                        "is_error": True,
                        "result": f"画像「{img.filename}」が10MBを超えています（回数消費なし）。",
                        "contacts": SUPPORT_CONTACTS.get(category, SUPPORT_CONTACTS["unsure"]),
                        "mismatch_target": None,
                    })
                if img_bytes:
                    contents.append(types.Part.from_bytes(data=img_bytes, mime_type=img.content_type or "image/jpeg"))
        elif tab in ("audio", "record") and audio is not None:
            if effective_text.strip():
                contents.append(f"【音声補足メモ】\n{effective_text}")
            audio_bytes = await audio.read()
            if len(audio_bytes) > MAX_AUDIO_BYTES:
                return JSONResponse({
                    "ad_locked": False,
                    "is_error": True,
                    "result": "音声ファイルが300MBを超えています（回数消費なし）。",
                    "contacts": SUPPORT_CONTACTS.get(category, SUPPORT_CONTACTS["unsure"]),
                    "mismatch_target": None,
                })
            if audio_bytes:
                mime_type = audio.content_type or "audio/webm"
                if ";" in mime_type:
                    mime_type = mime_type.split(";", 1)[0].strip()
                contents.append(types.Part.from_bytes(data=audio_bytes, mime_type=mime_type))

        if not contents:
            return JSONResponse({
                "ad_locked": False,
                "is_error": True,
                "result": "選択した相談方法のデータが空です（回数消費なし）。",
                "contacts": SUPPORT_CONTACTS.get(category, SUPPORT_CONTACTS["unsure"]),
                "mismatch_target": None,
            })

        system_instruction = SYSTEM_INSTRUCTIONS.get(category, SYSTEM_INSTRUCTIONS["harassment"])
        if is_paid:
            mode_prompt = "有料プランの【詳細分析モード】で、根拠・注意点・一般的な確認ステップまで詳しく整理してください（法的断定・誹謗中傷は厳禁）。"
        else:
            mode_prompt = (
                "無料プランの【基本判定モード】で簡潔に出力し、最後に"
                "「💎 詳細整理・証拠保全メモ・追質問は有料プラン（初月¥500→翌月¥900自動更新・いつでも解約可）でご利用いただけます」と1行添えてください。"
            )
        contents.append(mode_prompt)

        result_text, used_model, err = generate_with_fallback(contents, system_instruction)
        if err is not None or not result_text:
            err_msg = (
                f"⚠️ AI判定の取得に失敗しました（回数消費なし・試行モデル: {used_model}）。\n"
                f"原因メモ: {str(err)}\n"
                f"不具合が続く場合はメールサポート（{SUPPORT_EMAIL}）へご連絡ください。"
            )
            out = JSONResponse({
                "ad_locked": False,
                "is_error": True,
                "used_model": used_model,
                "result": err_msg,
                "contacts": SUPPORT_CONTACTS.get(category, SUPPORT_CONTACTS["unsure"]),
                "mismatch_target": None,
            })
            attach_uid_cookie(out, uid)
            return out

        m = re.match(r"^\[\[MISMATCH:(harassment|job)\]\]\s*", result_text)
        if m:
            target = m.group(1)
            clean_msg = result_text[m.end():].strip() or "相談内容が選択ジャンルと異なっています。推奨ジャンルに切り替えてください。"
            out = JSONResponse({"ad_locked": False, "is_error": True, "used_model": used_model, "mismatch_target": target, "result": clean_msg, "contacts": []})
            attach_uid_cookie(out, uid)
            return out

        if not is_paid:
            increment_daily_count(uid)
        else:
            cost = estimate_credit_cost_by_tab(tab, len(valid_images), has_audio, audio_seconds)
            consume_monthly_credits(uid, plan, cost)

        payload = {
            "result": result_text,
            "used_model": used_model,
            "contacts": SUPPORT_CONTACTS.get(category, SUPPORT_CONTACTS["unsure"]),
            "mismatch_target": None,
            "is_error": False,
        }

        if not is_paid:
            token = secrets.token_urlsafe(16)
            now_ts = time.time()
            save_pending_ad(token, uid, now_ts + AD_WAIT_SECONDS, now_ts + 600, payload)
            out = JSONResponse({"ad_locked": True, "token": token, "wait_seconds": AD_WAIT_SECONDS})
            attach_uid_cookie(out, uid)
            return out

        out = JSONResponse({"ad_locked": False, **payload})
        attach_uid_cookie(out, uid)
        return out
    except Exception as e:
        return JSONResponse({
            "ad_locked": False,
            "is_error": True,
            "result": f"⚠️ 処理中に問題が発生しました（回数消費なし）。メールサポート（{SUPPORT_EMAIL}）へご連絡ください。\n詳細: {str(e)}",
            "contacts": SUPPORT_CONTACTS.get(category, SUPPORT_CONTACTS["unsure"]),
            "mismatch_target": None,
        })


@app.get("/api/result/{token}")
def get_locked_result(request: Request, token: str):
    uid = resolve_user_id(request)
    state, data = pop_pending_ad(token, uid)
    out_status = 200
    if state == "forbidden":
        out_status = 403
        res = JSONResponse({"result": "この結果にアクセスする権限がありません。", "contacts": [], "mismatch_target": None, "is_error": True}, status_code=out_status)
    elif state == "expired":
        res = JSONResponse({"result": "結果の有効期限が切れました。もう一度判定してください。", "contacts": [], "mismatch_target": None, "is_error": True}, status_code=out_status)
    elif state == "locked":
        res = JSONResponse({"result": f"広告カウントダウン中です（あと {data} 秒）。", "contacts": [], "mismatch_target": None, "is_error": True}, status_code=out_status)
    else:
        res = JSONResponse(data, status_code=out_status)
    attach_uid_cookie(res, uid)
    return res


@app.post("/api/followup")
async def followup(
    request: Request,
    category: str = Form(default="harassment"),
    prev_result: str = Form(default=""),
    question: str = Form(default=""),
    history_json: str = Form(default="[]"),
):
    try:
        if client is None:
            return {"result": f"GEMINI_API_KEY が未設定です。メールサポート（{SUPPORT_EMAIL}）へご連絡ください。"}
        uid = resolve_user_id(request)
        status = get_user_status(uid, is_admin=verify_admin_request(request))
        plan = status["plan"]
        if not status["is_paid"]:
            return {"result": "追質問は有料プラン限定機能です。"}
        if not question.strip():
            return {"result": "質問内容を入力してください。"}
        if status["credits"]["remaining_credits"] < CREDIT_COST_TEXT:
            return {
                "credit_shortage": True,
                "result": f"今月のクレジット上限に達しました。追加パック（¥{ADDON_PACK_PRICE_YEN}/+{ADDON_PACK_CREDITS}pt）をご検討ください。",
            }

        history_lines = []
        try:
            turns = json.loads(history_json)
            if isinstance(turns, list):
                for t in turns[-4:]:
                    if isinstance(t, dict) and t.get("q") and t.get("a"):
                        history_lines.append(f"Q: {t['q']}\nA: {t['a']}")
        except Exception:
            pass

        history_block = ("\n\n【これまでの追質問履歴】\n" + "\n---\n".join(history_lines)) if history_lines else ""
        prompt = f"""
以下は直前の診断結果です。これを踏まえて、相談者の追加質問に一般的・実践的な確認ポイントを答えてください。
※法的断定（違法・勝訴・返金確定等）や特定企業・個人の誹謗中傷・詐欺断定は絶対に行わないでください。

【直前の診断結果】
{prev_result}{history_block}

【追加質問】
{question}
"""
        text, _, err = generate_with_fallback(
            [prompt],
            SYSTEM_INSTRUCTIONS.get(category, SYSTEM_INSTRUCTIONS["unsure"]),
        )
        if err is not None or not text:
            return {"result": f"追質問の取得に失敗しました: {str(err)}"}
        consume_monthly_credits(uid, plan, CREDIT_COST_TEXT)
        return {"result": text}
    except Exception as e:
        return {"result": f"追質問の処理中に問題が発生しました: {str(e)}"}
