#!/usr/bin/env python3
"""
ImageGram V3 - Noir Notebook edition.

V3 scope:
- Keep the V2 dark notebook feed, upload flow, likes, and comments
- Add user registration, login, logout, and a private user details page
- First-time users create a unique username and password after OTP verification
- Returning users can log in anytime with the same email address and password

OTP mode:
- Production: configure SMTP environment variables to send registration OTPs by email.
- Local development: if SMTP is not configured, the OTP is printed only in the server terminal.
- The OTP is never shown on the verification webpage and is not stored in plain text.

Important content design:
This version uses a Death Note-inspired dark notebook aesthetic, but it avoids
copyrighted assets/logos and avoids collecting real-world harm instructions.
The form wording is intentionally fictional and non-actionable.

Run:
    python app.py
Then open:
    http://127.0.0.1:8000
"""

from __future__ import annotations

import hashlib
import hmac
import html
import io
import ipaddress
import json
import mimetypes
import os
import re
import secrets
import smtplib
import sqlite3
import struct
import threading
import uuid
from email.message import EmailMessage
from datetime import datetime, timedelta, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Optional
from urllib.parse import parse_qs, quote, unquote, urlparse

from PIL import Image, ImageOps, UnidentifiedImageError

BASE_DIR = Path(__file__).resolve().parent


def env_flag(name: str, default: bool = False) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def normalize_ip_literal(value: str) -> str:
    """Return a normalized IP literal, or an empty string when invalid.

    Header values must be validated before they influence rate limiting. This
    avoids accepting arbitrary spoofed text, hostnames, or malformed endpoint
    values as a distinct client identity.
    """
    candidate = (value or "").strip().strip('"').strip("'")
    if not candidate or candidate.lower() == "unknown":
        return ""

    # Some server/client values can appear as [IPv6]:port or IPv4:port.
    if candidate.startswith("[") and "]" in candidate:
        candidate = candidate[1:candidate.index("]")]
    else:
        try:
            return str(ipaddress.ip_address(candidate))
        except ValueError:
            if candidate.count(":") == 1:
                host, port = candidate.rsplit(":", 1)
                if port.isdigit():
                    candidate = host

    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return ""


def parse_trusted_proxy_networks(raw_value: str) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    """Parse comma-separated trusted proxy IPs/CIDRs from configuration."""
    networks = []
    invalid = []
    for item in (raw_value or "").split(","):
        entry = item.strip()
        if not entry:
            continue
        try:
            networks.append(ipaddress.ip_network(entry, strict=False))
        except ValueError:
            invalid.append(entry)
    if invalid:
        raise RuntimeError("Invalid TRUSTED_PROXY_IPS entries: " + ", ".join(invalid))
    return tuple(networks)


def parse_client_ip_header_order(raw_value: str) -> tuple[str, ...]:
    allowed = {"x-forwarded-for", "x-real-ip", "cf-connecting-ip"}
    headers = []
    invalid = []
    for item in (raw_value or "x-forwarded-for").split(","):
        header = item.strip().lower()
        if not header:
            continue
        if header not in allowed:
            invalid.append(header)
            continue
        if header not in headers:
            headers.append(header)
    if invalid:
        raise RuntimeError("Invalid CLIENT_IP_HEADERS entries: " + ", ".join(invalid))
    return tuple(headers or ["x-forwarded-for"])


def ip_in_networks(ip_text: str, networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]) -> bool:
    normalized = normalize_ip_literal(ip_text)
    if not normalized:
        return False
    address = ipaddress.ip_address(normalized)
    return any(address in network for network in networks)


def first_untrusted_forwarded_ip(forwarded_for: str) -> str:
    """Select the safest client IP from X-Forwarded-For.

    X-Forwarded-For is a chain: client, proxy1, proxy2. When the direct peer is
    trusted, walk right-to-left and return the first address that is not one of
    our trusted proxies. This avoids blindly trusting a spoofed leftmost value.
    """
    forwarded_ips = [normalize_ip_literal(part) for part in (forwarded_for or "").split(",")]
    forwarded_ips = [ip for ip in forwarded_ips if ip]
    if not forwarded_ips:
        return ""

    for candidate in reversed(forwarded_ips):
        if not ip_in_networks(candidate, TRUSTED_PROXY_NETWORKS):
            return candidate
    return forwarded_ips[0]


def load_local_env_file() -> None:
    """Load simple KEY=VALUE pairs from .env for local Windows/testing runs.

    Real hosting platforms should still use their Environment Variables UI.
    Existing OS environment variables are not overwritten.
    """
    env_path = BASE_DIR / ".env"
    if not env_path.exists():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.lower().startswith("export "):
            line = line[7:].strip()
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


load_local_env_file()

# Deployment-friendly paths:
# - Locally, data remains in this app folder.
# - On hosting platforms, set DATA_DIR to a persistent disk/volume path
#   so the SQLite database and uploaded images survive redeploys/restarts.
DATA_DIR = Path(os.environ.get("DATA_DIR", str(BASE_DIR))).resolve()
UPLOAD_DIR = Path(os.environ.get("UPLOAD_DIR", str(DATA_DIR / "uploads"))).resolve()
STATIC_DIR = BASE_DIR / "static"
DB_PATH = Path(os.environ.get("DATABASE_PATH", str(DATA_DIR / "imagegram.db"))).resolve()
DB_BUSY_TIMEOUT_MS = int(os.environ.get("DB_BUSY_TIMEOUT_MS", "5000"))
DB_ENABLE_WAL = os.environ.get("DB_ENABLE_WAL", "1").lower() not in {"0", "false", "no", "off"}
DB_RUNTIME_CLEANUP_INTERVAL_SECONDS = int(os.environ.get("DB_RUNTIME_CLEANUP_INTERVAL_SECONDS", str(60 * 60)))
SCHEMA_VERSION = 3
REQUIRED_SCHEMA_TABLES = (
    "schema_version",
    "users",
    "registration_otps",
    "password_reset_otps",
    "admin_audit_log",
    "user_sessions",
    "rate_limit_events",
    "communities",
    "community_aliases",
    "posts",
    "comments",
    "post_likes",
    "reports",
)

# Local testing uses 127.0.0.1. Cloud hosting requires 0.0.0.0.
APP_ENV = os.environ.get("APP_ENV", "development").strip().lower()
IS_PRODUCTION = APP_ENV in {"production", "prod"}
APP_BASE_URL = os.environ.get("APP_BASE_URL", "").strip().rstrip("/")
HOST = os.environ.get("HOST") or ("0.0.0.0" if os.environ.get("PORT") else "127.0.0.1")
PORT = int(os.environ.get("PORT", "8000"))
COOKIE_SECURE = env_flag("COOKIE_SECURE", False)
REGISTRATION_ENABLED = env_flag("REGISTRATION_ENABLED", True)
PRIVATE_SECRET_MIN_CHARS = max(32, int(os.environ.get("PRIVATE_SECRET_MIN_CHARS", "32")))
TRUST_PROXY_HEADERS = env_flag("TRUST_PROXY_HEADERS", False)
TRUSTED_PROXY_IPS_RAW = os.environ.get("TRUSTED_PROXY_IPS", "").strip()
TRUSTED_PROXY_NETWORKS = parse_trusted_proxy_networks(TRUSTED_PROXY_IPS_RAW)
CLIENT_IP_HEADERS = parse_client_ip_header_order(os.environ.get("CLIENT_IP_HEADERS", "x-forwarded-for"))
MAX_UPLOAD_BYTES = int(os.environ.get("MAX_UPLOAD_BYTES", str(10 * 1024 * 1024)))
MAX_UPLOAD_MB_LABEL = max(1, MAX_UPLOAD_BYTES // (1024 * 1024))
MAX_IMAGE_WIDTH = int(os.environ.get("MAX_IMAGE_WIDTH", "6000"))
MAX_IMAGE_HEIGHT = int(os.environ.get("MAX_IMAGE_HEIGHT", "6000"))
MAX_IMAGE_PIXELS = int(os.environ.get("MAX_IMAGE_PIXELS", "24000000"))
Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS
ALLOWED_EXTENSIONS = {"jpg", "jpeg", "png", "gif", "webp"}
ALLOWED_UPLOAD_CONTENT_TYPES = {
    "jpg": "image/jpeg",
    "jpeg": "image/jpeg",
    "png": "image/png",
    "gif": "image/gif",
    "webp": "image/webp",
}
STATIC_CACHE_SECONDS = 60 * 60
UPLOAD_CACHE_SECONDS = 5 * 60

# Permanent platform administrators.
# Keep admin identity out of code. Configure ADMIN_USERNAMES privately in .env/hosting settings.
# Multiple admins can be configured as: ADMIN_USERNAMES=YourAdmin,AnotherAdmin
# There is deliberately no hardcoded fallback admin username for public deployments.
ADMIN_USERNAMES_RAW = os.environ.get("ADMIN_USERNAMES", os.environ.get("ADMIN_USERNAME", ""))
ADMIN_USERNAMES_NORMALIZED = {
    username.strip().lower()
    for username in ADMIN_USERNAMES_RAW.split(",")
    if username.strip()
}

# Rate limiting stores only keyed hashes, not raw IP addresses, emails, or usernames.
PRIVACY_HASH_SECRET_RAW = os.environ.get("PRIVACY_HASH_SECRET", "").strip()
APP_SECRET_RAW = os.environ.get("APP_SECRET", "").strip()
PRIVACY_HASH_SECRET_CONFIGURED = bool(PRIVACY_HASH_SECRET_RAW or APP_SECRET_RAW)
PRIVACY_HASH_SECRET = (
    PRIVACY_HASH_SECRET_RAW
    or APP_SECRET_RAW
    or "imagegram-local-development-secret-change-me"
)
PLACEHOLDER_PRIVATE_VALUES = {
    "change-this-long-random-secret",
    "imagegram-local-development-secret-change-me",
    "replace-with-generated-48-byte-random-secret",
    "replace-with-long-random-secret",
    "replace-with-another-long-random-secret",
    "your-secret",
    "secret",
}
PLACEHOLDER_ADMIN_USERNAMES = {
    "replace-with-your-admin-username",
    "your-admin-username",
    "admin",
}
PLACEHOLDER_BASE_URLS = {
    "https://your-domain.example",
    "https://your-public-domain.example",
    "https://your-public-domain",
}
RATE_LIMIT_RETENTION_SECONDS = 24 * 60 * 60
_runtime_cleanup_last_at = 0
_runtime_cleanup_lock = threading.Lock()
RATE_LIMITS = {
    "register_start_ip": (5, 60 * 60),
    "register_start_login": (3, 60 * 60),
    "register_verify_ip": (20, 60 * 60),
    "register_verify_token": (8, 15 * 60),
    "login_ip": (20, 15 * 60),
    "login_login": (10, 15 * 60),
    "password_reset_request_ip": (5, 60 * 60),
    "password_reset_request_login": (3, 60 * 60),
    "password_reset_verify_ip": (20, 60 * 60),
    "password_reset_verify_token": (8, 15 * 60),
    "password_change_ip": (10, 60 * 60),
    "password_change_user": (5, 60 * 60),
    "upload_ip": (30, 60 * 60),
    "upload_user": (20, 60 * 60),
    "comment_ip": (60, 10 * 60),
    "comment_user": (30, 10 * 60),
    "like_ip": (120, 5 * 60),
    "like_user": (60, 5 * 60),
    "community_ip": (10, 60 * 60),
    "community_user": (5, 60 * 60),
    "report_ip": (20, 60 * 60),
    "report_user": (10, 60 * 60),
}

SESSION_COOKIE = "imagegram_session"
SESSION_DAYS = 30
SESSION_STORAGE_PREFIX = "v2$"
SESSION_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{32,256}$")
CSRF_COOKIE = "imagegram_csrf"
CSRF_TOKEN_PLACEHOLDER = "__IMAGEGRAM_CSRF_TOKEN__"
CSRF_STORAGE_PREFIX = "v2$"
CSRF_NONCE_RE = re.compile(r"^[A-Za-z0-9_-]{32,128}$")
CSRF_TOKEN_RE = re.compile(r"^v2\$[A-Za-z0-9_-]{32,128}\$[a-f0-9]{64}$")
OTP_EXPIRY_MINUTES = 10
PASSWORD_RESET_EXPIRY_MINUTES = int(os.environ.get("PASSWORD_RESET_EXPIRY_MINUTES", "15"))
OTP_MAX_VERIFY_ATTEMPTS = int(os.environ.get("OTP_MAX_VERIFY_ATTEMPTS", "5"))
OTP_DELIVERY_MODE = os.environ.get("OTP_DELIVERY_MODE", "auto").strip().lower()  # auto, smtp, or log
OTP_REQUIRE_DELIVERY = os.environ.get("OTP_REQUIRE_DELIVERY", "").lower() in {"1", "true", "yes", "on"}
SMTP_HOST = os.environ.get("SMTP_HOST", "").strip()
SMTP_PORT = int(os.environ.get("SMTP_PORT", "587"))
SMTP_USERNAME = os.environ.get("SMTP_USERNAME", "").strip()
SMTP_PASSWORD = os.environ.get("SMTP_PASSWORD", "")
SMTP_FROM = os.environ.get("SMTP_FROM", SMTP_USERNAME).strip()
SMTP_USE_SSL = os.environ.get("SMTP_USE_SSL", "").lower() in {"1", "true", "yes", "on"}
SMTP_USE_TLS = os.environ.get("SMTP_USE_TLS", "1").lower() not in {"0", "false", "no", "off"}
SMTP_TIMEOUT_SECONDS = int(os.environ.get("SMTP_TIMEOUT_SECONDS", "15"))
PASSWORD_ITERATIONS = 200_000

MAX_SUBJECT_CHARS = 90
MAX_FATE_CHARS = 220
MAX_REASON_CHARS = 320
MAX_COMMENTER_CHARS = 60
MAX_COMMENT_CHARS = 280
MAX_REPORT_DETAILS_CHARS = 500
MAX_USERNAME_CHARS = 24
MAX_LOGIN_ID_CHARS = 120
MIN_PASSWORD_CHARS = int(os.environ.get("MIN_PASSWORD_CHARS", "12"))
MAX_PASSWORD_CHARS = int(os.environ.get("MAX_PASSWORD_CHARS", "256"))
MAX_COMMUNITY_NAME_CHARS = 40
MAX_COMMUNITY_DESC_CHARS = 240
MAX_COMMUNITY_RULES_CHARS = 900
MAX_COMMUNITY_SLUG_CHARS = 32

USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,24}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
COMMUNITY_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{2,31}$")
REPORT_REASONS = {
    "spam": "Spam or scam",
    "harassment": "Harassment or abusive conduct",
    "privacy": "Private or personal information",
    "unsafe": "Unsafe, illegal, or harmful content",
    "copyright": "Copyright or ownership concern",
    "other": "Other policy concern",
}
ANONYMOUS_ADJECTIVES = [
    "Silent", "Hidden", "Quiet", "Midnight", "Shadow", "Silver", "Secret", "Calm",
    "Misty", "Crimson", "Ivory", "Golden", "Urban", "Blue", "Violet", "Lunar",
]
ANONYMOUS_NOUNS = [
    "Falcon", "Lotus", "River", "Comet", "Tiger", "Raven", "Mango", "Cipher",
    "Echo", "Lantern", "Wolf", "Phoenix", "Sparrow", "Atlas", "Nova", "Monk",
]


def unix_now() -> int:
    return int(datetime.now(timezone.utc).timestamp())


def utc_now_text() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def clean_display_date(value: str) -> str:
    return (value or "").replace("T", " ").replace("+00:00", " UTC")


def csrf_input() -> str:
    return f'<input type="hidden" name="csrf_token" value="{CSRF_TOKEN_PLACEHOLDER}">'


def valid_csrf_token_shape(token: str) -> bool:
    return CSRF_TOKEN_RE.fullmatch(token or "") is not None


def csrf_session_binding(session_token: str) -> str:
    """Return a stable non-secret binding value for the current browser session.

    Signed CSRF tokens are bound to the login session when present. Anonymous
    forms are bound to a fixed anonymous context. This prevents a forged CSRF
    cookie from becoming valid merely because the submitted form value matches
    the injected cookie value.
    """
    if valid_session_token_shape(session_token):
        return hash_session_token(session_token)
    return "anonymous"


def sign_csrf_nonce(nonce: str, session_token: str) -> str:
    binding = csrf_session_binding(session_token)
    return privacy_hash(f"csrf-token:{binding}:{nonce}")


def create_csrf_token(session_token: str = "") -> str:
    nonce = secrets.token_urlsafe(48)
    return f"{CSRF_STORAGE_PREFIX}{nonce}${sign_csrf_nonce(nonce, session_token)}"


def verify_signed_csrf_token(token: str, session_token: str = "") -> bool:
    if not valid_csrf_token_shape(token):
        return False
    try:
        _version, nonce, signature = token.split("$", 2)
    except ValueError:
        return False
    if not CSRF_NONCE_RE.fullmatch(nonce):
        return False
    expected = sign_csrf_nonce(nonce, session_token)
    return hmac.compare_digest(signature, expected)


def db_connect() -> sqlite3.Connection:
    """Create a SQLite connection with production-safe defaults.

    WAL reduces reader/writer blocking for small public deployments,
    busy_timeout allows short write contention to clear instead of failing
    immediately, and foreign_keys ensures declared cascades are enforced
    on every connection.
    """
    timeout_seconds = max(1, DB_BUSY_TIMEOUT_MS) / 1000
    conn = sqlite3.connect(DB_PATH, timeout=timeout_seconds)
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute(f"PRAGMA busy_timeout = {max(1, DB_BUSY_TIMEOUT_MS)}")
    if DB_ENABLE_WAL:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA synchronous = NORMAL")
    return conn


def parse_multipart_form(body: bytes, content_type: str) -> dict[str, dict[str, object]]:
    """Parse a small multipart/form-data request without external packages."""
    boundary_match = re.search(r"boundary=(?P<boundary>[^;]+)", content_type)
    if not boundary_match:
        raise ValueError("Missing multipart boundary")

    boundary = boundary_match.group("boundary").strip().strip('"')
    boundary_bytes = ("--" + boundary).encode("utf-8")
    form: dict[str, dict[str, object]] = {}

    for raw_part in body.split(boundary_bytes):
        if not raw_part or raw_part in {b"--", b"--\r\n"}:
            continue

        part = raw_part
        if part.startswith(b"\r\n"):
            part = part[2:]
        if part.endswith(b"\r\n"):
            part = part[:-2]
        if part.endswith(b"--"):
            part = part[:-2]
        if part.endswith(b"\r\n"):
            part = part[:-2]

        header_bytes, separator, value = part.partition(b"\r\n\r\n")
        if not separator:
            continue

        headers = header_bytes.decode("latin-1", errors="replace").split("\r\n")
        disposition = ""
        part_content_type = ""
        for header in headers:
            header_name, _, header_value = header.partition(":")
            header_name = header_name.lower().strip()
            header_value = header_value.strip()
            if header_name == "content-disposition":
                disposition = header_value
            elif header_name == "content-type":
                part_content_type = header_value.split(";", 1)[0].strip().lower()

        name_match = re.search(r'name="([^"]+)"', disposition)
        if not name_match:
            continue

        filename_match = re.search(r'filename="([^"]*)"', disposition)
        name = name_match.group(1)
        filename = filename_match.group(1) if filename_match else None
        form[name] = {"value": value, "filename": filename, "content_type": part_content_type}

    return form


def init_db() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    STATIC_DIR.mkdir(exist_ok=True)
    with db_connect() as conn:
        conn.execute("PRAGMA foreign_keys = ON")
        ensure_schema_version_table(conn)
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                username_normalized TEXT NOT NULL UNIQUE,
                login_id TEXT NOT NULL,
                login_id_normalized TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        ensure_column(conn, "users", "is_admin", "INTEGER NOT NULL DEFAULT 0")
        promote_reserved_admins(conn)
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS registration_otps (
                token TEXT PRIMARY KEY,
                username TEXT NOT NULL,
                username_normalized TEXT NOT NULL,
                login_id TEXT NOT NULL,
                login_id_normalized TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                otp_hash TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                attempt_count INTEGER NOT NULL DEFAULT 0,
                last_attempt_at INTEGER
            )
            """
        )
        ensure_column(conn, "registration_otps", "attempt_count", "INTEGER NOT NULL DEFAULT 0")
        ensure_column(conn, "registration_otps", "last_attempt_at", "INTEGER")
        registration_otp_columns = table_columns(conn, "registration_otps")
        if "development_otp_preview" in registration_otp_columns:
            conn.execute("UPDATE registration_otps SET development_otp_preview = NULL")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS password_reset_otps (
                token TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                login_id_normalized TEXT NOT NULL,
                otp_hash TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                attempt_count INTEGER NOT NULL DEFAULT 0,
                last_attempt_at INTEGER,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            )
            """
        )
        ensure_column(conn, "password_reset_otps", "attempt_count", "INTEGER NOT NULL DEFAULT 0")
        ensure_column(conn, "password_reset_otps", "last_attempt_at", "INTEGER")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS admin_audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                admin_user_id INTEGER NOT NULL,
                action TEXT NOT NULL,
                target_type TEXT,
                target_id INTEGER,
                report_id INTEGER,
                note TEXT,
                client_ip_hash TEXT,
                user_agent_hash TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY (admin_user_id) REFERENCES users(id) ON DELETE CASCADE
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS user_sessions (
                session_id TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS rate_limit_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                action TEXT NOT NULL,
                key_hash TEXT NOT NULL,
                created_at INTEGER NOT NULL
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_rate_limit_action_key_time ON rate_limit_events (action, key_hash, created_at)")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS communities (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                slug TEXT NOT NULL UNIQUE,
                description TEXT,
                rules TEXT,
                allow_anonymous_posts INTEGER NOT NULL DEFAULT 1,
                created_by INTEGER,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS community_aliases (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                community_id INTEGER NOT NULL,
                alias_name TEXT NOT NULL,
                created_at TEXT NOT NULL,
                UNIQUE(user_id, community_id),
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
                FOREIGN KEY (community_id) REFERENCES communities(id) ON DELETE CASCADE
            )
            """
        )
        ensure_default_communities(conn)
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS posts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                image_filename TEXT NOT NULL,
                caption TEXT,
                created_at TEXT NOT NULL
            )
            """
        )
        ensure_column(conn, "posts", "subject_name", "TEXT")
        ensure_column(conn, "posts", "fictional_fate", "TEXT")
        ensure_column(conn, "posts", "story_reason", "TEXT")
        ensure_column(conn, "posts", "like_count", "INTEGER NOT NULL DEFAULT 0")
        ensure_column(conn, "posts", "user_id", "INTEGER")
        ensure_column(conn, "posts", "community_id", "INTEGER")
        ensure_column(conn, "posts", "identity_mode", "TEXT")
        ensure_column(conn, "posts", "public_author_name", "TEXT")
        ensure_column(conn, "posts", "is_anonymous", "INTEGER NOT NULL DEFAULT 0")
        ensure_column(conn, "posts", "is_removed", "INTEGER NOT NULL DEFAULT 0")
        ensure_column(conn, "posts", "removed_at", "TEXT")
        ensure_column(conn, "posts", "removed_by", "INTEGER")
        ensure_column(conn, "posts", "removal_reason", "TEXT")
        default_community_id = get_default_community_id(conn)
        conn.execute("UPDATE posts SET community_id = ? WHERE community_id IS NULL", (default_community_id,))
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS comments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                post_id INTEGER NOT NULL,
                commenter_name TEXT NOT NULL,
                comment_text TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (post_id) REFERENCES posts(id) ON DELETE CASCADE
            )
            """
        )
        ensure_column(conn, "comments", "user_id", "INTEGER")
        ensure_column(conn, "comments", "identity_mode", "TEXT")
        ensure_column(conn, "comments", "public_author_name", "TEXT")
        ensure_column(conn, "comments", "is_anonymous", "INTEGER NOT NULL DEFAULT 0")
        ensure_column(conn, "comments", "community_id", "INTEGER")
        ensure_column(conn, "comments", "is_removed", "INTEGER NOT NULL DEFAULT 0")
        ensure_column(conn, "comments", "removed_at", "TEXT")
        ensure_column(conn, "comments", "removed_by", "INTEGER")
        ensure_column(conn, "comments", "removal_reason", "TEXT")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS post_likes (
                post_id INTEGER NOT NULL,
                user_id INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                PRIMARY KEY (post_id, user_id),
                FOREIGN KEY (post_id) REFERENCES posts(id) ON DELETE CASCADE,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                reporter_user_id INTEGER NOT NULL,
                target_type TEXT NOT NULL,
                target_id INTEGER NOT NULL,
                post_id INTEGER,
                comment_id INTEGER,
                community_id INTEGER,
                reason_code TEXT NOT NULL,
                details TEXT,
                status TEXT NOT NULL DEFAULT 'open',
                created_at TEXT NOT NULL,
                resolved_at TEXT,
                resolved_by INTEGER,
                resolution_note TEXT,
                FOREIGN KEY (reporter_user_id) REFERENCES users(id) ON DELETE CASCADE,
                FOREIGN KEY (post_id) REFERENCES posts(id) ON DELETE CASCADE,
                FOREIGN KEY (comment_id) REFERENCES comments(id) ON DELETE CASCADE,
                FOREIGN KEY (community_id) REFERENCES communities(id) ON DELETE SET NULL
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_reports_status_created ON reports (status, created_at)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_reports_target ON reports (target_type, target_id)")
        conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_reports_unique_user_target ON reports (reporter_user_id, target_type, target_id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_registration_otps_expires ON registration_otps (expires_at)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_password_reset_otps_expires ON password_reset_otps (expires_at)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_password_reset_otps_user ON password_reset_otps (user_id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_user_sessions_expires ON user_sessions (expires_at)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_rate_limit_created ON rate_limit_events (created_at)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_admin_audit_log_created ON admin_audit_log (created_at)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_admin_audit_log_admin ON admin_audit_log (admin_user_id, created_at)")
        record_schema_version(conn)
        cleanup_runtime_records(conn)
        conn.commit()


def ensure_schema_version_table(conn: sqlite3.Connection) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS schema_version (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            version INTEGER NOT NULL,
            applied_at TEXT NOT NULL
        )
        """
    )


def record_schema_version(conn: sqlite3.Connection) -> None:
    conn.execute(
        """
        INSERT INTO schema_version (id, version, applied_at)
        VALUES (1, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
            version = excluded.version,
            applied_at = excluded.applied_at
        WHERE schema_version.version < excluded.version
        """,
        (SCHEMA_VERSION, utc_now_text()),
    )


def current_schema_version(conn: sqlite3.Connection) -> int:
    row = conn.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'schema_version'"
    ).fetchone()
    if not row:
        return 0
    version_row = conn.execute("SELECT version FROM schema_version WHERE id = 1").fetchone()
    return int(version_row[0]) if version_row and version_row[0] is not None else 0


def missing_required_schema_tables(conn: sqlite3.Connection) -> list[str]:
    existing = {
        str(row[0])
        for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
    }
    return [table for table in REQUIRED_SCHEMA_TABLES if table not in existing]


def cleanup_runtime_records(conn: sqlite3.Connection, now: Optional[int] = None) -> None:
    """Delete expired or legacy runtime-only rows.

    These tables hold temporary authentication/rate-limit state only; cleaning
    them regularly keeps SQLite small and removes stale sensitive material.
    """
    current_time = unix_now() if now is None else now
    conn.execute("DELETE FROM registration_otps WHERE expires_at < ?", (current_time,))
    conn.execute("DELETE FROM password_reset_otps WHERE expires_at < ?", (current_time,))
    conn.execute("DELETE FROM user_sessions WHERE expires_at < ?", (current_time,))
    conn.execute("DELETE FROM user_sessions WHERE session_id NOT LIKE ?", (f"{SESSION_STORAGE_PREFIX}%",))
    conn.execute("DELETE FROM rate_limit_events WHERE created_at < ?", (current_time - RATE_LIMIT_RETENTION_SECONDS,))


def maybe_cleanup_runtime_records(force: bool = False) -> None:
    """Run lightweight opportunistic cleanup at most once per interval."""
    global _runtime_cleanup_last_at

    current_time = unix_now()
    if not force and current_time - _runtime_cleanup_last_at < DB_RUNTIME_CLEANUP_INTERVAL_SECONDS:
        return

    acquired = _runtime_cleanup_lock.acquire(blocking=force)
    if not acquired:
        return
    try:
        current_time = unix_now()
        if not force and current_time - _runtime_cleanup_last_at < DB_RUNTIME_CLEANUP_INTERVAL_SECONDS:
            return
        with db_connect() as conn:
            cleanup_runtime_records(conn, current_time)
            conn.commit()
        _runtime_cleanup_last_at = current_time
    finally:
        _runtime_cleanup_lock.release()


def table_columns(conn: sqlite3.Connection, table_name: str) -> set[str]:
    return {row[1] for row in conn.execute(f"PRAGMA table_info({table_name})")}


def ensure_column(conn: sqlite3.Connection, table_name: str, column_name: str, column_type: str) -> None:
    columns = table_columns(conn, table_name)
    if column_name not in columns:
        conn.execute(f"ALTER TABLE {table_name} ADD COLUMN {column_name} {column_type}")


def is_placeholder_private_value(value: str) -> bool:
    normalized = (value or "").strip().lower()
    if normalized in PLACEHOLDER_PRIVATE_VALUES:
        return True
    return normalized.startswith("replace-") or normalized.startswith("change-")


def is_weak_private_secret(value: str) -> bool:
    secret_value = (value or "").strip()
    if len(secret_value) < PRIVATE_SECRET_MIN_CHARS:
        return True
    normalized = secret_value.lower()
    if normalized in {"password", "admin", "imagegram", "letmein", "qwerty", "1234567890"}:
        return True
    if re.fullmatch(r"(.)\1+", secret_value):
        return True
    # Reject extremely low-variety values such as repeated words or simple padding.
    if len(set(secret_value)) < 8:
        return True
    return False


def is_placeholder_admin_username(value: str) -> bool:
    normalized = (value or "").strip().lower()
    return normalized in PLACEHOLDER_ADMIN_USERNAMES or normalized.startswith("replace-")


def is_placeholder_base_url(value: str) -> bool:
    normalized = (value or "").strip().lower().rstrip("/")
    if normalized in PLACEHOLDER_BASE_URLS:
        return True
    return "your-domain" in normalized or "your-public-domain" in normalized


def require_public_deployment_config() -> None:
    """Fail fast when public deployment settings are unsafe or incomplete."""
    if not IS_PRODUCTION:
        return

    missing: list[str] = []
    if not ADMIN_USERNAMES_NORMALIZED:
        missing.append("ADMIN_USERNAMES")
    elif any(is_placeholder_admin_username(username) for username in ADMIN_USERNAMES_NORMALIZED):
        missing.append("real ADMIN_USERNAMES value, not an example placeholder")
    if not PRIVACY_HASH_SECRET_CONFIGURED:
        missing.append("PRIVACY_HASH_SECRET or APP_SECRET")
    elif is_placeholder_private_value(PRIVACY_HASH_SECRET):
        missing.append("real PRIVACY_HASH_SECRET or APP_SECRET, not a placeholder")
    elif is_weak_private_secret(PRIVACY_HASH_SECRET):
        missing.append(f"strong PRIVACY_HASH_SECRET or APP_SECRET of at least {PRIVATE_SECRET_MIN_CHARS} random characters")
    if not COOKIE_SECURE:
        missing.append("COOKIE_SECURE=1")
    if OTP_DELIVERY_MODE != "smtp":
        missing.append("OTP_DELIVERY_MODE=smtp")
    if not OTP_REQUIRE_DELIVERY:
        missing.append("OTP_REQUIRE_DELIVERY=1")
    if not smtp_configured():
        missing.append("SMTP_HOST and SMTP_FROM/SMTP_USERNAME")
    if not APP_BASE_URL.startswith("https://"):
        missing.append("APP_BASE_URL=https://your-public-domain")
    elif is_placeholder_base_url(APP_BASE_URL):
        missing.append("real APP_BASE_URL, not an example domain")
    if TRUST_PROXY_HEADERS and not TRUSTED_PROXY_NETWORKS:
        missing.append("TRUSTED_PROXY_IPS when TRUST_PROXY_HEADERS=1")

    if missing:
        raise RuntimeError(
            "Unsafe or incomplete production configuration. Set: "
            + ", ".join(missing)
            + ". Keep these values in private environment variables, not in source code."
        )


def is_reserved_admin_username(username: str) -> bool:
    return (username or "").strip().lower() in ADMIN_USERNAMES_NORMALIZED


def promote_reserved_admins(conn: sqlite3.Connection) -> None:
    if not ADMIN_USERNAMES_NORMALIZED:
        return
    placeholders = ",".join("?" for _ in ADMIN_USERNAMES_NORMALIZED)
    conn.execute(
        f"UPDATE users SET is_admin = 1 WHERE username_normalized IN ({placeholders})",
        tuple(ADMIN_USERNAMES_NORMALIZED),
    )


def is_admin_user(user: Optional[sqlite3.Row]) -> bool:
    if not user:
        return False
    try:
        if int(user["is_admin"] or 0) == 1:
            return True
    except (IndexError, KeyError, TypeError, ValueError):
        pass
    try:
        return is_reserved_admin_username(str(user["username"]))
    except (IndexError, KeyError, TypeError):
        return False


def slugify_community_name(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", name.strip().lower())
    slug = slug.strip("-")[:MAX_COMMUNITY_SLUG_CHARS]
    return slug or "community"


def ensure_default_communities(conn: sqlite3.Connection) -> None:
    created_at = utc_now_text()
    defaults = [
        ("General", "general", "Open image notes and discussions for everyone.", "Be respectful. Keep posts fictional, lawful, and safe."),
        ("Confessions", "confessions", "A privacy-first space for anonymous-style posts and thoughts.", "No harassment, illegal content, or private information about others."),
        ("Photography", "photography", "Share image-led entries, edits, scenes, and visual stories.", "Post only images you are allowed to share."),
    ]
    for name, slug, description, rules in defaults:
        conn.execute(
            """
            INSERT OR IGNORE INTO communities (name, slug, description, rules, allow_anonymous_posts, created_by, created_at)
            VALUES (?, ?, ?, ?, 1, NULL, ?)
            """,
            (name, slug, description, rules, created_at),
        )


def get_default_community_id(conn: sqlite3.Connection) -> int:
    row = conn.execute("SELECT id FROM communities WHERE slug = 'general'").fetchone()
    if row:
        return int(row[0])
    conn.execute(
        """
        INSERT INTO communities (name, slug, description, rules, allow_anonymous_posts, created_by, created_at)
        VALUES ('General', 'general', 'Open image notes and discussions for everyone.', 'Be respectful.', 1, NULL, ?)
        """,
        (utc_now_text(),),
    )
    return int(conn.execute("SELECT id FROM communities WHERE slug = 'general'").fetchone()[0])


def validate_community_slug(slug: str) -> Optional[str]:
    if not COMMUNITY_SLUG_RE.fullmatch(slug):
        return "Community URL must be 3 to 32 characters and may contain lowercase letters, numbers, hyphen, and underscore."
    return None


def make_alias_name() -> str:
    return f"Anonymous {secrets.choice(ANONYMOUS_ADJECTIVES)} {secrets.choice(ANONYMOUS_NOUNS)}"


def fetch_or_create_alias(user_id: int, community_id: int) -> str:
    with db_connect() as conn:
        row = conn.execute(
            "SELECT alias_name FROM community_aliases WHERE user_id = ? AND community_id = ?",
            (user_id, community_id),
        ).fetchone()
        if row:
            return str(row[0])
        alias_name = make_alias_name()
        conn.execute(
            """
            INSERT INTO community_aliases (user_id, community_id, alias_name, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (user_id, community_id, alias_name, utc_now_text()),
        )
        conn.commit()
    return alias_name


def public_identity_for(user_id: int, username: str, community_id: int, identity_mode: str) -> tuple[str, int]:
    mode = (identity_mode or "alias").strip().lower()
    if mode == "username":
        return f"@{username}", 0
    if mode == "anonymous":
        return "Anonymous User", 1
    alias_name = fetch_or_create_alias(user_id, community_id)
    return alias_name, 1


def valid_identity_mode(value: str) -> str:
    mode = (value or "alias").strip().lower()
    return mode if mode in {"username", "alias", "anonymous"} else "alias"


def fetch_communities(search: str = "") -> list[sqlite3.Row]:
    term = (search or "").strip()[:MAX_COMMUNITY_NAME_CHARS]
    with db_connect() as conn:
        conn.row_factory = sqlite3.Row
        if term:
            pattern = f"%{term.lower()}%"
            return conn.execute(
                """
                SELECT c.*, COUNT(p.id) AS post_count
                FROM communities c
                LEFT JOIN posts p ON p.community_id = c.id
                WHERE LOWER(c.name) LIKE ? OR LOWER(c.slug) LIKE ? OR LOWER(COALESCE(c.description, '')) LIKE ?
                GROUP BY c.id
                ORDER BY c.name COLLATE NOCASE ASC
                """,
                (pattern, pattern, pattern),
            ).fetchall()
        return conn.execute(
            """
            SELECT c.*, COUNT(p.id) AS post_count
            FROM communities c
            LEFT JOIN posts p ON p.community_id = c.id
            GROUP BY c.id
            ORDER BY c.name COLLATE NOCASE ASC
            """
        ).fetchall()


def fetch_community_by_slug(slug: str) -> Optional[sqlite3.Row]:
    with db_connect() as conn:
        conn.row_factory = sqlite3.Row
        return conn.execute("SELECT * FROM communities WHERE slug = ?", (slug,)).fetchone()


def fetch_community_by_id(community_id: int) -> Optional[sqlite3.Row]:
    with db_connect() as conn:
        conn.row_factory = sqlite3.Row
        return conn.execute("SELECT * FROM communities WHERE id = ?", (community_id,)).fetchone()


def create_community(name: str, slug: str, description: str, rules: str, user_id: int) -> tuple[bool, str]:
    clean_name = name.strip()[:MAX_COMMUNITY_NAME_CHARS]
    clean_slug = slugify_community_name(slug or clean_name)
    description = description.strip()[:MAX_COMMUNITY_DESC_CHARS]
    rules = rules.strip()[:MAX_COMMUNITY_RULES_CHARS]
    if len(clean_name) < 3:
        return False, "Community name must be at least 3 characters."
    slug_error = validate_community_slug(clean_slug)
    if slug_error:
        return False, slug_error
    with db_connect() as conn:
        try:
            conn.execute(
                """
                INSERT INTO communities (name, slug, description, rules, allow_anonymous_posts, created_by, created_at)
                VALUES (?, ?, ?, ?, 1, ?, ?)
                """,
                (clean_name, clean_slug, description, rules, user_id, utc_now_text()),
            )
            conn.commit()
        except sqlite3.IntegrityError:
            return False, "A community with that name or URL already exists."
    return True, clean_slug


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), PASSWORD_ITERATIONS)
    return f"pbkdf2_sha256${PASSWORD_ITERATIONS}${salt}${digest.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        algorithm, iterations_text, salt, expected_hex = stored_hash.split("$", 3)
        if algorithm != "pbkdf2_sha256":
            return False
        iterations = int(iterations_text)
        digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), iterations)
        return hmac.compare_digest(digest.hex(), expected_hex)
    except Exception:
        return False


def hash_otp(token: str, otp: str) -> str:
    material = f"registration-otp:{token}:{otp}"
    return hmac.new(PRIVACY_HASH_SECRET.encode("utf-8"), material.encode("utf-8"), hashlib.sha256).hexdigest()


def hash_password_reset_otp(token: str, otp: str) -> str:
    material = f"password-reset-otp:{token}:{otp}"
    return hmac.new(PRIVACY_HASH_SECRET.encode("utf-8"), material.encode("utf-8"), hashlib.sha256).hexdigest()


def validate_password(password: str) -> Optional[str]:
    if len(password) < MIN_PASSWORD_CHARS:
        return f"Password must be at least {MIN_PASSWORD_CHARS} characters."
    if len(password) > MAX_PASSWORD_CHARS:
        return f"Password must be no more than {MAX_PASSWORD_CHARS} characters."
    if password.strip() != password:
        return "Password cannot start or end with spaces."
    if not any(ch.isalpha() for ch in password) or not any(ch.isdigit() for ch in password):
        return "Password must include at least one letter and one number."
    return None


def is_email_login_id(login_id: str) -> bool:
    return EMAIL_RE.fullmatch(normalize_login_id(login_id)) is not None


def smtp_configured() -> bool:
    return bool(SMTP_HOST and SMTP_FROM)


def send_registration_otp_email(username: str, login_id: str, otp: str) -> None:
    if not is_email_login_id(login_id):
        raise ValueError("OTP email can be sent only when the submitted address is a valid email address.")
    if not smtp_configured():
        raise RuntimeError("SMTP_HOST and SMTP_FROM/SMTP_USERNAME are required for email OTP delivery.")

    message = EmailMessage()
    message["Subject"] = "Your ImageGram verification code"
    message["From"] = SMTP_FROM
    message["To"] = normalize_login_id(login_id)
    message.set_content(
        f"Hello @{username},\n\n"
        f"Your ImageGram account verification code is: {otp}\n\n"
        f"This code expires in {OTP_EXPIRY_MINUTES} minutes. "
        "Do not share it with anyone.\n\n"
        "If you did not request this account, you can ignore this email.\n"
    )

    if SMTP_USE_SSL:
        with smtplib.SMTP_SSL(SMTP_HOST, SMTP_PORT, timeout=SMTP_TIMEOUT_SECONDS) as server:
            if SMTP_USERNAME and SMTP_PASSWORD:
                server.login(SMTP_USERNAME, SMTP_PASSWORD)
            server.send_message(message)
        return

    with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=SMTP_TIMEOUT_SECONDS) as server:
        if SMTP_USE_TLS:
            server.starttls()
        if SMTP_USERNAME and SMTP_PASSWORD:
            server.login(SMTP_USERNAME, SMTP_PASSWORD)
        server.send_message(message)


def deliver_registration_otp(username: str, login_id: str, otp: str) -> tuple[bool, str]:
    mode = OTP_DELIVERY_MODE if OTP_DELIVERY_MODE in {"auto", "smtp", "log"} else "auto"

    if mode == "log" or (mode == "auto" and not smtp_configured()):
        print(f"[LOCAL DEVELOPMENT OTP] @{username} ({mask_login_id(login_id)}): {otp}")
        if OTP_REQUIRE_DELIVERY:
            return False, "Email OTP delivery is not configured. Please configure SMTP before accepting registrations."
        return True, "OTP generated. In local development, check the server terminal for the OTP."

    if not is_email_login_id(login_id):
        return False, "Please use a valid email address so the OTP can be delivered."

    try:
        send_registration_otp_email(username, login_id, otp)
    except Exception as exc:
        print(f"[OTP EMAIL ERROR] Could not send OTP to {mask_login_id(login_id)}: {exc}")
        if mode == "smtp" or OTP_REQUIRE_DELIVERY:
            return False, "Could not send OTP email right now. Please try again later."
        print(f"[LOCAL DEVELOPMENT OTP FALLBACK] @{username} ({mask_login_id(login_id)}): {otp}")
        return True, "Email sending failed locally, so the OTP was printed in the server terminal for development testing."

    print(f"[OTP EMAIL SENT] Verification code sent to {mask_login_id(login_id)}")
    return True, "OTP sent to your email address. Enter it below to activate your account."


def send_password_reset_otp_email(username: str, login_id: str, otp: str, reset_url: str) -> None:
    if not is_email_login_id(login_id):
        raise ValueError("Password reset email can be sent only to a valid email address.")
    if not smtp_configured():
        raise RuntimeError("SMTP_HOST and SMTP_FROM/SMTP_USERNAME are required for password reset email delivery.")

    message = EmailMessage()
    message["Subject"] = "Your ImageGram password reset code"
    message["From"] = SMTP_FROM
    message["To"] = normalize_login_id(login_id)
    message.set_content(
        f"Hello @{username},\n\n"
        f"Your ImageGram password reset code is: {otp}\n\n"
        f"Open this reset page and enter the code: {reset_url}\n\n"
        f"This code expires in {PASSWORD_RESET_EXPIRY_MINUTES} minutes. "
        "Do not share it with anyone.\n\n"
        "If you did not request this password reset, you can ignore this email.\n"
    )

    if SMTP_USE_SSL:
        with smtplib.SMTP_SSL(SMTP_HOST, SMTP_PORT, timeout=SMTP_TIMEOUT_SECONDS) as server:
            if SMTP_USERNAME and SMTP_PASSWORD:
                server.login(SMTP_USERNAME, SMTP_PASSWORD)
            server.send_message(message)
        return

    with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=SMTP_TIMEOUT_SECONDS) as server:
        if SMTP_USE_TLS:
            server.starttls()
        if SMTP_USERNAME and SMTP_PASSWORD:
            server.login(SMTP_USERNAME, SMTP_PASSWORD)
        server.send_message(message)


def deliver_password_reset_otp(username: str, login_id: str, otp: str, reset_url: str) -> tuple[bool, str]:
    mode = OTP_DELIVERY_MODE if OTP_DELIVERY_MODE in {"auto", "smtp", "log"} else "auto"

    if mode == "log" or (mode == "auto" and not smtp_configured()):
        print(f"[LOCAL DEVELOPMENT PASSWORD RESET OTP] @{username} ({mask_login_id(login_id)}): {otp}")
        print(f"[LOCAL DEVELOPMENT PASSWORD RESET LINK] {reset_url}")
        if OTP_REQUIRE_DELIVERY:
            return False, "Email delivery is not configured. Please configure SMTP before accepting password resets."
        return True, "Password reset code generated. In local development, check the server terminal for the code."

    try:
        send_password_reset_otp_email(username, login_id, otp, reset_url)
    except Exception as exc:
        print(f"[PASSWORD RESET EMAIL ERROR] Could not send reset code to {mask_login_id(login_id)}: {exc}")
        if mode == "smtp" or OTP_REQUIRE_DELIVERY:
            return False, "Could not send password reset email right now. Please try again later."
        print(f"[LOCAL DEVELOPMENT PASSWORD RESET FALLBACK] @{username} ({mask_login_id(login_id)}): {otp}")
        print(f"[LOCAL DEVELOPMENT PASSWORD RESET LINK] {reset_url}")
        return True, "Email sending failed locally, so the reset code was printed in the server terminal for development testing."

    print(f"[PASSWORD RESET EMAIL SENT] Reset code sent to {mask_login_id(login_id)}")
    return True, "If that email address exists, a password reset code has been sent."


def delete_pending_registration(token: str) -> None:
    if not token:
        return
    with db_connect() as conn:
        conn.execute("DELETE FROM registration_otps WHERE token = ?", (token,))
        conn.commit()


def validate_username(username: str) -> Optional[str]:
    if not USERNAME_RE.fullmatch(username):
        return "Username must be 3 to 24 characters and may contain only letters, numbers, and underscore."
    return None


def normalize_login_id(login_id: str) -> str:
    return login_id.strip().lower()


def username_or_login_taken(username: str, login_id: str) -> Optional[str]:
    username_norm = username.lower()
    login_norm = normalize_login_id(login_id)
    with db_connect() as conn:
        username_row = conn.execute("SELECT 1 FROM users WHERE username_normalized = ?", (username_norm,)).fetchone()
        if username_row:
            return "That username is already taken. Please choose a different username."
        login_row = conn.execute("SELECT 1 FROM users WHERE login_id_normalized = ?", (login_norm,)).fetchone()
        if login_row:
            return "That email address is already registered. Please log in instead."
    return None


def create_registration_otp(username: str, login_id: str, password: str) -> tuple[str, str]:
    token = secrets.token_urlsafe(32)
    otp = f"{secrets.randbelow(1_000_000):06d}"
    created_at = utc_now_text()
    expires_at = unix_now() + OTP_EXPIRY_MINUTES * 60
    password_hash = hash_password(password)

    with db_connect() as conn:
        conn.execute("DELETE FROM registration_otps WHERE username_normalized = ? OR login_id_normalized = ?", (username.lower(), normalize_login_id(login_id)))
        conn.execute(
            """
            INSERT INTO registration_otps (
                token, username, username_normalized, login_id, login_id_normalized,
                password_hash, otp_hash, created_at, expires_at, attempt_count, last_attempt_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, NULL)
            """,
            (
                token,
                username,
                username.lower(),
                login_id,
                normalize_login_id(login_id),
                password_hash,
                hash_otp(token, otp),
                created_at,
                expires_at,
            ),
        )
        conn.commit()

    return token, otp


def fetch_pending_registration(token: str) -> Optional[sqlite3.Row]:
    with db_connect() as conn:
        conn.row_factory = sqlite3.Row
        return conn.execute("SELECT * FROM registration_otps WHERE token = ?", (token,)).fetchone()


def complete_registration(token: str, otp: str) -> tuple[bool, str, Optional[int]]:
    pending = fetch_pending_registration(token)
    if not pending:
        return False, "Registration session was not found. Please start again.", None
    if int(pending["expires_at"]) < unix_now():
        delete_pending_registration(token)
        return False, "OTP expired. Please register again.", None

    attempt_count = int(pending["attempt_count"] or 0)
    if attempt_count >= OTP_MAX_VERIFY_ATTEMPTS:
        delete_pending_registration(token)
        return False, "Too many incorrect OTP attempts. Please register again.", None

    submitted_otp = otp.strip()
    otp_is_valid = re.fullmatch(r"\d{6}", submitted_otp) is not None
    if not otp_is_valid or not hmac.compare_digest(str(pending["otp_hash"]), hash_otp(token, submitted_otp)):
        attempt_count += 1
        with db_connect() as conn:
            if attempt_count >= OTP_MAX_VERIFY_ATTEMPTS:
                conn.execute("DELETE FROM registration_otps WHERE token = ?", (token,))
                conn.commit()
                return False, "Too many incorrect OTP attempts. Please register again.", None
            conn.execute(
                "UPDATE registration_otps SET attempt_count = ?, last_attempt_at = ? WHERE token = ?",
                (attempt_count, unix_now(), token),
            )
            conn.commit()
        attempts_left = OTP_MAX_VERIFY_ATTEMPTS - attempt_count
        return False, f"Incorrect OTP. {attempts_left} attempt(s) remaining.", None

    taken_message = username_or_login_taken(str(pending["username"]), str(pending["login_id"]))
    if taken_message:
        return False, taken_message, None

    created_at = utc_now_text()
    with db_connect() as conn:
        try:
            cursor = conn.execute(
                """
                INSERT INTO users (username, username_normalized, login_id, login_id_normalized, password_hash, created_at, is_admin)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    pending["username"],
                    pending["username_normalized"],
                    pending["login_id"],
                    pending["login_id_normalized"],
                    pending["password_hash"],
                    created_at,
                    1 if is_reserved_admin_username(str(pending["username"])) else 0,
                ),
            )
            user_id = int(cursor.lastrowid)
            conn.execute("DELETE FROM registration_otps WHERE token = ?", (token,))
            conn.commit()
        except sqlite3.IntegrityError:
            return False, "That username or email address was taken just now. Please start again with different details.", None
    return True, "Account created successfully.", user_id


def create_session(user_id: int) -> str:
    session_token = secrets.token_urlsafe(32)
    stored_session_id = hash_session_token(session_token)
    with db_connect() as conn:
        conn.execute(
            """
            INSERT INTO user_sessions (session_id, user_id, created_at, expires_at)
            VALUES (?, ?, ?, ?)
            """,
            (stored_session_id, user_id, utc_now_text(), unix_now() + SESSION_DAYS * 24 * 60 * 60),
        )
        conn.commit()
    return session_token


def delete_session(session_token: str) -> None:
    if not valid_session_token_shape(session_token):
        return
    stored_session_id = hash_session_token(session_token)
    with db_connect() as conn:
        conn.execute("DELETE FROM user_sessions WHERE session_id = ?", (stored_session_id,))
        conn.commit()


def fetch_user_by_session(session_token: str) -> Optional[sqlite3.Row]:
    if not valid_session_token_shape(session_token):
        return None
    stored_session_id = hash_session_token(session_token)
    with db_connect() as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            """
            SELECT u.id, u.username, u.login_id, u.created_at, COALESCE(u.is_admin, 0) AS is_admin, s.session_id, s.expires_at
            FROM user_sessions s
            JOIN users u ON u.id = s.user_id
            WHERE s.session_id = ?
            """,
            (stored_session_id,),
        ).fetchone()
        if not row:
            return None
        if int(row["expires_at"]) < unix_now():
            conn.execute("DELETE FROM user_sessions WHERE session_id = ?", (stored_session_id,))
            conn.commit()
            return None
        return row


def authenticate_user(login_id: str, password: str) -> Optional[sqlite3.Row]:
    if len(password) > MAX_PASSWORD_CHARS:
        return None
    with db_connect() as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT id, username, login_id, password_hash, created_at, COALESCE(is_admin, 0) AS is_admin FROM users WHERE login_id_normalized = ?",
            (normalize_login_id(login_id),),
        ).fetchone()
    if row and verify_password(password, row["password_hash"]):
        return row
    return None


def fetch_user_by_login_id(login_id: str) -> Optional[sqlite3.Row]:
    with db_connect() as conn:
        conn.row_factory = sqlite3.Row
        return conn.execute(
            "SELECT id, username, login_id, login_id_normalized, password_hash, created_at, COALESCE(is_admin, 0) AS is_admin FROM users WHERE login_id_normalized = ?",
            (normalize_login_id(login_id),),
        ).fetchone()


def fetch_user_by_id(user_id: int) -> Optional[sqlite3.Row]:
    with db_connect() as conn:
        conn.row_factory = sqlite3.Row
        return conn.execute(
            "SELECT id, username, login_id, login_id_normalized, password_hash, created_at, COALESCE(is_admin, 0) AS is_admin FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()


def create_password_reset_otp(login_id: str, reset_base_url: str) -> tuple[bool, str]:
    user = fetch_user_by_login_id(login_id)
    if not user:
        return True, "If that email address exists, a password reset code has been sent."

    token = secrets.token_urlsafe(32)
    otp = f"{secrets.randbelow(1_000_000):06d}"
    created_at = utc_now_text()
    expires_at = unix_now() + PASSWORD_RESET_EXPIRY_MINUTES * 60
    with db_connect() as conn:
        conn.execute("DELETE FROM password_reset_otps WHERE user_id = ?", (int(user["id"]),))
        conn.execute(
            """
            INSERT INTO password_reset_otps (
                token, user_id, login_id_normalized, otp_hash, created_at, expires_at, attempt_count, last_attempt_at
            )
            VALUES (?, ?, ?, ?, ?, ?, 0, NULL)
            """,
            (
                token,
                int(user["id"]),
                normalize_login_id(str(user["login_id"])),
                hash_password_reset_otp(token, otp),
                created_at,
                expires_at,
            ),
        )
        conn.commit()

    reset_url = f"{reset_base_url.rstrip('/')}/reset-password?token={quote(token)}"
    delivered, message = deliver_password_reset_otp(str(user["username"]), str(user["login_id"]), otp, reset_url)
    if not delivered:
        delete_password_reset_token(token)
        return False, message
    return True, "If that email address exists, a password reset code has been sent."


def fetch_password_reset(token: str) -> Optional[sqlite3.Row]:
    with db_connect() as conn:
        conn.row_factory = sqlite3.Row
        return conn.execute(
            """
            SELECT pr.*, u.username, u.login_id
            FROM password_reset_otps pr
            JOIN users u ON u.id = pr.user_id
            WHERE pr.token = ?
            """,
            (token,),
        ).fetchone()


def delete_password_reset_token(token: str) -> None:
    if not token:
        return
    with db_connect() as conn:
        conn.execute("DELETE FROM password_reset_otps WHERE token = ?", (token,))
        conn.commit()


def complete_password_reset(token: str, otp: str, new_password: str) -> tuple[bool, str]:
    pending = fetch_password_reset(token)
    if not pending:
        return False, "Password reset session was not found. Please start again."
    if int(pending["expires_at"]) < unix_now():
        delete_password_reset_token(token)
        return False, "Password reset code expired. Please start again."

    password_error = validate_password(new_password)
    if password_error:
        return False, password_error

    attempt_count = int(pending["attempt_count"] or 0)
    if attempt_count >= OTP_MAX_VERIFY_ATTEMPTS:
        delete_password_reset_token(token)
        return False, "Too many incorrect reset-code attempts. Please start again."

    submitted_otp = otp.strip()
    otp_is_valid = re.fullmatch(r"\d{6}", submitted_otp) is not None
    if not otp_is_valid or not hmac.compare_digest(str(pending["otp_hash"]), hash_password_reset_otp(token, submitted_otp)):
        attempt_count += 1
        with db_connect() as conn:
            if attempt_count >= OTP_MAX_VERIFY_ATTEMPTS:
                conn.execute("DELETE FROM password_reset_otps WHERE token = ?", (token,))
                conn.commit()
                return False, "Too many incorrect reset-code attempts. Please start again."
            conn.execute(
                "UPDATE password_reset_otps SET attempt_count = ?, last_attempt_at = ? WHERE token = ?",
                (attempt_count, unix_now(), token),
            )
            conn.commit()
        attempts_left = OTP_MAX_VERIFY_ATTEMPTS - attempt_count
        return False, f"Incorrect reset code. {attempts_left} attempt(s) remaining."

    user_id = int(pending["user_id"])
    with db_connect() as conn:
        conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (hash_password(new_password), user_id))
        conn.execute("DELETE FROM password_reset_otps WHERE user_id = ?", (user_id,))
        conn.execute("DELETE FROM user_sessions WHERE user_id = ?", (user_id,))
        conn.commit()
    return True, "Password reset successfully. Please log in with your new password."


def change_user_password(user_id: int, current_password: str, new_password: str) -> tuple[bool, str, str]:
    user = fetch_user_by_id(user_id)
    if not user:
        return False, "User account was not found.", ""
    if len(current_password) > MAX_PASSWORD_CHARS or not verify_password(current_password, str(user["password_hash"])):
        return False, "Current password is incorrect.", ""
    password_error = validate_password(new_password)
    if password_error:
        return False, password_error, ""
    if hmac.compare_digest(current_password, new_password):
        return False, "New password must be different from the current password.", ""

    with db_connect() as conn:
        conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (hash_password(new_password), user_id))
        conn.execute("DELETE FROM password_reset_otps WHERE user_id = ?", (user_id,))
        conn.execute("DELETE FROM user_sessions WHERE user_id = ?", (user_id,))
        conn.commit()

    new_session_token = create_session(user_id)
    return True, "Password changed. Other sessions were signed out.", new_session_token


def record_admin_audit_log(
    admin_user_id: int,
    action: str,
    target_type: str = "",
    target_id: int = 0,
    report_id: int = 0,
    note: str = "",
    client_ip: str = "",
    user_agent: str = "",
) -> None:
    clean_action = (action or "unknown").strip()[:80]
    clean_target_type = (target_type or "").strip()[:40]
    clean_note = (note or "").strip()[:MAX_REPORT_DETAILS_CHARS]
    client_ip_hash = privacy_hash(f"admin-client-ip:{client_ip}") if client_ip else ""
    user_agent_hash = privacy_hash(f"admin-user-agent:{user_agent[:500]}") if user_agent else ""
    with db_connect() as conn:
        conn.execute(
            """
            INSERT INTO admin_audit_log (
                admin_user_id, action, target_type, target_id, report_id, note,
                client_ip_hash, user_agent_hash, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                admin_user_id,
                clean_action,
                clean_target_type,
                int(target_id or 0) or None,
                int(report_id or 0) or None,
                clean_note,
                client_ip_hash,
                user_agent_hash,
                utc_now_text(),
            ),
        )
        conn.commit()


def fetch_user_stats(user_id: int) -> dict[str, int]:
    with db_connect() as conn:
        post_count = conn.execute("SELECT COUNT(*) FROM posts WHERE user_id = ?", (user_id,)).fetchone()[0]
        anonymous_posts = conn.execute("SELECT COUNT(*) FROM posts WHERE user_id = ? AND COALESCE(is_anonymous, 0) = 1", (user_id,)).fetchone()[0]
        comment_count = conn.execute("SELECT COUNT(*) FROM comments WHERE user_id = ?", (user_id,)).fetchone()[0]
        likes_given = conn.execute("SELECT COUNT(*) FROM post_likes WHERE user_id = ?", (user_id,)).fetchone()[0]
        alias_count = conn.execute("SELECT COUNT(*) FROM community_aliases WHERE user_id = ?", (user_id,)).fetchone()[0]
    return {
        "post_count": int(post_count),
        "anonymous_posts": int(anonymous_posts),
        "comment_count": int(comment_count),
        "likes_given": int(likes_given),
        "alias_count": int(alias_count),
    }


def fetch_posts(community_id: Optional[int] = None) -> list[sqlite3.Row]:
    with db_connect() as conn:
        conn.row_factory = sqlite3.Row
        where_parts = ["COALESCE(p.is_removed, 0) = 0"]
        params: tuple[object, ...] = ()
        if community_id:
            where_parts.append("p.community_id = ?")
            params = (community_id,)
        where_sql = "WHERE " + " AND ".join(where_parts)
        return conn.execute(
            f"""
            SELECT p.id, p.image_filename, p.caption, p.subject_name, p.fictional_fate,
                   p.story_reason, p.like_count, p.created_at, p.user_id, p.community_id,
                   p.identity_mode, p.public_author_name, p.is_anonymous,
                   u.username AS author_username, c.name AS community_name, c.slug AS community_slug
            FROM posts p
            LEFT JOIN users u ON u.id = p.user_id
            LEFT JOIN communities c ON c.id = p.community_id
            {where_sql}
            ORDER BY p.id DESC
            """,
            params,
        ).fetchall()


def fetch_comments_by_post(community_id: Optional[int] = None) -> dict[int, list[sqlite3.Row]]:
    with db_connect() as conn:
        conn.row_factory = sqlite3.Row
        where_parts = ["COALESCE(c.is_removed, 0) = 0", "COALESCE(p.is_removed, 0) = 0"]
        params: tuple[object, ...] = ()
        if community_id:
            where_parts.append("p.community_id = ?")
            params = (community_id,)
        where_sql = "WHERE " + " AND ".join(where_parts)
        rows = conn.execute(
            f"""
            SELECT c.id, c.post_id, c.commenter_name, c.comment_text, c.created_at,
                   c.user_id, c.identity_mode, c.public_author_name, c.is_anonymous,
                   u.username AS username
            FROM comments c
            LEFT JOIN users u ON u.id = c.user_id
            LEFT JOIN posts p ON p.id = c.post_id
            {where_sql}
            ORDER BY c.id ASC
            """,
            params,
        ).fetchall()

    comments: dict[int, list[sqlite3.Row]] = {}
    for row in rows:
        comments.setdefault(int(row["post_id"]), []).append(row)
    return comments


def fetch_liked_post_ids(user_id: Optional[int]) -> set[int]:
    if not user_id:
        return set()
    with db_connect() as conn:
        rows = conn.execute("SELECT post_id FROM post_likes WHERE user_id = ?", (user_id,)).fetchall()
    return {int(row[0]) for row in rows}


def insert_post(
    image_filename: str,
    user_id: int,
    community_id: int,
    subject_name: str,
    fictional_fate: str,
    story_reason: str,
    identity_mode: str,
    public_author_name: str,
    is_anonymous: int,
) -> None:
    created_at = utc_now_text()
    with db_connect() as conn:
        conn.execute(
            """
            INSERT INTO posts (
                image_filename, caption, subject_name, fictional_fate, story_reason,
                like_count, user_id, community_id, identity_mode, public_author_name, is_anonymous, created_at
            )
            VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?)
            """,
            (
                image_filename, story_reason, subject_name, fictional_fate, story_reason,
                user_id, community_id, identity_mode, public_author_name, is_anonymous, created_at,
            ),
        )
        conn.commit()


def post_exists(post_id: int) -> bool:
    with db_connect() as conn:
        row = conn.execute("SELECT 1 FROM posts WHERE id = ? AND COALESCE(is_removed, 0) = 0", (post_id,)).fetchone()
    return row is not None


def add_like(post_id: int, user_id: int) -> str:
    if not post_exists(post_id):
        return "missing"
    with db_connect() as conn:
        try:
            conn.execute(
                "INSERT INTO post_likes (post_id, user_id, created_at) VALUES (?, ?, ?)",
                (post_id, user_id, utc_now_text()),
            )
        except sqlite3.IntegrityError:
            return "already"
        conn.execute("UPDATE posts SET like_count = COALESCE(like_count, 0) + 1 WHERE id = ?", (post_id,))
        conn.commit()
    return "liked"


def get_post_community_id(post_id: int) -> Optional[int]:
    with db_connect() as conn:
        row = conn.execute("SELECT community_id FROM posts WHERE id = ? AND COALESCE(is_removed, 0) = 0", (post_id,)).fetchone()
    return int(row[0]) if row and row[0] else None


def add_comment(post_id: int, user_id: int, public_author_name: str, identity_mode: str, comment_text: str) -> bool:
    community_id = get_post_community_id(post_id)
    if not community_id:
        return False

    created_at = utc_now_text()
    is_anonymous = 0 if identity_mode == "username" else 1
    with db_connect() as conn:
        conn.execute(
            """
            INSERT INTO comments (
                post_id, user_id, commenter_name, comment_text, identity_mode,
                public_author_name, is_anonymous, community_id, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (post_id, user_id, public_author_name, comment_text, identity_mode, public_author_name, is_anonymous, community_id, created_at),
        )
        conn.commit()
    return True


def resolve_report_target(target_type: str, target_id: int) -> Optional[dict[str, Optional[int]]]:
    target_type = (target_type or "").strip().lower()
    if target_id <= 0:
        return None
    with db_connect() as conn:
        conn.row_factory = sqlite3.Row
        if target_type == "post":
            row = conn.execute(
                "SELECT id, community_id FROM posts WHERE id = ? AND COALESCE(is_removed, 0) = 0",
                (target_id,),
            ).fetchone()
            if not row:
                return None
            return {
                "target_type": "post",
                "target_id": int(row["id"]),
                "post_id": int(row["id"]),
                "comment_id": None,
                "community_id": int(row["community_id"]) if row["community_id"] else None,
            }
        if target_type == "comment":
            row = conn.execute(
                """
                SELECT c.id AS comment_id, c.post_id, COALESCE(c.community_id, p.community_id) AS community_id
                FROM comments c
                LEFT JOIN posts p ON p.id = c.post_id
                WHERE c.id = ? AND COALESCE(c.is_removed, 0) = 0 AND COALESCE(p.is_removed, 0) = 0
                """,
                (target_id,),
            ).fetchone()
            if not row:
                return None
            return {
                "target_type": "comment",
                "target_id": int(row["comment_id"]),
                "post_id": int(row["post_id"]),
                "comment_id": int(row["comment_id"]),
                "community_id": int(row["community_id"]) if row["community_id"] else None,
            }
    return None


def add_report(reporter_user_id: int, target_type: str, target_id: int, reason_code: str, details: str) -> str:
    reason_code = (reason_code or "").strip().lower()
    if reason_code not in REPORT_REASONS:
        return "bad_reason"
    target = resolve_report_target(target_type, target_id)
    if not target:
        return "missing"
    clean_details = (details or "").strip()[:MAX_REPORT_DETAILS_CHARS]
    with db_connect() as conn:
        try:
            conn.execute(
                """
                INSERT INTO reports (
                    reporter_user_id, target_type, target_id, post_id, comment_id,
                    community_id, reason_code, details, status, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'open', ?)
                """,
                (
                    reporter_user_id,
                    target["target_type"],
                    target["target_id"],
                    target["post_id"],
                    target["comment_id"],
                    target["community_id"],
                    reason_code,
                    clean_details,
                    utc_now_text(),
                ),
            )
            conn.commit()
        except sqlite3.IntegrityError:
            return "duplicate"
    return "created"


def report_reason_options() -> str:
    return "".join(
        f'<option value="{html.escape(code)}">{html.escape(label)}</option>'
        for code, label in REPORT_REASONS.items()
    )


def fetch_admin_reports(status_filter: str = "open") -> list[sqlite3.Row]:
    status_filter = (status_filter or "open").strip().lower()
    where_sql = ""
    params: tuple[object, ...] = ()
    if status_filter in {"open", "resolved"}:
        where_sql = "WHERE r.status = ?"
        params = (status_filter,)

    with db_connect() as conn:
        conn.row_factory = sqlite3.Row
        return conn.execute(
            f"""
            SELECT
                r.id, r.reporter_user_id, r.target_type, r.target_id, r.post_id, r.comment_id,
                r.community_id, r.reason_code, r.details, r.status, r.created_at,
                r.resolved_at, r.resolved_by, r.resolution_note,
                reporter.username AS reporter_username,
                resolver.username AS resolver_username,
                community.name AS community_name,
                community.slug AS community_slug,
                post.image_filename AS post_image_filename,
                post.subject_name AS post_subject_name,
                post.story_reason AS post_story_reason,
                post.fictional_fate AS post_fictional_fate,
                COALESCE(post.is_removed, 0) AS post_is_removed,
                post.removed_at AS post_removed_at,
                post.removal_reason AS post_removal_reason,
                comment.comment_text AS comment_text,
                comment.public_author_name AS comment_public_author_name,
                COALESCE(comment.is_removed, 0) AS comment_is_removed,
                comment.removed_at AS comment_removed_at,
                comment.removal_reason AS comment_removal_reason
            FROM reports r
            LEFT JOIN users reporter ON reporter.id = r.reporter_user_id
            LEFT JOIN users resolver ON resolver.id = r.resolved_by
            LEFT JOIN communities community ON community.id = r.community_id
            LEFT JOIN posts post ON post.id = r.post_id
            LEFT JOIN comments comment ON comment.id = r.comment_id
            {where_sql}
            ORDER BY CASE r.status WHEN 'open' THEN 0 ELSE 1 END, r.id DESC
            LIMIT 100
            """,
            params,
        ).fetchall()


def fetch_admin_content_counts() -> dict[str, int]:
    with db_connect() as conn:
        open_reports = conn.execute("SELECT COUNT(*) FROM reports WHERE status = 'open'").fetchone()[0]
        resolved_reports = conn.execute("SELECT COUNT(*) FROM reports WHERE status = 'resolved'").fetchone()[0]
        removed_posts = conn.execute("SELECT COUNT(*) FROM posts WHERE COALESCE(is_removed, 0) = 1").fetchone()[0]
        removed_comments = conn.execute("SELECT COUNT(*) FROM comments WHERE COALESCE(is_removed, 0) = 1").fetchone()[0]
    return {
        "open_reports": int(open_reports),
        "resolved_reports": int(resolved_reports),
        "removed_posts": int(removed_posts),
        "removed_comments": int(removed_comments),
    }


def set_content_removed(target_type: str, target_id: int, removed: bool, admin_user_id: int, note: str) -> str:
    target_type = (target_type or "").strip().lower()
    note = (note or "").strip()[:MAX_REPORT_DETAILS_CHARS]
    if target_id <= 0 or target_type not in {"post", "comment"}:
        return "missing"

    table_name = "posts" if target_type == "post" else "comments"
    with db_connect() as conn:
        row = conn.execute(f"SELECT id FROM {table_name} WHERE id = ?", (target_id,)).fetchone()
        if not row:
            return "missing"
        if removed:
            conn.execute(
                f"""
                UPDATE {table_name}
                SET is_removed = 1, removed_at = ?, removed_by = ?, removal_reason = ?
                WHERE id = ?
                """,
                (utc_now_text(), admin_user_id, note or "Removed by administrator.", target_id),
            )
        else:
            conn.execute(
                f"""
                UPDATE {table_name}
                SET is_removed = 0, removed_at = NULL, removed_by = NULL, removal_reason = NULL
                WHERE id = ?
                """,
                (target_id,),
            )
        conn.commit()
    return "removed" if removed else "restored"


def set_report_status(report_id: int, status: str, admin_user_id: int, note: str) -> str:
    status = (status or "").strip().lower()
    note = (note or "").strip()[:MAX_REPORT_DETAILS_CHARS]
    if report_id <= 0 or status not in {"open", "resolved"}:
        return "missing"
    with db_connect() as conn:
        row = conn.execute("SELECT id FROM reports WHERE id = ?", (report_id,)).fetchone()
        if not row:
            return "missing"
        if status == "resolved":
            conn.execute(
                """
                UPDATE reports
                SET status = 'resolved', resolved_at = ?, resolved_by = ?, resolution_note = ?
                WHERE id = ?
                """,
                (utc_now_text(), admin_user_id, note or "Resolved by administrator.", report_id),
            )
        else:
            conn.execute(
                """
                UPDATE reports
                SET status = 'open', resolved_at = NULL, resolved_by = NULL, resolution_note = NULL
                WHERE id = ?
                """,
                (report_id,),
            )
        conn.commit()
    return status


def admin_action_form(action: str, label: str, return_to: str, target_type: str = "", target_id: int = 0, report_id: int = 0, note_placeholder: str = "Moderator note") -> str:
    return f"""
    <form action="/admin/action" method="post" class="admin-inline-form">
      {csrf_input()}
      <input type="hidden" name="action" value="{html.escape(action)}">
      <input type="hidden" name="target_type" value="{html.escape(target_type)}">
      <input type="hidden" name="target_id" value="{int(target_id)}">
      <input type="hidden" name="report_id" value="{int(report_id)}">
      <input type="hidden" name="return_to" value="{html.escape(safe_return_path(return_to, '/admin'))}">
      <input type="text" name="note" maxlength="{MAX_REPORT_DETAILS_CHARS}" placeholder="{html.escape(note_placeholder)}">
      <button type="submit">{html.escape(label)}</button>
    </form>
    """


def render_admin(query: dict[str, list[str]], current_user: sqlite3.Row) -> bytes:
    message = query.get("message", [""])[0]
    message_type = query.get("type", ["success"])[0]
    status_filter = query.get("status", ["open"])[0].strip().lower()
    if status_filter not in {"open", "resolved", "all"}:
        status_filter = "open"

    counts = fetch_admin_content_counts()
    reports = fetch_admin_reports(status_filter)
    return_to = "/admin" if status_filter == "open" else f"/admin?status={quote(status_filter)}"

    filter_links = f"""
    <div class="admin-filters">
      <a class="{'active' if status_filter == 'open' else ''}" href="/admin">Open</a>
      <a class="{'active' if status_filter == 'resolved' else ''}" href="/admin?status=resolved">Resolved</a>
      <a class="{'active' if status_filter == 'all' else ''}" href="/admin?status=all">All</a>
    </div>
    """

    if reports:
        report_cards = []
        for report in reports:
            report_id = int(report["id"])
            target_type = str(report["target_type"])
            target_id = int(report["target_id"])
            reason_label = REPORT_REASONS.get(str(report["reason_code"]), str(report["reason_code"]).title())
            reporter = html.escape(str(report["reporter_username"] or "Unknown user"))
            community_name = html.escape(str(report["community_name"] or "Unknown community"))
            community_slug = html.escape(str(report["community_slug"] or ""))
            details = html.escape(str(report["details"] or "No additional details provided."))
            created_at = html.escape(clean_display_date(str(report["created_at"])))
            status = html.escape(str(report["status"]))
            resolved_meta = ""
            if str(report["status"]) == "resolved":
                resolver = html.escape(str(report["resolver_username"] or "Admin"))
                resolved_at = html.escape(clean_display_date(str(report["resolved_at"] or "")))
                resolution_note = html.escape(str(report["resolution_note"] or "Resolved."))
                resolved_meta = f'<p class="admin-meta"><strong>Resolved by:</strong> @{resolver} · {resolved_at}<br><strong>Note:</strong> {resolution_note}</p>'

            if target_type == "comment":
                target_title = "Reported comment"
                target_body = html.escape(str(report["comment_text"] or "[comment unavailable]"))
                author = html.escape(str(report["comment_public_author_name"] or "Unknown public author"))
                is_removed = int(report["comment_is_removed"] or 0) == 1
                removed_reason = html.escape(str(report["comment_removal_reason"] or ""))
                target_html = f"""
                <div class="admin-target comment-target">
                  <span class="admin-target-label">Comment by {author}</span>
                  <p>{target_body}</p>
                </div>
                """
            else:
                target_title = "Reported post"
                subject = html.escape(str(report["post_subject_name"] or "Untitled post"))
                story_reason = html.escape(str(report["post_story_reason"] or ""))
                fictional_fate = html.escape(str(report["post_fictional_fate"] or ""))
                image_filename = html.escape(str(report["post_image_filename"] or ""))
                is_removed = int(report["post_is_removed"] or 0) == 1
                removed_reason = html.escape(str(report["post_removal_reason"] or ""))
                image_html = f'<img src="/uploads/{image_filename}" alt="Reported post image" loading="lazy">' if image_filename else ""
                target_html = f"""
                <div class="admin-target post-target">
                  {image_html}
                  <div>
                    <span class="admin-target-label">Post subject</span>
                    <h3>{subject}</h3>
                    <p><strong>Reason:</strong> {story_reason}</p>
                    <p><strong>Ending:</strong> {fictional_fate}</p>
                  </div>
                </div>
                """

            removal_badge = '<span class="admin-badge removed">Removed from public view</span>' if is_removed else '<span class="admin-badge live">Visible publicly</span>'
            removal_note = f'<p class="admin-meta"><strong>Removal note:</strong> {removed_reason}</p>' if is_removed and removed_reason else ""
            content_action = (
                admin_action_form("restore_content", "Restore content", return_to, target_type, target_id, report_id, "Restoration note")
                if is_removed else
                admin_action_form("remove_content", "Remove content", return_to, target_type, target_id, report_id, "Reason for removal")
            )
            report_action = (
                admin_action_form("reopen_report", "Reopen report", return_to, target_type, target_id, report_id, "Reason for reopening")
                if str(report["status"]) == "resolved" else
                admin_action_form("resolve_report", "Mark report resolved", return_to, target_type, target_id, report_id, "Resolution note")
            )

            report_cards.append(
                f"""
                <article class="admin-report-card" id="report-{report_id}">
                  <div class="admin-report-head">
                    <div>
                      <p class="eyebrow">Report #{report_id} · {html.escape(target_title)}</p>
                      <h2>{html.escape(reason_label)}</h2>
                      <p class="admin-meta">Reported by @{reporter} · c/{community_name} · {created_at}</p>
                    </div>
                    <div class="admin-status-stack">
                      <span class="admin-badge status">{status}</span>
                      {removal_badge}
                    </div>
                  </div>
                  {target_html}
                  <div class="admin-details">
                    <strong>Reporter details</strong>
                    <p>{details}</p>
                  </div>
                  {removal_note}
                  {resolved_meta}
                  <div class="admin-action-grid">
                    {content_action}
                    {report_action}
                  </div>
                </article>
                """
            )
        reports_html = "\n".join(report_cards)
    else:
        reports_html = """
        <section class="empty-state compact-empty">
          <h2>No reports found</h2>
          <p>There are no reports in this view.</p>
        </section>
        """

    body = f"""
    <section class="form-card admin-hero-card">
      <p class="eyebrow">Admin moderation</p>
      <h1>Moderation Panel</h1>
      <p class="form-intro">Only administrator accounts can access this page. Admin usernames are configured privately through the server environment.</p>
      <div class="details-grid admin-counts">
        <div><span>Open reports</span><strong>{counts['open_reports']}</strong></div>
        <div><span>Resolved reports</span><strong>{counts['resolved_reports']}</strong></div>
        <div><span>Removed posts</span><strong>{counts['removed_posts']}</strong></div>
        <div><span>Removed comments</span><strong>{counts['removed_comments']}</strong></div>
      </div>
      {filter_links}
    </section>
    <section class="admin-report-list">
      {reports_html}
    </section>
    """
    return layout("Admin Moderation - ImageGram V3", body, message, message_type, current_user)


def clean_filename(filename: str) -> str:
    filename = Path(filename).name
    allowed_chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"
    cleaned = "".join(ch for ch in filename if ch in allowed_chars)
    return cleaned or "upload"


def get_extension(filename: str) -> Optional[str]:
    if "." not in filename:
        return None
    extension = filename.rsplit(".", 1)[1].lower()
    return extension if extension in ALLOWED_EXTENSIONS else None


def looks_like_image(data: bytes, extension: str) -> bool:
    """Lightweight image validation using file signatures."""
    if extension in {"jpg", "jpeg"}:
        return data.startswith(b"\xff\xd8\xff")
    if extension == "png":
        return data.startswith(b"\x89PNG\r\n\x1a\n")
    if extension == "gif":
        return data.startswith((b"GIF87a", b"GIF89a"))
    if extension == "webp":
        return len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP"
    return False


def jpeg_dimensions(data: bytes) -> Optional[tuple[int, int]]:
    if not data.startswith(b"\xff\xd8"):
        return None
    i = 2
    scan_limit = min(len(data), 2 * 1024 * 1024)
    sof_markers = {0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF}
    while i + 9 < scan_limit:
        while i < scan_limit and data[i] != 0xFF:
            i += 1
        while i < scan_limit and data[i] == 0xFF:
            i += 1
        if i >= scan_limit:
            return None
        marker = data[i]
        i += 1
        if marker in {0x00, 0x01} or 0xD0 <= marker <= 0xD9:
            continue
        if i + 2 > scan_limit:
            return None
        segment_length = int.from_bytes(data[i:i + 2], "big")
        if segment_length < 2 or i + segment_length > scan_limit:
            return None
        if marker in sof_markers and segment_length >= 7:
            height = int.from_bytes(data[i + 3:i + 5], "big")
            width = int.from_bytes(data[i + 5:i + 7], "big")
            return width, height
        i += segment_length
    return None


def image_dimensions(data: bytes, extension: str) -> Optional[tuple[int, int]]:
    try:
        if extension in {"jpg", "jpeg"}:
            return jpeg_dimensions(data)
        if extension == "png" and len(data) >= 24 and data.startswith(b"\x89PNG\r\n\x1a\n"):
            return struct.unpack(">II", data[16:24])
        if extension == "gif" and len(data) >= 10 and data.startswith((b"GIF87a", b"GIF89a")):
            return struct.unpack("<HH", data[6:10])
        if extension == "webp" and len(data) >= 30 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
            offset = 12
            while offset + 8 <= min(len(data), 1024 * 1024):
                chunk_type = data[offset:offset + 4]
                chunk_size = int.from_bytes(data[offset + 4:offset + 8], "little")
                payload_start = offset + 8
                payload_end = payload_start + chunk_size
                if payload_end > len(data):
                    return None
                payload = data[payload_start:payload_end]
                if chunk_type == b"VP8X" and len(payload) >= 10:
                    width = int.from_bytes(payload[4:7], "little") + 1
                    height = int.from_bytes(payload[7:10], "little") + 1
                    return width, height
                if chunk_type == b"VP8L" and len(payload) >= 5 and payload[0] == 0x2F:
                    b1, b2, b3, b4 = payload[1], payload[2], payload[3], payload[4]
                    width = 1 + (((b2 & 0x3F) << 8) | b1)
                    height = 1 + (((b4 & 0x0F) << 10) | (b3 << 2) | ((b2 & 0xC0) >> 6))
                    return width, height
                if chunk_type == b"VP8 " and len(payload) >= 10 and payload[3:6] == b"\x9d\x01\x2a":
                    width = int.from_bytes(payload[6:8], "little") & 0x3FFF
                    height = int.from_bytes(payload[8:10], "little") & 0x3FFF
                    return width, height
                offset = payload_end + (chunk_size % 2)
    except (struct.error, ValueError, IndexError):
        return None
    return None


def validate_uploaded_image(data: bytes, extension: str, declared_content_type: str = "") -> tuple[bool, str]:
    expected_type = ALLOWED_UPLOAD_CONTENT_TYPES.get(extension, "")
    if declared_content_type and declared_content_type != expected_type:
        return False, "The uploaded file type does not match its extension."
    if not looks_like_image(data, extension):
        return False, "The selected file does not look like a valid image."
    dimensions = image_dimensions(data, extension)
    if dimensions is None:
        return False, "The selected image metadata could not be validated."
    width, height = dimensions
    if width <= 0 or height <= 0:
        return False, "The selected image has invalid dimensions."
    if width > MAX_IMAGE_WIDTH or height > MAX_IMAGE_HEIGHT or width * height > MAX_IMAGE_PIXELS:
        return False, (
            f"Image dimensions are too large. Maximum allowed size is "
            f"{MAX_IMAGE_WIDTH}x{MAX_IMAGE_HEIGHT} and {MAX_IMAGE_PIXELS:,} total pixels."
        )
    return True, ""


def extension_matches_pillow_format(extension: str, image_format: str) -> bool:
    expected_formats = {
        "jpg": {"JPEG"},
        "jpeg": {"JPEG"},
        "png": {"PNG"},
        "gif": {"GIF"},
        "webp": {"WEBP"},
    }
    return image_format.upper() in expected_formats.get(extension, set())


def check_image_size(width: int, height: int) -> Optional[str]:
    if width <= 0 or height <= 0:
        return "The selected image has invalid dimensions."
    if width > MAX_IMAGE_WIDTH or height > MAX_IMAGE_HEIGHT or width * height > MAX_IMAGE_PIXELS:
        return (
            f"Image dimensions are too large. Maximum allowed size is "
            f"{MAX_IMAGE_WIDTH}x{MAX_IMAGE_HEIGHT} and {MAX_IMAGE_PIXELS:,} total pixels."
        )
    return None


def flatten_transparency_for_jpeg(image: Image.Image) -> Image.Image:
    if image.mode in {"RGBA", "LA"} or (image.mode == "P" and "transparency" in image.info):
        rgba = image.convert("RGBA")
        background = Image.new("RGBA", rgba.size, (255, 255, 255, 255))
        background.alpha_composite(rgba)
        return background.convert("RGB")
    return image.convert("RGB")


def sanitized_upload_format(extension: str) -> tuple[str, str]:
    # Store JPEG files with a single canonical extension. Other supported formats
    # remain in their uploaded format after being decoded and re-encoded.
    if extension in {"jpg", "jpeg"}:
        return "JPEG", "jpg"
    if extension == "png":
        return "PNG", "png"
    if extension == "gif":
        return "GIF", "gif"
    if extension == "webp":
        return "WEBP", "webp"
    raise ValueError("Unsupported image extension")


def encode_sanitized_image(image: Image.Image, output_format: str) -> bytes:
    output = io.BytesIO()
    save_kwargs: dict[str, object] = {}

    if output_format == "JPEG":
        image = flatten_transparency_for_jpeg(image)
        save_kwargs.update({"quality": 85, "optimize": True, "progressive": True})
    elif output_format == "PNG":
        if image.mode not in {"RGB", "RGBA", "L", "LA", "P"}:
            image = image.convert("RGBA" if "A" in image.getbands() else "RGB")
        save_kwargs.update({"optimize": True})
    elif output_format == "GIF":
        # Store a static first frame. This avoids preserving hidden animation
        # frames/metadata and keeps public uploads predictable.
        if image.mode != "P":
            image = image.convert("P")
        save_kwargs.update({"optimize": True})
    elif output_format == "WEBP":
        if image.mode not in {"RGB", "RGBA"}:
            image = image.convert("RGBA" if "A" in image.getbands() else "RGB")
        save_kwargs.update({"quality": 85, "method": 6})
    else:
        raise ValueError("Unsupported output image format")

    # Do not pass original image.info/exif/icc data. Re-encoding strips EXIF,
    # comments, embedded thumbnails, and other metadata by default.
    image.save(output, format=output_format, **save_kwargs)
    return output.getvalue()


def sanitize_uploaded_image(
    data: bytes,
    extension: str,
    declared_content_type: str = "",
) -> tuple[bool, str, bytes, str]:
    """Validate, fully decode, and re-encode an uploaded image.

    Signature checks alone are not enough for a public upload endpoint. Pillow
    decoding forces the file to be a real image, and re-encoding removes EXIF,
    comments, hidden thumbnails, and most malformed/polyglot payload concerns.
    """
    valid, error = validate_uploaded_image(data, extension, declared_content_type)
    if not valid:
        return False, error, b"", extension

    try:
        with Image.open(io.BytesIO(data)) as opened_image:
            actual_format = (opened_image.format or "").upper()
            if not extension_matches_pillow_format(extension, actual_format):
                return False, "The uploaded file content does not match its extension.", b"", extension

            size_error = check_image_size(*opened_image.size)
            if size_error:
                return False, size_error, b"", extension

            # Select the first frame before loading. Public uploads are stored as
            # static images so extra frames cannot hide unwanted content.
            try:
                opened_image.seek(0)
            except EOFError:
                pass

            normalized_image = ImageOps.exif_transpose(opened_image)
            normalized_image.load()
            normalized_image = normalized_image.copy()

        size_error = check_image_size(*normalized_image.size)
        if size_error:
            return False, size_error, b"", extension

        output_format, output_extension = sanitized_upload_format(extension)
        sanitized_data = encode_sanitized_image(normalized_image, output_format)

        if not sanitized_data:
            return False, "The uploaded image could not be sanitized.", b"", extension
        if len(sanitized_data) > MAX_UPLOAD_BYTES:
            return False, f"Sanitized image is too large. Maximum file size is {MAX_UPLOAD_MB_LABEL} MB.", b"", extension
        if not looks_like_image(sanitized_data, output_extension):
            return False, "The uploaded image could not be safely re-encoded.", b"", extension

        return True, "", sanitized_data, output_extension
    except (UnidentifiedImageError, OSError, ValueError, Image.DecompressionBombError):
        return False, "The selected image could not be safely decoded.", b"", extension


def is_path_under(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def form_value(form: dict[str, dict[str, object]], field_name: str, max_chars: int) -> str:
    field = form.get(field_name)
    if not field or not isinstance(field.get("value"), bytes):
        return ""
    return field["value"].decode("utf-8", errors="replace").strip()[:max_chars]


def text_form_value(form: dict[str, list[str]], field_name: str, max_chars: int) -> str:
    return (form.get(field_name, [""])[0] or "").strip()[:max_chars]


def post_id_from_form(form: dict[str, list[str]]) -> Optional[int]:
    try:
        post_id = int(form.get("post_id", [""])[0])
    except (TypeError, ValueError):
        return None
    return post_id if post_id > 0 else None


def privacy_hash(value: str) -> str:
    return hmac.new(PRIVACY_HASH_SECRET.encode("utf-8"), value.encode("utf-8"), hashlib.sha256).hexdigest()


def valid_session_token_shape(token: str) -> bool:
    return SESSION_TOKEN_RE.fullmatch(token or "") is not None


def hash_session_token(session_token: str) -> str:
    return f"{SESSION_STORAGE_PREFIX}{privacy_hash(f'session-token:{session_token}')}"


def rate_limit_message(retry_after_seconds: int) -> str:
    minutes = max(1, (retry_after_seconds + 59) // 60)
    if minutes <= 1:
        return "Too many attempts. Please try again after about 1 minute."
    return f"Too many attempts. Please try again after about {minutes} minutes."


def check_rate_limits(checks: list[tuple[str, str, int, int]]) -> tuple[bool, int]:
    """Check and record rate-limit events.

    Each check is (action, raw_key, limit, window_seconds). The raw key is hashed
    before storage so the database does not retain plain IP addresses, emails,
    usernames, session IDs, or OTP tokens for throttling purposes.
    """
    now = unix_now()
    normalized_checks: list[tuple[str, str, int, int]] = []
    for action, raw_key, limit, window_seconds in checks:
        raw_key = (raw_key or "unknown").strip()[:240]
        if limit <= 0 or window_seconds <= 0:
            continue
        normalized_checks.append((action, privacy_hash(f"{action}:{raw_key}"), limit, window_seconds))

    if not normalized_checks:
        return True, 0

    with db_connect() as conn:
        conn.execute("DELETE FROM rate_limit_events WHERE created_at < ?", (now - RATE_LIMIT_RETENTION_SECONDS,))
        retry_after = 0
        for action, key_hash, limit, window_seconds in normalized_checks:
            window_start = now - window_seconds
            count = conn.execute(
                "SELECT COUNT(*) FROM rate_limit_events WHERE action = ? AND key_hash = ? AND created_at >= ?",
                (action, key_hash, window_start),
            ).fetchone()[0]
            if int(count) >= limit:
                oldest_row = conn.execute(
                    "SELECT MIN(created_at) FROM rate_limit_events WHERE action = ? AND key_hash = ? AND created_at >= ?",
                    (action, key_hash, window_start),
                ).fetchone()
                oldest = int(oldest_row[0] or now)
                retry_after = max(retry_after, max(1, window_seconds - (now - oldest)))

        if retry_after:
            conn.commit()
            return False, retry_after

        conn.executemany(
            "INSERT INTO rate_limit_events (action, key_hash, created_at) VALUES (?, ?, ?)",
            [(action, key_hash, now) for action, key_hash, _, _ in normalized_checks],
        )
        conn.commit()

    return True, 0


def mask_login_id(login_id: str) -> str:
    login_id = login_id or ""
    if "@" in login_id:
        name, domain = login_id.split("@", 1)
        masked_name = name[:2] + "*" * max(1, len(name) - 2)
        return f"{masked_name}@{domain}"
    if len(login_id) <= 4:
        return "*" * len(login_id)
    return "*" * max(0, len(login_id) - 4) + login_id[-4:]


def layout(title: str, body: str, message: str = "", message_type: str = "success", current_user: Optional[sqlite3.Row] = None) -> bytes:
    safe_title = html.escape(title)
    message_html = ""
    if message:
        safe_message = html.escape(message)
        safe_type = "error" if message_type == "error" else "success"
        message_html = f'<section class="messages"><div class="message {safe_type}">{safe_message}</div></section>'

    if current_user:
        username = html.escape(str(current_user["username"]))
        nav_html = f"""
        <a href="/">Judgment Feed</a>
        <a href="/communities">Communities</a>
        {'<a href="/admin">Admin</a>' if is_admin_user(current_user) else ''}
        <a href="/account">@{username}</a>
        <a class="button" href="/upload">New Entry</a>
        <form action="/logout" method="post" class="nav-form">{csrf_input()}<button type="submit" class="nav-link-button">Logout</button></form>
        """
    else:
        nav_html = """
        <a href="/">Judgment Feed</a>
        <a href="/communities">Communities</a>
        <a href="/login">Login</a>
        <a class="button" href="/register">Create Account</a>
        """

    page = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="description" content="ImageGram V3 - a local image feed with OTP accounts, likes, comments, and fictional case-file entries.">
  <title>{safe_title}</title>
  <link rel="stylesheet" href="/static/styles.css">
</head>
<body>
  <div class="page-glow page-glow-one"></div>
  <div class="page-glow page-glow-two"></div>
  <header class="topbar">
    <a class="brand" href="/" aria-label="ImageGram home">
      <span class="brand-mark">IG</span>
      <span class="brand-text">
        <span class="brand-name">ImageGram</span>
        <span class="brand-tagline">V3 notebook</span>
      </span>
    </a>
    <nav aria-label="Primary navigation">
      {nav_html}
    </nav>
  </header>
  <main class="container">
    {message_html}
    {body}
  </main>
  <footer class="app-footer">Local fan-made demo app. Use fictional, non-harmful entries only. <a href="/privacy">Privacy</a> · <a href="/terms">Terms</a> · <a href="/content-policy">Content Policy</a> · <a href="/account-deletion">Account Deletion</a></footer>
</body>
</html>"""
    return page.encode("utf-8")


def render_policy_page(title: str, eyebrow: str, intro: str, sections: list[tuple[str, str]], current_user: Optional[sqlite3.Row] = None) -> bytes:
    section_html = "".join(
        f"""
        <div class="policy-block">
          <h2>{html.escape(section_title)}</h2>
          <p>{html.escape(section_text)}</p>
        </div>
        """
        for section_title, section_text in sections
    )
    body = f"""
    <section class="form-card policy-card">
      <p class="eyebrow">{html.escape(eyebrow)}</p>
      <h1>{html.escape(title)}</h1>
      <p class="form-intro">{html.escape(intro)}</p>
      {section_html}
    </section>
    """
    return layout(f"{title} - ImageGram V3", body, current_user=current_user)


def render_privacy_page(current_user: Optional[sqlite3.Row] = None) -> bytes:
    return render_policy_page(
        "Privacy Policy",
        "User privacy",
        "This page explains the platform's baseline privacy practices for a controlled beta deployment.",
        [
            ("Account data", "The app stores username, email/login identifier, password hash, account creation time, session records, posts, comments, likes, reports, and moderation audit entries needed to operate the service."),
            ("Sensitive runtime data", "OTP values are stored only as HMAC hashes and expired OTP/session/rate-limit rows are periodically cleaned. Session cookies store random tokens; the database stores only the HMAC-derived session value."),
            ("Public content", "Posts, comments, community names, aliases, and selected public identity mode may be visible to other users. Users should avoid posting private, confidential, or third-party personal data."),
            ("Operator responsibility", "Database files, uploads, backups, SMTP credentials, and environment variables must be kept private and must not be committed to Git, shared in public ZIP files, or built into Docker images."),
        ],
        current_user,
    )


def render_terms_page(current_user: Optional[sqlite3.Row] = None) -> bytes:
    return render_policy_page(
        "Terms of Use",
        "Site rules",
        "These terms provide basic operating rules for the ImageGram beta.",
        [
            ("Permitted use", "Use the service only for lawful, fictional, non-harmful, and community-appropriate image-sharing and discussion."),
            ("Account security", "Users are responsible for choosing strong passwords, keeping login credentials private, and promptly reporting suspected account misuse to the site operator."),
            ("Moderation", "The operator may remove content, resolve reports, reopen reports, and restrict access where content appears abusive, unsafe, unlawful, spam-like, privacy-invasive, or otherwise harmful to the community."),
            ("Beta service", "The service may change, be limited, or be unavailable during maintenance, backup, migration, abuse-control, or controlled beta operations."),
        ],
        current_user,
    )


def render_content_policy_page(current_user: Optional[sqlite3.Row] = None) -> bytes:
    return render_policy_page(
        "Content Policy",
        "Community safety",
        "This policy sets baseline expectations for posts, comments, communities, reports, and aliases.",
        [
            ("No harmful instructions", "Do not post real-world violence instructions, threats, harassment, doxxing, exploitation, self-harm encouragement, illegal activity instructions, or targeted abuse."),
            ("No private data", "Do not publish private addresses, phone numbers, emails, financial identifiers, login credentials, or other personal data without clear authorization."),
            ("Uploads", "Upload only images you have the right to share. The app sanitizes image files but users remain responsible for the legality and appropriateness of uploaded content."),
            ("Reporting", "Logged-in users may report posts or comments. Admin moderation actions are recorded in the audit log with hashed IP/user-agent indicators."),
        ],
        current_user,
    )


def render_account_deletion_page(current_user: Optional[sqlite3.Row] = None) -> bytes:
    return render_policy_page(
        "Account Deletion",
        "User rights",
        "This page explains the current account-deletion process for the beta package.",
        [
            ("Current process", "A self-service delete button is not yet enabled in this package. The site operator should accept deletion requests through the public support/contact channel chosen for the deployment."),
            ("What should be deleted", "When a valid deletion request is accepted, the operator should remove or anonymize the user account, sessions, posts/comments as required by the site policy, and related non-essential runtime records."),
            ("Backups", "Backups may retain deleted data until they expire under the backup-retention policy. Restores should be handled carefully so deleted accounts are not unintentionally revived."),
            ("Future improvement", "For unrestricted production, add authenticated self-service account deletion, data export, and a clear operator contact address before broad launch."),
        ],
        current_user,
    )


def safe_return_path(value: str, fallback: str = "/") -> str:
    value = (value or "").strip()
    if not value.startswith("/") or value.startswith("//"):
        return fallback
    if "\n" in value or "\r" in value:
        return fallback
    return value[:160]


def render_report_form(target_type: str, target_id: int, return_to: str, button_label: str = "Report") -> str:
    safe_target_type = "comment" if target_type == "comment" else "post"
    safe_return_to = html.escape(safe_return_path(return_to))
    options = report_reason_options()
    return f"""
    <details class="report-box">
      <summary>{html.escape(button_label)}</summary>
      <form action="/report" method="post" class="report-form">
        {csrf_input()}
        <input type="hidden" name="target_type" value="{safe_target_type}">
        <input type="hidden" name="target_id" value="{int(target_id)}">
        <input type="hidden" name="return_to" value="{safe_return_to}">
        <label>
          Reason
          <select name="reason_code" required>
            {options}
          </select>
        </label>
        <label>
          Details <span class="optional">optional</span>
          <textarea name="details" rows="2" maxlength="{MAX_REPORT_DETAILS_CHARS}" placeholder="Add brief context for moderators. Do not include private information unless necessary."></textarea>
        </label>
        <button type="submit" class="report-button">Submit report</button>
      </form>
    </details>
    """


def render_feed(
    query: dict[str, list[str]],
    current_user: Optional[sqlite3.Row],
    community: Optional[sqlite3.Row] = None,
) -> bytes:
    message = query.get("message", [""])[0]
    message_type = query.get("type", ["success"])[0]
    community_id = int(community["id"]) if community else None
    posts = fetch_posts(community_id)
    comments_by_post = fetch_comments_by_post(community_id)
    current_user_id = int(current_user["id"]) if current_user else None
    liked_post_ids = fetch_liked_post_ids(current_user_id)
    return_path = f"/c/{community['slug']}" if community else "/"

    if posts:
        cards = []
        for post in posts:
            post_id = int(post["id"])
            subject_name = html.escape(post["subject_name"] or "Unknown figure")
            fictional_fate = html.escape(post["fictional_fate"] or "The story closes through natural, non-violent causes.")
            story_reason = html.escape(post["story_reason"] or post["caption"] or "No motive was entered for this fictional scene.")
            created_at = html.escape(clean_display_date(post["created_at"] or ""))
            filename = quote(post["image_filename"])
            like_count = int(post["like_count"] or 0)
            community_name = html.escape(post["community_name"] or "General")
            community_slug_raw = str(post["community_slug"] or "general")
            community_slug = html.escape(community_slug_raw)
            public_author_fallback = "Anonymous User" if post["user_id"] else "Legacy visitor"
            public_author = html.escape(post["public_author_name"] or public_author_fallback)
            identity_mode = str(post["identity_mode"] or ("anonymous" if post["user_id"] else "username"))
            if identity_mode == "anonymous":
                identity_label = "Anonymous post"
            elif identity_mode == "alias":
                identity_label = "Community alias"
            else:
                identity_label = "Public username"

            post_comments = comments_by_post.get(post_id, [])
            if post_comments:
                comment_items = []
                for comment in post_comments[-5:]:
                    comment_id = int(comment["id"])
                    comment_author = html.escape(comment["public_author_name"] or ("Anonymous User" if comment["user_id"] else comment["commenter_name"] or "Anonymous User"))
                    comment_text = html.escape(comment["comment_text"] or "")
                    comment_report_html = render_report_form("comment", comment_id, return_path, "Report comment") if current_user else ""
                    comment_items.append(
                        f"""
                        <li id="comment-{comment_id}">
                          <strong>{comment_author}</strong>
                          <span>{comment_text}</span>
                          {comment_report_html}
                        </li>
                        """
                    )
                comments_html = "".join(comment_items)
            else:
                comments_html = '<li class="no-comments">No comments yet. Add the first one.</li>'

            if current_user:
                if post_id in liked_post_ids:
                    like_html = '<button type="button" class="like-button liked" disabled>♥ Liked</button>'
                else:
                    like_html = f"""
                      <form action="/like" method="post" class="like-form">
                        {csrf_input()}
                        <input type="hidden" name="post_id" value="{post_id}">
                        <input type="hidden" name="return_to" value="{html.escape(return_path)}">
                        <button type="submit" class="like-button">♥ Like</button>
                      </form>
                    """
                report_html = render_report_form("post", post_id, return_path, "Report post")
                current_username = html.escape(str(current_user["username"]))
                comment_form = f"""
                      <form action="/comment" method="post" class="comment-form">
                        {csrf_input()}
                        <input type="hidden" name="post_id" value="{post_id}">
                        <input type="hidden" name="return_to" value="{html.escape(return_path)}">
                        <fieldset class="identity-picker compact">
                          <legend>Comment identity</legend>
                          <label><input type="radio" name="identity_mode" value="alias" checked> Community Alias</label>
                          <label><input type="radio" name="identity_mode" value="anonymous"> Anonymous User</label>
                          <label><input type="radio" name="identity_mode" value="username"> @{current_username}</label>
                        </fieldset>
                        <textarea name="comment_text" rows="3" maxlength="{MAX_COMMENT_CHARS}" placeholder="Write a comment without exposing your email or real identity..." aria-label="Write a comment" required></textarea>
                        <button type="submit">Comment</button>
                      </form>
                """
            else:
                report_html = '<a class="small-link" href="/login">Log in to report</a>'
                like_html = '<a class="small-link" href="/login">Log in to like</a>'
                comment_form = '<p class="login-hint"><a href="/login">Log in</a> to add a comment.</p>'

            cards.append(
                f"""
                <article class="card" id="post-{post_id}">
                  <div class="image-frame">
                    <img src="/uploads/{filename}" alt="Uploaded notebook subject" loading="lazy">
                  </div>
                  <div class="entry-copy">
                    <p class="eyebrow">{public_author} · <a href="/c/{community_slug}">c/{community_name}</a></p>
                    <div class="privacy-row"><span class="identity-badge">{html.escape(identity_label)}</span></div>
                    <h2>{subject_name}</h2>
                    <dl>
                      <div>
                        <dt>Fictional ending</dt>
                        <dd>{fictional_fate}</dd>
                      </div>
                      <div>
                        <dt>Story reason</dt>
                        <dd>{story_reason}</dd>
                      </div>
                    </dl>
                    <div class="post-actions" aria-label="Post actions">
                      {like_html}
                      <span class="like-count">{like_count} like{'s' if like_count != 1 else ''}</span>
                      {report_html}
                    </div>
                    <section class="comments" aria-label="Comments">
                      <h3>Comments</h3>
                      <ul>{comments_html}</ul>
                      {comment_form}
                    </section>
                    <p class="timestamp">Entered at {created_at}</p>
                  </div>
                </article>
                """
            )
        feed_html = '<section class="feed">' + "\n".join(cards) + "</section>"
    else:
        upload_url = f"/upload?community={quote(str(community['slug']))}" if community else "/upload"
        action_html = f'<a class="button" href="{upload_url}">Create first entry</a>' if current_user else '<a class="button" href="/register">Create account to post</a>'
        empty_text = "Create the first private-feeling post in this community." if community else "Upload an image and create the first fictional case-file entry."
        feed_html = f"""
        <section class="empty-state">
          <p class="eyebrow">Blank notebook</p>
          <h2>No entries yet</h2>
          <p>{html.escape(empty_text)}</p>
          {action_html}
        </section>
        """

    total_posts = len(posts)
    total_comments = sum(len(items) for items in comments_by_post.values())
    if community:
        community_name_raw = str(community["name"])
        community_slug_raw = str(community["slug"])
        description_raw = str(community["description"] or "A community space for pseudonymous image entries.")
        rules_raw = str(community["rules"] or "Follow the platform rules and respect other users.")
        safe_community_name = html.escape(community_name_raw)
        safe_community_slug = html.escape(community_slug_raw)
        hero_actions_html = f'<a class="button" href="/upload?community={safe_community_slug}">Post in c/{safe_community_name}</a><a class="button button-ghost" href="/communities">Search Communities</a>' if current_user else '<a class="button" href="/register">Create Account</a><a class="button button-ghost" href="/communities">Search Communities</a>'
        headline = f"c/{community_name_raw}"
        intro = description_raw
        note_title = "Community Rules"
        note_text = rules_raw
        page_title = f"c/{community_name_raw} - ImageGram V3"
    else:
        hero_actions_html = '<a class="button" href="/upload">Create New Entry</a><a class="button button-ghost" href="/communities">Find Communities</a>' if current_user else '<a class="button" href="/register">Create Account</a><a class="button button-ghost" href="/communities">Explore Communities</a>'
        headline = "A cinematic image notebook with pseudonymous communities."
        intro = "Post under a public username, Community Alias, or Anonymous User identity. Other users see only the identity you choose for that entry."
        note_title = "Kira Notice"
        note_text = "When the god kira will return, the first thing he will do is to check the website"
        page_title = "ImageGram V3"

    user_line = "Your default posting identity is Community Alias for a more private public experience." if current_user else "View the feed freely. Create an account to post, like, and comment through pseudonymous identities."
    body = f"""
    <section class="hero">
      <div>
        <p class="eyebrow">ImageGram V3</p>
        <h1>{html.escape(headline)}</h1>
        <p>{html.escape(intro)}</p>
        <p class="user-mode-line">{html.escape(user_line)}</p>
        <div class="hero-actions">{hero_actions_html}</div>
        <div class="hero-stats" aria-label="Feed statistics">
          <span class="stat-pill"><strong>{total_posts}</strong> entries</span>
          <span class="stat-pill"><strong>{total_comments}</strong> comments</span>
        </div>
      </div>
      <div class="hero-note fan-notice" aria-label="Privacy and community notice">
        <span>{html.escape(note_title)}</span>
        <strong>{html.escape(note_text)}</strong>
      </div>
    </section>
    {feed_html}
    """
    return layout(page_title, body, message, message_type, current_user)


def render_communities(query: dict[str, list[str]], current_user: Optional[sqlite3.Row]) -> bytes:
    message = query.get("message", [""])[0]
    message_type = query.get("type", ["success"])[0]
    search = query.get("q", [""])[0].strip()[:MAX_COMMUNITY_NAME_CHARS]
    communities = fetch_communities(search)
    safe_search = html.escape(search)
    create_action = '<a class="button" href="/communities/new">Create Community</a>' if current_user else '<a class="button" href="/login">Login to Create Community</a>'
    if communities:
        community_cards = "".join(
            f"""
            <article class="community-card">
              <div>
                <p class="eyebrow">c/{html.escape(row['slug'])}</p>
                <h2><a href="/c/{html.escape(row['slug'])}">{html.escape(row['name'])}</a></h2>
                <p>{html.escape(row['description'] or 'No description added yet.')}</p>
              </div>
              <div class="community-meta">
                <span>{int(row['post_count'] or 0)} posts</span>
                <a class="small-link" href="/upload?community={quote(str(row['slug']))}">Post here</a>
              </div>
            </article>
            """
            for row in communities
        )
    else:
        community_cards = """
        <section class="empty-state compact-empty">
          <h2>No matching communities</h2>
          <p>Create a new community or try a different search term.</p>
        </section>
        """

    body = f"""
    <section class="form-card community-search-card">
      <p class="eyebrow">Communities</p>
      <h1>Find your space</h1>
      <p class="form-intro">Search communities and post with a username, Community Alias, or Anonymous User identity.</p>
      <form action="/communities" method="get" class="community-search-form">
        <label for="q">Search communities</label>
        <div class="search-row">
          <input id="q" name="q" type="search" value="{safe_search}" maxlength="{MAX_COMMUNITY_NAME_CHARS}" placeholder="Search by name, topic, or description">
          <button type="submit">Search</button>
        </div>
      </form>
      <div class="account-actions">{create_action}</div>
    </section>
    <section class="communities-grid">
      {community_cards}
    </section>
    """
    return layout("Communities - ImageGram V3", body, message, message_type, current_user)


def render_create_community(query: dict[str, list[str]], current_user: sqlite3.Row) -> bytes:
    message = query.get("message", [""])[0]
    message_type = query.get("type", ["success"])[0]
    body = f"""
    <section class="form-card">
      <p class="eyebrow">New community</p>
      <h1>Create Community</h1>
      <p class="form-intro">Create a topic space where users can post publicly, through a Community Alias, or as Anonymous User.</p>
      <form action="/communities/new" method="post">
        {csrf_input()}
        <label for="name">Community name <span>max {MAX_COMMUNITY_NAME_CHARS} characters</span></label>
        <input id="name" name="name" type="text" maxlength="{MAX_COMMUNITY_NAME_CHARS}" placeholder="Example: Mystery Photography" required>

        <label for="slug">Community URL <span>optional, lowercase letters/numbers/hyphen</span></label>
        <input id="slug" name="slug" type="text" maxlength="{MAX_COMMUNITY_SLUG_CHARS}" placeholder="example: mystery-photography">

        <label for="description">Description <span>max {MAX_COMMUNITY_DESC_CHARS} characters</span></label>
        <textarea id="description" name="description" rows="3" maxlength="{MAX_COMMUNITY_DESC_CHARS}" placeholder="What should people post here?"></textarea>

        <label for="rules">Rules <span>max {MAX_COMMUNITY_RULES_CHARS} characters</span></label>
        <textarea id="rules" name="rules" rows="5" maxlength="{MAX_COMMUNITY_RULES_CHARS}" placeholder="Example: No harassment. No private information. Post only lawful and fictional content."></textarea>

        <button type="submit">Create Community</button>
      </form>
    </section>
    """
    return layout("Create Community - ImageGram V3", body, message, message_type, current_user)


def render_upload(query: dict[str, list[str]], current_user: sqlite3.Row) -> bytes:
    message = query.get("message", [""])[0]
    message_type = query.get("type", ["success"])[0]
    username = html.escape(str(current_user["username"]))
    selected_slug = query.get("community", [""])[0].strip().lower()
    communities = fetch_communities()
    if not selected_slug and communities:
        selected_slug = "general"
    options = []
    for row in communities:
        selected = " selected" if str(row["slug"]) == selected_slug else ""
        options.append(f'<option value="{int(row["id"])}"{selected}>c/{html.escape(row["name"])} - {html.escape(row["description"] or "")}</option>')
    community_options = "\n".join(options)
    body = f"""
    <section class="form-card">
      <p class="eyebrow">New notebook entry</p>
      <h1>Upload Image</h1>
      <p class="form-intro">Your default public identity is <strong>Community Alias</strong>. Other users will not see your email address or real login details.</p>
      <p class="form-intro safety-intro"><strong>Fiction/parody use only:</strong> do not target real people or invite real-world harm.</p>
      <form action="/upload" method="post" enctype="multipart/form-data">
        {csrf_input()}
        <label for="community_id">Choose community</label>
        <select id="community_id" name="community_id" required>
          {community_options}
        </select>

        <fieldset class="identity-picker">
          <legend>Posting identity</legend>
          <label><input type="radio" name="identity_mode" value="alias" checked> Community Alias <span>recommended for privacy</span></label>
          <label><input type="radio" name="identity_mode" value="anonymous"> Anonymous User <span>strongest public hiding</span></label>
          <label><input type="radio" name="identity_mode" value="username"> @{username} <span>public username</span></label>
        </fieldset>

        <label for="image">Image file</label>
        <input id="image" name="image" type="file" accept="image/jpeg,image/png,image/gif,image/webp" required>

        <label for="subject_name">1. Who is that fictional or consenting person in the image? <span>max {MAX_SUBJECT_CHARS} characters</span></label>
        <input id="subject_name" name="subject_name" type="text" maxlength="{MAX_SUBJECT_CHARS}" placeholder="Example: A fictional rival detective, a made-up villain, a mystery character" required>

        <label for="story_reason">2. Why do you want this fictional story to reach its end? <span>max {MAX_REASON_CHARS} characters</span></label>
        <textarea id="story_reason" name="story_reason" rows="5" maxlength="{MAX_REASON_CHARS}" placeholder="Example: They broke the notebook's rules and became the final clue in the mystery" required></textarea>

        <label for="fictional_fate">3. How do you want this fictional story to end? <span>optional, max {MAX_FATE_CHARS} characters</span></label>
        <textarea id="fictional_fate" name="fictional_fate" rows="4" maxlength="{MAX_FATE_CHARS}" placeholder="Optional. If left blank, the story will close through natural, non-violent causes."></textarea>

        <button type="submit">Write Entry</button>
      </form>
    </section>
    """
    return layout("New Entry - ImageGram V3", body, message, message_type, current_user)


def render_login(query: dict[str, list[str]], current_user: Optional[sqlite3.Row]) -> bytes:
    message = query.get("message", [""])[0]
    message_type = query.get("type", ["success"])[0]
    body = f"""
    <section class="form-card auth-card">
      <p class="eyebrow">Returning user</p>
      <h1>Login</h1>
      <p class="form-intro">Use the email address and password you created after OTP verification.</p>
      <form action="/login" method="post">
        {csrf_input()}
        <label for="login_id">Email address</label>
        <input id="login_id" name="login_id" type="email" maxlength="{MAX_LOGIN_ID_CHARS}" placeholder="you@example.com" required>

        <label for="password">Password</label>
        <input id="password" name="password" type="password" minlength="{MIN_PASSWORD_CHARS}" maxlength="{MAX_PASSWORD_CHARS}" required>

        <button type="submit">Login</button>
      </form>
      <p class="auth-switch"><a href="/forgot-password">Forgot password?</a></p>
      <p class="auth-switch">New here? <a href="/register">Create an account through OTP</a>.</p>
    </section>
    """
    return layout("Login - ImageGram V3", body, message, message_type, current_user)


def render_register(query: dict[str, list[str]], current_user: Optional[sqlite3.Row]) -> bytes:
    message = query.get("message", [""])[0]
    message_type = query.get("type", ["success"])[0]
    if not REGISTRATION_ENABLED:
        body = """
        <section class="form-card auth-card">
          <p class="eyebrow">Registration paused</p>
          <h1>New account creation is temporarily closed</h1>
          <p class="form-intro">The site operator has paused new registration to control abuse or run a limited beta. Existing users can still log in.</p>
          <a class="button" href="/login">Login</a>
        </section>
        """
        return layout("Registration Paused - ImageGram V3", body, message, message_type, current_user)

    body = f"""
    <section class="form-card auth-card">
      <p class="eyebrow">First-time user</p>
      <h1>Create Account</h1>
      <p class="form-intro">Choose a unique username. Then verify the account with a one-time password before your login credentials become active.</p>
      <form action="/register/start" method="post">
        {csrf_input()}
        <label for="username">Unique username <span>letters, numbers, underscore only</span></label>
        <input id="username" name="username" type="text" maxlength="{MAX_USERNAME_CHARS}" placeholder="Example: kira_fan_01" required>

        <label for="login_id">Email address <span>used for OTP and login</span></label>
        <input id="login_id" name="login_id" type="email" maxlength="{MAX_LOGIN_ID_CHARS}" placeholder="you@example.com" required>

        <label for="password">Password <span>minimum {MIN_PASSWORD_CHARS} characters, with at least one letter and one number</span></label>
        <input id="password" name="password" type="password" minlength="{MIN_PASSWORD_CHARS}" maxlength="{MAX_PASSWORD_CHARS}" required>

        <label for="confirm_password">Confirm password</label>
        <input id="confirm_password" name="confirm_password" type="password" minlength="{MIN_PASSWORD_CHARS}" maxlength="{MAX_PASSWORD_CHARS}" required>

        <button type="submit">Send OTP</button>
      </form>
      <p class="auth-switch">Already registered? <a href="/login">Login here</a>.</p>
    </section>
    """
    return layout("Create Account - ImageGram V3", body, message, message_type, current_user)


def render_verify(token: str, message: str = "", message_type: str = "success", current_user: Optional[sqlite3.Row] = None) -> bytes:
    pending = fetch_pending_registration(token)
    if not pending:
        body = """
        <section class="form-card auth-card">
          <p class="eyebrow">OTP verification</p>
          <h1>Registration expired</h1>
          <p class="form-intro">Please start registration again.</p>
          <a class="button" href="/register">Register again</a>
        </section>
        """
        return layout("Verify OTP - ImageGram V3", body, "Registration session was not found.", "error", current_user)

    safe_token = html.escape(token)
    safe_username = html.escape(str(pending["username"]))
    safe_login = html.escape(mask_login_id(str(pending["login_id"])))

    body = f"""
    <section class="form-card auth-card">
      <p class="eyebrow">OTP verification</p>
      <h1>Verify Account</h1>
      <p class="form-intro">Account pending for <strong>@{safe_username}</strong> using email <strong>{safe_login}</strong>. OTP expires in {OTP_EXPIRY_MINUTES} minutes.</p>
      <p class="form-intro">The OTP is delivered privately based on the server settings. It is not displayed on this website.</p>
      <form action="/register/verify" method="post">
        {csrf_input()}
        <input type="hidden" name="token" value="{safe_token}">
        <label for="otp">Enter OTP</label>
        <input id="otp" name="otp" type="text" inputmode="numeric" maxlength="6" pattern="[0-9]{{6}}" placeholder="6 digit OTP" required>
        <button type="submit">Verify and Create Account</button>
      </form>
    </section>
    """
    return layout("Verify OTP - ImageGram V3", body, message, message_type, current_user)


def render_forgot_password(query: dict[str, list[str]], current_user: Optional[sqlite3.Row]) -> bytes:
    message = query.get("message", [""])[0]
    message_type = query.get("type", ["success"])[0]
    body = f"""
    <section class="form-card auth-card">
      <p class="eyebrow">Account recovery</p>
      <h1>Forgot Password</h1>
      <p class="form-intro">Enter your account email address. If it exists, a reset code will be sent privately.</p>
      <form action="/forgot-password" method="post">
        {csrf_input()}
        <label for="login_id">Email address</label>
        <input id="login_id" name="login_id" type="email" maxlength="{MAX_LOGIN_ID_CHARS}" placeholder="you@example.com" required>
        <button type="submit">Send Reset Code</button>
      </form>
      <p class="auth-switch"><a href="/login">Back to login</a></p>
    </section>
    """
    return layout("Forgot Password - ImageGram V3", body, message, message_type, current_user)


def render_reset_password(token: str, query: dict[str, list[str]], current_user: Optional[sqlite3.Row]) -> bytes:
    message = query.get("message", [""])[0]
    message_type = query.get("type", ["success"])[0]
    pending = fetch_password_reset(token)
    if not pending:
        body = """
        <section class="form-card auth-card">
          <p class="eyebrow">Password reset</p>
          <h1>Reset link expired</h1>
          <p class="form-intro">Please request a new password reset code.</p>
          <a class="button" href="/forgot-password">Request new reset</a>
        </section>
        """
        return layout("Reset Password - ImageGram V3", body, "Password reset session was not found.", "error", current_user)

    safe_token = html.escape(token)
    safe_login = html.escape(mask_login_id(str(pending["login_id"])))
    body = f"""
    <section class="form-card auth-card">
      <p class="eyebrow">Password reset</p>
      <h1>Set New Password</h1>
      <p class="form-intro">Enter the reset code sent to <strong>{safe_login}</strong>, then choose a new password.</p>
      <form action="/reset-password" method="post">
        {csrf_input()}
        <input type="hidden" name="token" value="{safe_token}">
        <label for="otp">Reset code</label>
        <input id="otp" name="otp" type="text" inputmode="numeric" maxlength="6" pattern="[0-9]{{6}}" placeholder="6 digit code" required>

        <label for="new_password">New password <span>minimum {MIN_PASSWORD_CHARS} characters, with at least one letter and one number</span></label>
        <input id="new_password" name="new_password" type="password" minlength="{MIN_PASSWORD_CHARS}" maxlength="{MAX_PASSWORD_CHARS}" required>

        <label for="confirm_password">Confirm new password</label>
        <input id="confirm_password" name="confirm_password" type="password" minlength="{MIN_PASSWORD_CHARS}" maxlength="{MAX_PASSWORD_CHARS}" required>

        <button type="submit">Reset Password</button>
      </form>
    </section>
    """
    return layout("Reset Password - ImageGram V3", body, message, message_type, current_user)


def render_change_password(query: dict[str, list[str]], current_user: sqlite3.Row) -> bytes:
    message = query.get("message", [""])[0]
    message_type = query.get("type", ["success"])[0]
    body = f"""
    <section class="form-card auth-card">
      <p class="eyebrow">Account security</p>
      <h1>Change Password</h1>
      <p class="form-intro">Changing your password signs out all other active sessions.</p>
      <form action="/change-password" method="post">
        {csrf_input()}
        <label for="current_password">Current password</label>
        <input id="current_password" name="current_password" type="password" maxlength="{MAX_PASSWORD_CHARS}" required>

        <label for="new_password">New password <span>minimum {MIN_PASSWORD_CHARS} characters, with at least one letter and one number</span></label>
        <input id="new_password" name="new_password" type="password" minlength="{MIN_PASSWORD_CHARS}" maxlength="{MAX_PASSWORD_CHARS}" required>

        <label for="confirm_password">Confirm new password</label>
        <input id="confirm_password" name="confirm_password" type="password" minlength="{MIN_PASSWORD_CHARS}" maxlength="{MAX_PASSWORD_CHARS}" required>

        <button type="submit">Change Password</button>
      </form>
      <p class="auth-switch"><a href="/account">Back to account</a></p>
    </section>
    """
    return layout("Change Password - ImageGram V3", body, message, message_type, current_user)


def render_account(query: dict[str, list[str]], current_user: sqlite3.Row) -> bytes:
    message = query.get("message", [""])[0]
    message_type = query.get("type", ["success"])[0]
    stats = fetch_user_stats(int(current_user["id"]))
    username = html.escape(str(current_user["username"]))
    login_id = html.escape(mask_login_id(str(current_user["login_id"])))
    created_at = html.escape(clean_display_date(str(current_user["created_at"])))
    body = f"""
    <section class="form-card account-card">
      <p class="eyebrow">User details</p>
      <h1>@{username}</h1>
      <p class="form-intro">These details belong to the user currently logged in on this browser.</p>
      <div class="details-grid">
        <div><span>Username</span><strong>@{username}</strong></div>
        <div><span>Email</span><strong>{login_id}</strong></div>
        <div><span>Role</span><strong>{'Administrator' if is_admin_user(current_user) else 'Member'}</strong></div>
        <div><span>Account created</span><strong>{created_at}</strong></div>
        <div><span>Uploaded entries</span><strong>{stats['post_count']}</strong></div>
        <div><span>Alias / anonymous posts</span><strong>{stats['anonymous_posts']}</strong></div>
        <div><span>Community aliases</span><strong>{stats['alias_count']}</strong></div>
        <div><span>Comments added</span><strong>{stats['comment_count']}</strong></div>
        <div><span>Likes given</span><strong>{stats['likes_given']}</strong></div>
      </div>
      <p class="privacy-note">Public users see only the identity selected for each post or comment. Your masked email remains visible only inside this account page.</p>
      <div class="account-actions">
        <a class="button" href="/upload">Create New Entry</a>
        <a class="button button-ghost" href="/communities">Explore Communities</a>
        <a class="button button-ghost" href="/change-password">Change Password</a>
        {'<a class="button button-ghost" href="/admin">Admin Panel</a>' if is_admin_user(current_user) else ''}
        <a class="small-link" href="/">Back to Feed</a>
      </div>
    </section>
    """
    return layout("User Details - ImageGram V3", body, message, message_type, current_user)


class ImageGramHandler(BaseHTTPRequestHandler):
    server_version = "ImageGramV3/3.0"

    def client_ip(self) -> str:
        direct_ip = normalize_ip_literal(self.client_address[0] if self.client_address else "")
        if not direct_ip:
            return "unknown"

        # Do not trust proxy headers unless explicitly enabled and the direct
        # peer is a configured trusted proxy. This prevents public clients from
        # spoofing X-Forwarded-For / X-Real-IP to evade rate limits.
        if not TRUST_PROXY_HEADERS or not ip_in_networks(direct_ip, TRUSTED_PROXY_NETWORKS):
            return direct_ip

        for header_name in CLIENT_IP_HEADERS:
            if header_name == "x-forwarded-for":
                forwarded_ip = first_untrusted_forwarded_ip(self.headers.get("X-Forwarded-For", ""))
                if forwarded_ip:
                    return forwarded_ip
            elif header_name == "x-real-ip":
                real_ip = normalize_ip_literal(self.headers.get("X-Real-IP", ""))
                if real_ip:
                    return real_ip
            elif header_name == "cf-connecting-ip":
                cloudflare_ip = normalize_ip_literal(self.headers.get("CF-Connecting-IP", ""))
                if cloudflare_ip:
                    return cloudflare_ip

        return direct_ip

    def public_base_url(self) -> str:
        if APP_BASE_URL:
            return APP_BASE_URL
        host = (self.headers.get("Host") or f"{HOST}:{PORT}").strip()
        host = host.replace("\r", "").replace("\n", "")[:160]
        scheme = "https" if COOKIE_SECURE else "http"
        return f"{scheme}://{host}"

    def apply_rate_limits(self, checks: list[tuple[str, str]]) -> tuple[bool, int]:
        expanded_checks: list[tuple[str, str, int, int]] = []
        for action, raw_key in checks:
            limit_window = RATE_LIMITS.get(action)
            if not limit_window:
                continue
            limit, window_seconds = limit_window
            expanded_checks.append((action, raw_key, limit, window_seconds))
        return check_rate_limits(expanded_checks)

    def reject_rate_limit(self, fallback_path: str, retry_after: int) -> None:
        self.redirect(
            fallback_path,
            rate_limit_message(retry_after),
            "error",
            extra_headers={"Retry-After": str(max(1, retry_after))},
        )

    def get_cookie(self, name: str) -> str:
        cookie_header = self.headers.get("Cookie", "")
        for part in cookie_header.split(";"):
            if "=" not in part:
                continue
            key, value = part.strip().split("=", 1)
            if key == name:
                return value
        return ""

    def csrf_token(self) -> str:
        session_token = self.get_cookie(SESSION_COOKIE)
        token = self.get_cookie(CSRF_COOKIE)
        if verify_signed_csrf_token(token, session_token):
            return token
        return create_csrf_token(session_token)

    def csrf_cookie(self, token: str) -> str:
        return f"{CSRF_COOKIE}={token}; Path=/; Max-Age={SESSION_DAYS * 24 * 60 * 60}; {self.cookie_flags()}"

    def verify_csrf_value(self, submitted_token: str) -> bool:
        cookie_token = self.get_cookie(CSRF_COOKIE)
        session_token = self.get_cookie(SESSION_COOKIE)
        if not verify_signed_csrf_token(cookie_token, session_token):
            return False
        if not verify_signed_csrf_token(submitted_token, session_token):
            return False
        return hmac.compare_digest(cookie_token, submitted_token)

    def verify_urlencoded_csrf(self, form: dict[str, list[str]]) -> bool:
        return self.verify_csrf_value(text_form_value(form, "csrf_token", 256))

    def verify_multipart_csrf(self, form: dict[str, dict[str, object]]) -> bool:
        return self.verify_csrf_value(form_value(form, "csrf_token", 256))

    def reject_csrf(self, fallback_path: str = "/") -> None:
        self.redirect(fallback_path, "Security token expired or invalid. Please reload the page and try again.", "error")

    def current_user(self) -> Optional[sqlite3.Row]:
        return fetch_user_by_session(self.get_cookie(SESSION_COOKIE))

    def require_user(self) -> Optional[sqlite3.Row]:
        user = self.current_user()
        if not user:
            self.redirect("/login", "Please log in to continue.", "error")
            return None
        return user

    def require_admin(self) -> Optional[sqlite3.Row]:
        user = self.require_user()
        if not user:
            return None
        if not is_admin_user(user):
            self.redirect("/", "Admin access is required for that page.", "error")
            return None
        return user

    def do_GET(self) -> None:  # noqa: N802 - standard library method name
        maybe_cleanup_runtime_records()
        parsed = urlparse(self.path)
        query = parse_qs(parsed.query)

        if parsed.path.startswith("/uploads/"):
            filename = unquote(parsed.path.removeprefix("/uploads/"))
            self.send_file(UPLOAD_DIR / filename, UPLOAD_DIR, UPLOAD_CACHE_SECONDS)
            return

        if parsed.path.startswith("/static/"):
            filename = unquote(parsed.path.removeprefix("/static/"))
            self.send_file(STATIC_DIR / filename, STATIC_DIR, STATIC_CACHE_SECONDS)
            return

        user = self.current_user()

        if parsed.path == "/":
            self.send_html(render_feed(query, user))
            return

        if parsed.path == "/upload":
            if not user:
                self.redirect("/login", "Please log in before creating a new entry.", "error")
                return
            self.send_html(render_upload(query, user))
            return

        if parsed.path == "/communities":
            self.send_html(render_communities(query, user))
            return

        if parsed.path == "/communities/new":
            if not user:
                self.redirect("/login", "Please log in before creating a community.", "error")
                return
            self.send_html(render_create_community(query, user))
            return

        if parsed.path.startswith("/c/"):
            slug = unquote(parsed.path.removeprefix("/c/")).strip().lower()
            community = fetch_community_by_slug(slug)
            if not community:
                self.send_error(HTTPStatus.NOT_FOUND, "Community not found")
                return
            self.send_html(render_feed(query, user, community))
            return

        if parsed.path == "/login":
            if user:
                self.redirect("/account", "You are already logged in.", "success")
                return
            self.send_html(render_login(query, user))
            return

        if parsed.path == "/forgot-password":
            if user:
                self.redirect("/account", "You are already logged in.", "success")
                return
            self.send_html(render_forgot_password(query, user))
            return

        if parsed.path == "/reset-password":
            if user:
                self.redirect("/account", "You are already logged in.", "success")
                return
            token = query.get("token", [""])[0]
            self.send_html(render_reset_password(token, query, user))
            return

        if parsed.path == "/register":
            if user:
                self.redirect("/account", "You are already logged in.", "success")
                return
            self.send_html(render_register(query, user))
            return

        if parsed.path == "/verify":
            token = query.get("token", [""])[0]
            self.send_html(render_verify(token, current_user=user))
            return

        if parsed.path == "/admin":
            admin_user = self.require_admin()
            if not admin_user:
                return
            self.send_html(render_admin(query, admin_user))
            return

        if parsed.path == "/account":
            if not user:
                self.redirect("/login", "Please log in to view your user details.", "error")
                return
            self.send_html(render_account(query, user))
            return

        if parsed.path == "/change-password":
            if not user:
                self.redirect("/login", "Please log in to change your password.", "error")
                return
            self.send_html(render_change_password(query, user))
            return

        if parsed.path == "/privacy":
            self.send_html(render_privacy_page(user))
            return

        if parsed.path == "/terms":
            self.send_html(render_terms_page(user))
            return

        if parsed.path == "/content-policy":
            self.send_html(render_content_policy_page(user))
            return

        if parsed.path == "/account-deletion":
            self.send_html(render_account_deletion_page(user))
            return

        if parsed.path == "/healthz":
            self.send_healthz()
            return

        self.send_error(HTTPStatus.NOT_FOUND, "Page not found")

    def do_POST(self) -> None:  # noqa: N802 - standard library method name
        maybe_cleanup_runtime_records()
        parsed = urlparse(self.path)

        if parsed.path == "/register/start":
            self.handle_register_start()
            return

        if parsed.path == "/register/verify":
            self.handle_register_verify()
            return

        if parsed.path == "/login":
            self.handle_login()
            return

        if parsed.path == "/forgot-password":
            self.handle_forgot_password()
            return

        if parsed.path == "/reset-password":
            self.handle_reset_password()
            return

        if parsed.path == "/change-password":
            self.handle_change_password()
            return

        if parsed.path == "/logout":
            self.handle_logout()
            return

        if parsed.path == "/like":
            self.handle_like()
            return

        if parsed.path == "/comment":
            self.handle_comment()
            return

        if parsed.path == "/report":
            self.handle_report()
            return

        if parsed.path == "/upload":
            self.handle_upload()
            return

        if parsed.path == "/communities/new":
            self.handle_create_community()
            return

        if parsed.path == "/admin/action":
            self.handle_admin_action()
            return

        self.send_error(HTTPStatus.NOT_FOUND, "Page not found")

    def safe_content_length(self, default: int = 0) -> int:
        raw_value = self.headers.get("Content-Length", str(default))
        try:
            content_length = int(str(raw_value).strip())
        except (TypeError, ValueError):
            return default
        if content_length < 0:
            return default
        return content_length

    def read_urlencoded_form(self, max_bytes: int = 4096) -> dict[str, list[str]]:
        content_length = self.safe_content_length()
        if content_length <= 0 or content_length > max_bytes:
            return {}
        body = self.rfile.read(content_length).decode("utf-8", errors="replace")
        return parse_qs(body)

    def handle_register_start(self) -> None:
        if self.current_user():
            self.redirect("/account", "You are already logged in.", "success")
            return
        if not REGISTRATION_ENABLED:
            self.redirect("/register", "New account registration is temporarily closed.", "error")
            return

        form = self.read_urlencoded_form(max_bytes=8192)
        if not self.verify_urlencoded_csrf(form):
            self.reject_csrf("/register")
            return

        username = text_form_value(form, "username", MAX_USERNAME_CHARS)
        login_id = text_form_value(form, "login_id", MAX_LOGIN_ID_CHARS)
        password = form.get("password", [""])[0]
        confirm_password = form.get("confirm_password", [""])[0]

        allowed, retry_after = self.apply_rate_limits([
            ("register_start_ip", f"ip:{self.client_ip()}"),
            ("register_start_login", f"login:{normalize_login_id(login_id)}"),
        ])
        if not allowed:
            self.reject_rate_limit("/register", retry_after)
            return

        username_message = validate_username(username)
        if username_message:
            self.redirect("/register", username_message, "error")
            return
        if len(login_id) < 4 or not is_email_login_id(login_id):
            self.redirect("/register", "Please enter a valid email address for OTP delivery.", "error")
            return
        password_error = validate_password(password)
        if password_error:
            self.redirect("/register", password_error, "error")
            return
        if password != confirm_password:
            self.redirect("/register", "Password and confirmation do not match.", "error")
            return
        taken_message = username_or_login_taken(username, login_id)
        if taken_message:
            self.redirect("/register", taken_message, "error")
            return

        token, otp = create_registration_otp(username, login_id, password)
        delivered, delivery_message = deliver_registration_otp(username, login_id, otp)
        if not delivered:
            delete_pending_registration(token)
            self.redirect("/register", delivery_message, "error")
            return
        self.send_html(render_verify(token, delivery_message, "success"))

    def handle_register_verify(self) -> None:
        form = self.read_urlencoded_form(max_bytes=2048)
        token = text_form_value(form, "token", 128)
        if not self.verify_urlencoded_csrf(form):
            self.send_html(render_verify(token, "Security token expired or invalid. Please reload the page and try again.", "error"))
            return

        allowed, retry_after = self.apply_rate_limits([
            ("register_verify_ip", f"ip:{self.client_ip()}"),
            ("register_verify_token", f"token:{token}"),
        ])
        if not allowed:
            self.send_response(HTTPStatus.TOO_MANY_REQUESTS)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Retry-After", str(max(1, retry_after)))
            content = render_verify(token, rate_limit_message(retry_after), "error")
            csrf_token = self.csrf_token()
            content = content.replace(CSRF_TOKEN_PLACEHOLDER.encode("utf-8"), html.escape(csrf_token).encode("utf-8"))
            self.send_header("Content-Length", str(len(content)))
            self.send_header("Set-Cookie", self.csrf_cookie(csrf_token))
            self.end_headers()
            self.wfile.write(content)
            return

        otp = text_form_value(form, "otp", 6)
        if not token or not otp:
            self.send_html(render_verify(token, "Please enter the OTP.", "error"))
            return

        ok, message, user_id = complete_registration(token, otp)
        if not ok or user_id is None:
            self.send_html(render_verify(token, message, "error"))
            return

        session_id = create_session(user_id)
        self.redirect("/account", message, "success", extra_headers={"Set-Cookie": self.session_cookie(session_id)})

    def handle_login(self) -> None:
        form = self.read_urlencoded_form(max_bytes=4096)
        if not self.verify_urlencoded_csrf(form):
            self.reject_csrf("/login")
            return

        login_id = text_form_value(form, "login_id", MAX_LOGIN_ID_CHARS)
        password = form.get("password", [""])[0]

        allowed, retry_after = self.apply_rate_limits([
            ("login_ip", f"ip:{self.client_ip()}"),
            ("login_login", f"login:{normalize_login_id(login_id)}"),
        ])
        if not allowed:
            self.reject_rate_limit("/login", retry_after)
            return

        user = authenticate_user(login_id, password)
        if not user:
            self.redirect("/login", "Invalid email address or password.", "error")
            return
        session_id = create_session(int(user["id"]))
        self.redirect("/account", f"Welcome back, @{user['username']}.", "success", extra_headers={"Set-Cookie": self.session_cookie(session_id)})

    def handle_forgot_password(self) -> None:
        if self.current_user():
            self.redirect("/account", "You are already logged in.", "success")
            return

        form = self.read_urlencoded_form(max_bytes=4096)
        if not self.verify_urlencoded_csrf(form):
            self.reject_csrf("/forgot-password")
            return

        login_id = text_form_value(form, "login_id", MAX_LOGIN_ID_CHARS)
        login_norm = normalize_login_id(login_id)
        allowed, retry_after = self.apply_rate_limits([
            ("password_reset_request_ip", f"ip:{self.client_ip()}"),
            ("password_reset_request_login", f"login:{login_norm}"),
        ])
        if not allowed:
            self.reject_rate_limit("/forgot-password", retry_after)
            return

        generic_message = "If that email address exists, a password reset code has been sent."
        if not is_email_login_id(login_id):
            self.redirect("/forgot-password", generic_message, "success")
            return

        delivered, message = create_password_reset_otp(login_id, self.public_base_url())
        if not delivered:
            self.redirect("/forgot-password", message, "error")
            return
        self.redirect("/forgot-password", message or generic_message, "success")

    def handle_reset_password(self) -> None:
        if self.current_user():
            self.redirect("/account", "You are already logged in.", "success")
            return

        form = self.read_urlencoded_form(max_bytes=8192)
        token = text_form_value(form, "token", 160)
        fallback = f"/reset-password?token={quote(token)}" if token else "/forgot-password"
        if not self.verify_urlencoded_csrf(form):
            self.reject_csrf(fallback)
            return

        allowed, retry_after = self.apply_rate_limits([
            ("password_reset_verify_ip", f"ip:{self.client_ip()}"),
            ("password_reset_verify_token", f"token:{token}"),
        ])
        if not allowed:
            self.reject_rate_limit(fallback, retry_after)
            return

        otp = text_form_value(form, "otp", 6)
        new_password = form.get("new_password", [""])[0]
        confirm_password = form.get("confirm_password", [""])[0]
        if new_password != confirm_password:
            self.redirect(fallback, "Passwords do not match.", "error")
            return

        success, message = complete_password_reset(token, otp, new_password)
        if not success:
            self.redirect(fallback, message, "error")
            return
        self.redirect("/login", message, "success", extra_headers={"Set-Cookie": self.clear_session_cookie()})

    def handle_change_password(self) -> None:
        user = self.require_user()
        if not user:
            return
        form = self.read_urlencoded_form(max_bytes=8192)
        if not self.verify_urlencoded_csrf(form):
            self.reject_csrf("/change-password")
            return

        allowed, retry_after = self.apply_rate_limits([
            ("password_change_ip", f"ip:{self.client_ip()}"),
            ("password_change_user", f"user:{int(user['id'])}"),
        ])
        if not allowed:
            self.reject_rate_limit("/change-password", retry_after)
            return

        current_password = form.get("current_password", [""])[0]
        new_password = form.get("new_password", [""])[0]
        confirm_password = form.get("confirm_password", [""])[0]
        if new_password != confirm_password:
            self.redirect("/change-password", "Passwords do not match.", "error")
            return

        success, message, new_session_token = change_user_password(int(user["id"]), current_password, new_password)
        if not success:
            self.redirect("/change-password", message, "error")
            return
        self.redirect("/account", message, "success", extra_headers={"Set-Cookie": self.session_cookie(new_session_token)})

    def handle_logout(self) -> None:
        form = self.read_urlencoded_form(max_bytes=1024)
        if not self.verify_urlencoded_csrf(form):
            self.reject_csrf("/")
            return

        session_id = self.get_cookie(SESSION_COOKIE)
        if session_id:
            delete_session(session_id)
        self.redirect("/", "You have been logged out.", "success", extra_headers={"Set-Cookie": self.clear_session_cookie()})

    def handle_like(self) -> None:
        user = self.require_user()
        if not user:
            return
        form = self.read_urlencoded_form()
        return_to = safe_return_path(text_form_value(form, "return_to", 160))
        if not self.verify_urlencoded_csrf(form):
            self.reject_csrf(return_to)
            return

        allowed, retry_after = self.apply_rate_limits([
            ("like_ip", f"ip:{self.client_ip()}"),
            ("like_user", f"user:{int(user['id'])}"),
        ])
        if not allowed:
            self.reject_rate_limit(return_to, retry_after)
            return

        post_id = post_id_from_form(form)
        if post_id is None:
            self.redirect(return_to, "Could not identify that post.", "error")
            return
        status = add_like(post_id, int(user["id"]))
        if status == "missing":
            self.redirect(return_to, "Could not like that post.", "error")
            return
        if status == "already":
            self.redirect(return_to, "You already liked that post.", "success", fragment=f"post-{post_id}")
            return
        self.redirect(return_to, "Post liked.", "success", fragment=f"post-{post_id}")

    def handle_comment(self) -> None:
        user = self.require_user()
        if not user:
            return
        form = self.read_urlencoded_form(max_bytes=8192)
        return_to = safe_return_path(text_form_value(form, "return_to", 160))
        if not self.verify_urlencoded_csrf(form):
            self.reject_csrf(return_to)
            return

        allowed, retry_after = self.apply_rate_limits([
            ("comment_ip", f"ip:{self.client_ip()}"),
            ("comment_user", f"user:{int(user['id'])}"),
        ])
        if not allowed:
            self.reject_rate_limit(return_to, retry_after)
            return

        post_id = post_id_from_form(form)
        comment_text = text_form_value(form, "comment_text", MAX_COMMENT_CHARS)
        identity_mode = valid_identity_mode(text_form_value(form, "identity_mode", 20))

        if post_id is None:
            self.redirect(return_to, "Could not identify the post for this comment.", "error")
            return

        if not comment_text:
            self.redirect(return_to, "Please write a comment before submitting.", "error", fragment=f"post-{post_id}")
            return

        community_id = get_post_community_id(post_id)
        if not community_id:
            self.redirect(return_to, "Could not add comment to that post.", "error")
            return
        public_author_name, _ = public_identity_for(int(user["id"]), str(user["username"]), community_id, identity_mode)

        if not add_comment(post_id, int(user["id"]), public_author_name, identity_mode, comment_text):
            self.redirect(return_to, "Could not add comment to that post.", "error")
            return

        self.redirect(return_to, "Comment added.", "success", fragment=f"post-{post_id}")

    def handle_report(self) -> None:
        user = self.require_user()
        if not user:
            return
        form = self.read_urlencoded_form(max_bytes=8192)
        return_to = safe_return_path(text_form_value(form, "return_to", 160))
        if not self.verify_urlencoded_csrf(form):
            self.reject_csrf(return_to)
            return

        allowed, retry_after = self.apply_rate_limits([
            ("report_ip", f"ip:{self.client_ip()}"),
            ("report_user", f"user:{int(user['id'])}"),
        ])
        if not allowed:
            self.reject_rate_limit(return_to, retry_after)
            return

        target_type = text_form_value(form, "target_type", 20).lower()
        reason_code = text_form_value(form, "reason_code", 40).lower()
        details = text_form_value(form, "details", MAX_REPORT_DETAILS_CHARS)
        try:
            target_id = int(text_form_value(form, "target_id", 20))
        except ValueError:
            target_id = 0

        if target_type not in {"post", "comment"} or target_id <= 0:
            self.redirect(return_to, "Could not identify the content to report.", "error")
            return

        result = add_report(int(user["id"]), target_type, target_id, reason_code, details)
        if result == "bad_reason":
            self.redirect(return_to, "Please choose a valid report reason.", "error")
            return
        if result == "missing":
            self.redirect(return_to, "Could not find that content to report.", "error")
            return
        if result == "duplicate":
            self.redirect(return_to, "You have already reported that content. Moderators can review the existing report.", "success")
            return
        self.redirect(return_to, "Report submitted for moderator review. Thank you for helping keep the platform safe.", "success")

    def handle_admin_action(self) -> None:
        admin_user = self.require_admin()
        if not admin_user:
            return
        form = self.read_urlencoded_form(max_bytes=8192)
        return_to = safe_return_path(text_form_value(form, "return_to", 180), "/admin")
        if not self.verify_urlencoded_csrf(form):
            self.reject_csrf(return_to)
            return

        action = text_form_value(form, "action", 40).lower()
        target_type = text_form_value(form, "target_type", 20).lower()
        note = text_form_value(form, "note", MAX_REPORT_DETAILS_CHARS)
        try:
            target_id = int(text_form_value(form, "target_id", 20) or "0")
        except ValueError:
            target_id = 0
        try:
            report_id = int(text_form_value(form, "report_id", 20) or "0")
        except ValueError:
            report_id = 0

        admin_id = int(admin_user["id"])

        if action == "remove_content":
            result = set_content_removed(target_type, target_id, True, admin_id, note)
            if result == "missing":
                self.redirect(return_to, "Could not find that content to remove.", "error")
                return
            record_admin_audit_log(admin_id, action, target_type, target_id, report_id, note, self.client_ip(), self.headers.get("User-Agent", ""))
            self.redirect(return_to, "Content removed from public view.", "success", fragment=f"report-{report_id}" if report_id else "")
            return

        if action == "restore_content":
            result = set_content_removed(target_type, target_id, False, admin_id, note)
            if result == "missing":
                self.redirect(return_to, "Could not find that content to restore.", "error")
                return
            record_admin_audit_log(admin_id, action, target_type, target_id, report_id, note, self.client_ip(), self.headers.get("User-Agent", ""))
            self.redirect(return_to, "Content restored to public view.", "success", fragment=f"report-{report_id}" if report_id else "")
            return

        if action == "resolve_report":
            result = set_report_status(report_id, "resolved", admin_id, note)
            if result == "missing":
                self.redirect(return_to, "Could not find that report.", "error")
                return
            record_admin_audit_log(admin_id, action, target_type, target_id, report_id, note, self.client_ip(), self.headers.get("User-Agent", ""))
            self.redirect(return_to, "Report marked as resolved.", "success", fragment=f"report-{report_id}")
            return

        if action == "reopen_report":
            result = set_report_status(report_id, "open", admin_id, note)
            if result == "missing":
                self.redirect(return_to, "Could not find that report.", "error")
                return
            record_admin_audit_log(admin_id, action, target_type, target_id, report_id, note, self.client_ip(), self.headers.get("User-Agent", ""))
            self.redirect(return_to, "Report reopened.", "success", fragment=f"report-{report_id}")
            return

        self.redirect(return_to, "Unknown admin action.", "error")

    def handle_upload(self) -> None:
        user = self.require_user()
        if not user:
            return

        content_length = self.safe_content_length()
        if content_length <= 0:
            self.redirect("/upload", "Could not read the upload request.", "error")
            return
        if content_length > MAX_UPLOAD_BYTES + 4096:
            self.redirect("/upload", f"Image is too large. Maximum file size is {MAX_UPLOAD_MB_LABEL} MB.", "error")
            return

        try:
            body = self.rfile.read(content_length)
            form = parse_multipart_form(body, self.headers.get("Content-Type", ""))
        except Exception:
            self.redirect("/upload", "Could not read the upload request.", "error")
            return

        if not self.verify_multipart_csrf(form):
            self.reject_csrf("/upload")
            return

        allowed, retry_after = self.apply_rate_limits([
            ("upload_ip", f"ip:{self.client_ip()}"),
            ("upload_user", f"user:{int(user['id'])}"),
        ])
        if not allowed:
            self.reject_rate_limit("/upload", retry_after)
            return

        image_field = form.get("image")
        if not image_field or not image_field.get("filename"):
            self.redirect("/upload", "Please select an image to upload.", "error")
            return

        original_name = clean_filename(str(image_field.get("filename", "")))
        extension = get_extension(original_name)
        if not extension:
            self.redirect("/upload", "Only JPG, JPEG, PNG, GIF, and WEBP images are allowed.", "error")
            return

        image_data = image_field.get("value", b"")
        if not isinstance(image_data, bytes) or not image_data:
            self.redirect("/upload", "The selected image is empty.", "error")
            return

        if len(image_data) > MAX_UPLOAD_BYTES:
            self.redirect("/upload", f"Image is too large. Maximum file size is {MAX_UPLOAD_MB_LABEL} MB.", "error")
            return

        declared_content_type = str(image_field.get("content_type", "")).lower().strip()
        valid_image, image_error, sanitized_image_data, sanitized_extension = sanitize_uploaded_image(
            image_data,
            extension,
            declared_content_type,
        )
        if not valid_image:
            self.redirect("/upload", image_error, "error")
            return

        subject_name = form_value(form, "subject_name", MAX_SUBJECT_CHARS)
        fictional_fate = form_value(form, "fictional_fate", MAX_FATE_CHARS)
        story_reason = form_value(form, "story_reason", MAX_REASON_CHARS)
        identity_mode = valid_identity_mode(form_value(form, "identity_mode", 20))
        try:
            community_id = int(form_value(form, "community_id", 12))
        except ValueError:
            community_id = 0
        community = fetch_community_by_id(community_id) if community_id > 0 else None

        if not community:
            self.redirect("/upload", "Please choose a valid community.", "error")
            return

        if not fictional_fate:
            fictional_fate = "The story closes through natural, non-violent causes."

        if not subject_name or not story_reason:
            self.redirect("/upload", "Please complete the required notebook questions.", "error")
            return

        public_author_name, is_anonymous = public_identity_for(int(user["id"]), str(user["username"]), community_id, identity_mode)

        stored_filename = f"{uuid.uuid4().hex}.{sanitized_extension}"
        with open(UPLOAD_DIR / stored_filename, "wb") as output:
            output.write(sanitized_image_data)

        insert_post(
            stored_filename,
            int(user["id"]),
            community_id,
            subject_name,
            fictional_fate,
            story_reason,
            identity_mode,
            public_author_name,
            is_anonymous,
        )
        self.redirect(f"/c/{community['slug']}", "Notebook entry created successfully with your selected public identity.", "success")

    def handle_create_community(self) -> None:
        user = self.require_user()
        if not user:
            return
        form = self.read_urlencoded_form(max_bytes=8192)
        if not self.verify_urlencoded_csrf(form):
            self.reject_csrf("/communities/new")
            return

        allowed, retry_after = self.apply_rate_limits([
            ("community_ip", f"ip:{self.client_ip()}"),
            ("community_user", f"user:{int(user['id'])}"),
        ])
        if not allowed:
            self.reject_rate_limit("/communities/new", retry_after)
            return

        name = text_form_value(form, "name", MAX_COMMUNITY_NAME_CHARS)
        slug = text_form_value(form, "slug", MAX_COMMUNITY_SLUG_CHARS)
        description = text_form_value(form, "description", MAX_COMMUNITY_DESC_CHARS)
        rules = text_form_value(form, "rules", MAX_COMMUNITY_RULES_CHARS)
        ok, result = create_community(name, slug, description, rules, int(user["id"]))
        if not ok:
            self.redirect("/communities/new", result, "error")
            return
        self.redirect(f"/c/{result}", "Community created successfully.", "success")


    def cookie_flags(self) -> str:
        secure = "; Secure" if COOKIE_SECURE else ""
        return f"HttpOnly; SameSite=Lax{secure}"

    def session_cookie(self, session_id: str) -> str:
        return f"{SESSION_COOKIE}={session_id}; Path=/; Max-Age={SESSION_DAYS * 24 * 60 * 60}; {self.cookie_flags()}"

    def clear_session_cookie(self) -> str:
        return f"{SESSION_COOKIE}=; Path=/; Max-Age=0; {self.cookie_flags()}"

    def send_json(self, payload: dict[str, object], status: HTTPStatus = HTTPStatus.OK) -> None:
        data = json.dumps(payload, sort_keys=True).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def send_healthz(self) -> None:
        checks: dict[str, object] = {
            "app": "ok",
            "database": "unknown",
            "schema": "unknown",
            "schema_version": 0,
            "uploads_writable": False,
        }
        status = HTTPStatus.OK
        try:
            with db_connect() as conn:
                conn.execute("SELECT 1").fetchone()
                missing_tables = missing_required_schema_tables(conn)
                schema_version = current_schema_version(conn)
            checks["database"] = "ok"
            checks["schema_version"] = schema_version
            if missing_tables:
                checks["schema"] = "missing required tables"
                status = HTTPStatus.SERVICE_UNAVAILABLE
            elif schema_version < SCHEMA_VERSION:
                checks["schema"] = "stale schema version"
                status = HTTPStatus.SERVICE_UNAVAILABLE
            else:
                checks["schema"] = "ok"
        except Exception:
            checks["database"] = "error"
            checks["schema"] = "error"
            status = HTTPStatus.SERVICE_UNAVAILABLE

        probe_path = UPLOAD_DIR / f".healthz-{secrets.token_hex(8)}.tmp"
        try:
            UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
            probe_path.write_text("ok", encoding="utf-8")
            probe_path.unlink(missing_ok=True)
            checks["uploads_writable"] = True
        except Exception:
            checks["uploads_writable"] = False
            status = HTTPStatus.SERVICE_UNAVAILABLE
            try:
                probe_path.unlink(missing_ok=True)
            except Exception:
                pass

        self.send_json({"status": "ok" if status == HTTPStatus.OK else "error", "checks": checks}, status)

    def send_html(self, content: bytes, status: HTTPStatus = HTTPStatus.OK, extra_headers: Optional[dict[str, str]] = None) -> None:
        csrf_token = self.csrf_token()
        content = content.replace(CSRF_TOKEN_PLACEHOLDER.encode("utf-8"), html.escape(csrf_token).encode("utf-8"))
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        if extra_headers:
            for key, value in extra_headers.items():
                self.send_header(key, value)
        self.send_header("Set-Cookie", self.csrf_cookie(csrf_token))
        self.end_headers()
        self.wfile.write(content)

    def end_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' data:; style-src 'self'; "
            "script-src 'none'; object-src 'none'; base-uri 'none'; "
            "form-action 'self'; frame-ancestors 'none'",
        )
        if COOKIE_SECURE:
            self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        super().end_headers()

    def send_file(self, file_path: Path, root: Path, cache_seconds: int) -> None:
        try:
            resolved = file_path.resolve()
            root_resolved = root.resolve()
            if not is_path_under(resolved, root_resolved):
                self.send_error(HTTPStatus.FORBIDDEN, "Forbidden")
                return
            if not resolved.exists() or not resolved.is_file():
                self.send_error(HTTPStatus.NOT_FOUND, "File not found")
                return

            content_type = mimetypes.guess_type(str(resolved))[0] or "application/octet-stream"
            data = resolved.read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", f"public, max-age={cache_seconds}")
            self.end_headers()
            self.wfile.write(data)
        except OSError:
            self.send_error(HTTPStatus.INTERNAL_SERVER_ERROR, "Could not serve file")

    def redirect(
        self,
        path: str,
        message: str,
        message_type: str,
        fragment: str = "",
        extra_headers: Optional[dict[str, str]] = None,
    ) -> None:
        separator = "&" if "?" in path else "?"
        location = f"{path}{separator}message={quote(message)}&type={quote(message_type)}"
        if fragment:
            location = f"{location}#{quote(fragment)}"
        self.send_response(HTTPStatus.SEE_OTHER)
        self.send_header("Location", location)
        if extra_headers:
            for key, value in extra_headers.items():
                self.send_header(key, value)
        self.end_headers()

    def log_message(self, fmt: str, *args) -> None:
        try:
            message = fmt % args
        except TypeError:
            message = fmt
        print(f"{self.client_ip()} - {message}")


def main() -> None:
    require_public_deployment_config()
    init_db()
    server = ThreadingHTTPServer((HOST, PORT), ImageGramHandler)
    print("Starting ImageGram V3 - User Accounts + OTP...")
    print(f"ImageGram V3 running at http://{HOST}:{PORT}")
    print(f"Environment: {APP_ENV}")
    print(f"Administrator usernames configured: {len(ADMIN_USERNAMES_NORMALIZED)}")
    print(f"Trusted proxy headers: {'enabled' if TRUST_PROXY_HEADERS else 'disabled'}")
    if smtp_configured() and OTP_DELIVERY_MODE != "log":
        print("OTP delivery: SMTP email configured.")
    else:
        print("OTP delivery: local development log mode. Codes are printed only in this terminal.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping ImageGram V3...")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
