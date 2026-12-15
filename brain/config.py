"""Все настройки — из переменных окружения (они приходят из /opt/sentinel/.env)."""
import os
import secrets
from pathlib import Path

COWRIE_DIR = Path(os.getenv("COWRIE_DIR", "/cowrie"))          # том cowrie: .../var
LOG_DIR = COWRIE_DIR / "log" / "cowrie"
DOWNLOADS_DIR = COWRIE_DIR / "lib" / "cowrie" / "downloads"
DECOY_LOG = Path(os.getenv("DECOY_LOG", "/decoy/decoy.json"))
STATE_DIR = Path(os.getenv("STATE_DIR", "/state"))
WEB_DIR = Path(os.getenv("WEB_DIR", "/web"))
STATE_DIR.mkdir(parents=True, exist_ok=True)

PASSPHRASE = os.getenv("SENTINEL_PASSPHRASE", "")
SECRET = os.getenv("SENTINEL_SECRET") or secrets.token_hex(32)

SENSOR = {
    "name": os.getenv("SENSOR_NAME", "LON-1"),
    "lat": float(os.getenv("SENSOR_LAT", "51.5072")),
    "lng": float(os.getenv("SENSOR_LNG", "-0.1276")),
}

# Необязательные ключи — фичи включаются, только если ключ задан
ANTHROPIC_API_KEY = os.getenv("ANTHROPIC_API_KEY", "").strip()
ANTHROPIC_MODEL = os.getenv("ANTHROPIC_MODEL", "claude-haiku-5-5").strip()
AI_MAX_PER_HOUR = int(os.getenv("AI_MAX_PER_HOUR", "30"))
ABUSEIPDB_KEY = os.getenv("ABUSEIPDB_KEY", "").strip()
VT_KEY = os.getenv("VT_KEY", "").strip()
ABUSECH_KEY = os.getenv("ABUSECH_KEY", "").strip()
TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "").strip()

MAX_SESSIONS = 6000          # сколько сессий держим в памяти


def features() -> dict:
    return {
        "ai": bool(ANTHROPIC_API_KEY),
        "abuseipdb": bool(ABUSEIPDB_KEY),
        "virustotal": bool(VT_KEY),
        "malwarebazaar": bool(ABUSECH_KEY),
        "telegram": bool(TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID),
    }
