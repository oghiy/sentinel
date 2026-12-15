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

# Необязательные ключи. Берутся из настроек в интерфейсе (SQLite) или из .env.
SETTABLE = ["ANTHROPIC_API_KEY", "TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID", "VT_KEY", "ABUSECH_KEY", "ABUSEIPDB_KEY",
            "ANTHROPIC_MODEL", "AI_MAX_PER_HOUR"]
SECRET_KEYS = {"ANTHROPIC_API_KEY", "ABUSEIPDB_KEY", "VT_KEY", "ABUSECH_KEY", "TELEGRAM_BOT_TOKEN"}
DEFAULTS = {"ANTHROPIC_MODEL": "claude-haiku-5-5", "AI_MAX_PER_HOUR": "30"}
_ENV = {k: os.getenv(k, "").strip() for k in SETTABLE}


def key(name: str) -> str:
    import store  # поздний импорт: store сам зависит от config
    return (store.get("settings", name) or "").strip() or _ENV.get(name, "") or DEFAULTS.get(name, "")


MAX_SESSIONS = 6000          # сколько сессий держим в памяти


def features() -> dict:
    return {
        "ai": bool(key("ANTHROPIC_API_KEY")),
        "abuseipdb": bool(key("ABUSEIPDB_KEY")),
        "virustotal": bool(key("VT_KEY")),
        "malwarebazaar": bool(key("ABUSECH_KEY")),
        "telegram": bool(key("TELEGRAM_BOT_TOKEN") and key("TELEGRAM_CHAT_ID")),
    }
