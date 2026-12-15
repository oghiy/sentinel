"""Алерты в Telegram. Работают, только если заданы TELEGRAM_BOT_TOKEN и TELEGRAM_CHAT_ID."""
import time

import httpx

from config import key

_last: dict[str, float] = {}
COOLDOWN = {"breach": 120, "payload": 30, "spike": 900, "new-ttp": 60, "new-origin": 600, "brief": 0}


def enabled() -> bool:
    return bool(key("TELEGRAM_BOT_TOKEN") and key("TELEGRAM_CHAT_ID"))


async def send(kind: str, text: str, force: bool = False) -> bool:
    if not enabled():
        return False
    now = time.time()
    if not force and now - _last.get(kind, 0) < COOLDOWN.get(kind, 60):
        return False
    _last[kind] = now
    try:
        async with httpx.AsyncClient(timeout=10) as c:
            r = await c.post(f"https://api.telegram.org/bot{key('TELEGRAM_BOT_TOKEN')}/sendMessage",
                             json={"chat_id": key("TELEGRAM_CHAT_ID"), "text": text[:3900], "disable_web_page_preview": True})
            return r.status_code == 200
    except Exception as e:  # noqa: BLE001
        print(f"[telegram] {e}", flush=True)
        return False


async def find_chats() -> list[dict]:
    """Чаты, которые недавно писали боту — чтобы не искать chat_id руками."""
    token = key("TELEGRAM_BOT_TOKEN")
    if not token:
        return []
    try:
        async with httpx.AsyncClient(timeout=10) as c:
            r = await c.get(f"https://api.telegram.org/bot{token}/getUpdates")
        chats = {}
        for u in r.json().get("result", []):
            ch = (u.get("message") or u.get("channel_post") or {}).get("chat") or {}
            if ch.get("id"):
                chats[ch["id"]] = {"id": ch["id"], "name": ch.get("title") or ch.get("username") or ch.get("first_name") or ""}
        return list(chats.values())
    except Exception:  # noqa: BLE001
        return []
