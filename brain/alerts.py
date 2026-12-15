"""Алерты в Telegram. Работают, только если заданы TELEGRAM_BOT_TOKEN и TELEGRAM_CHAT_ID."""
import time

import httpx

from config import TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID

_last: dict[str, float] = {}
COOLDOWN = {"breach": 120, "payload": 30, "spike": 900, "new-ttp": 60, "new-origin": 600, "brief": 0}


def enabled() -> bool:
    return bool(TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID)


async def send(kind: str, text: str) -> None:
    if not enabled():
        return
    now = time.time()
    if now - _last.get(kind, 0) < COOLDOWN.get(kind, 60):
        return
    _last[kind] = now
    try:
        async with httpx.AsyncClient(timeout=10) as c:
            await c.post(f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage",
                         json={"chat_id": TELEGRAM_CHAT_ID, "text": text[:3900], "disable_web_page_preview": True})
    except Exception as e:  # noqa: BLE001
        print(f"[telegram] {e}", flush=True)
