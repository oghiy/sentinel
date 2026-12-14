"""
SENTINEL brain — читает логи Cowrie, определяет геолокацию атакующих,
считает статистику и стримит события в интерфейс по WebSocket.
"""
import asyncio
import datetime as dt
import gzip
import hmac
import json
import os
import secrets
import shutil
import time
import urllib.request
from collections import Counter, deque
from pathlib import Path

import maxminddb
from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse
from itsdangerous import BadSignature, URLSafeTimedSerializer

# ── Настройки ────────────────────────────────────────────────────────────────
LOG_DIR = Path(os.getenv("COWRIE_LOG_DIR", "/cowrie/log/cowrie"))
STATE_DIR = Path(os.getenv("STATE_DIR", "/state"))
WEB_DIR = Path(os.getenv("WEB_DIR", "/web"))
PASSPHRASE = os.getenv("SENTINEL_PASSPHRASE", "")
SECRET = os.getenv("SENTINEL_SECRET") or secrets.token_hex(32)
SENSOR = {
    "name": os.getenv("SENSOR_NAME", "LON-1"),
    "lat": float(os.getenv("SENSOR_LAT", "51.5072")),
    "lng": float(os.getenv("SENSOR_LNG", "-0.1276")),
}
COOKIE = "sentinel_sid"
SESSION_TTL = 7 * 86400
GEO_DB = STATE_DIR / "dbip-city-lite.mmdb"

STATE_DIR.mkdir(parents=True, exist_ok=True)
signer = URLSafeTimedSerializer(SECRET, salt="sentinel-session")
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


# ── GeoIP (DB-IP Lite, бесплатно, без ключа) ─────────────────────────────────
_reader = None
_geo_cache: dict[str, dict] = {}


def ensure_geo_db() -> None:
    if GEO_DB.exists() and time.time() - GEO_DB.stat().st_mtime < 35 * 86400:
        return
    first = dt.date.today().replace(day=1)
    prev = (first - dt.timedelta(days=1)).replace(day=1)
    for month in (first, prev):
        url = f"https://download.db-ip.com/free/dbip-city-lite-{month:%Y-%m}.mmdb.gz"
        tmp = GEO_DB.with_suffix(".tmp")
        try:
            print(f"[geo] downloading {url}", flush=True)
            with urllib.request.urlopen(url, timeout=300) as r, gzip.GzipFile(fileobj=r) as gz, open(tmp, "wb") as f:
                shutil.copyfileobj(gz, f, 1 << 20)
            tmp.replace(GEO_DB)
            print("[geo] ok", flush=True)
            return
        except Exception as e:  # noqa: BLE001
            print(f"[geo] failed: {e}", flush=True)
            tmp.unlink(missing_ok=True)


def open_geo() -> None:
    global _reader
    if GEO_DB.exists():
        try:
            _reader = maxminddb.open_database(str(GEO_DB), maxminddb.MODE_MMAP)
        except Exception as e:  # noqa: BLE001
            print(f"[geo] open failed: {e}", flush=True)


def geo(ip: str) -> dict:
    if ip in _geo_cache:
        return _geo_cache[ip]
    g = {"cc": "", "country": "Unknown", "city": "", "lat": None, "lng": None}
    if _reader is not None:
        try:
            r = _reader.get(ip) or {}
            c = r.get("country") or {}
            g["cc"] = c.get("iso_code", "")
            g["country"] = (c.get("names") or {}).get("en", "Unknown")
            g["city"] = ((r.get("city") or {}).get("names") or {}).get("en", "")
            loc = r.get("location") or {}
            g["lat"], g["lng"] = loc.get("latitude"), loc.get("longitude")
        except Exception:  # noqa: BLE001
            pass
        _geo_cache[ip] = g
    return g


# ── Состояние и статистика ───────────────────────────────────────────────────
KINDS = {
    "cowrie.session.connect": "connect",
    "cowrie.login.failed": "login_failed",
    "cowrie.login.success": "login_success",
    "cowrie.command.input": "command",
    "cowrie.session.file_download": "download",
}


class State:
    def __init__(self) -> None:
        self.counts: Counter = Counter()
        self.ips: set[str] = set()
        self.countries: Counter = Counter()
        self.cc_of: dict[str, str] = {}
        self.creds: Counter = Counter()
        self.commands: Counter = Counter()
        self.ip_hits: Counter = Counter()
        self.origins: dict[str, dict] = {}       # ip -> точка на карте
        self.recent: deque = deque(maxlen=150)
        self.live_times: deque = deque()          # время live-подключений для rate

    def ingest(self, e: dict, live: bool) -> dict | None:
        kind = KINDS.get(e.get("eventid", ""))
        ip = e.get("src_ip")
        if not kind or not ip:
            return None
        g = geo(ip)
        ev = {
            "t": e.get("timestamp", ""), "kind": kind, "ip": ip, "proto": e.get("protocol", ""),
            "cc": g["cc"], "country": g["country"], "city": g["city"], "lat": g["lat"], "lng": g["lng"],
        }
        self.counts[kind] += 1
        if kind == "connect":
            self.ips.add(ip)
            self.ip_hits[ip] += 1
            self.countries[g["country"]] += 1
            self.cc_of[g["country"]] = g["cc"]
            if g["lat"] is not None:
                self.origins[ip] = {"ip": ip, "lat": g["lat"], "lng": g["lng"], "cc": g["cc"], "n": self.ip_hits[ip]}
            if live:
                self.live_times.append(time.time())
        elif kind in ("login_failed", "login_success"):
            ev["user"], ev["pass"] = str(e.get("username", ""))[:64], str(e.get("password", ""))[:64]
            self.creds[f'{ev["user"]}:{ev["pass"]}'] += 1
        elif kind == "command":
            ev["cmd"] = str(e.get("input", ""))[:300]
            self.commands[ev["cmd"][:120]] += 1
        elif kind == "download":
            ev["url"], ev["sha"] = str(e.get("url") or "")[:300], str(e.get("shasum") or "")
        self.recent.append(ev)
        return ev

    def rate(self) -> int:
        cutoff = time.time() - 60
        while self.live_times and self.live_times[0] < cutoff:
            self.live_times.popleft()
        return len(self.live_times)

    def snapshot(self) -> dict:
        c = self.counts
        origins = sorted(self.origins.values(), key=lambda o: -o["n"])[:400]
        return {
            "sensor": SENSOR,
            "totals": {
                "connections": c["connect"], "unique_ips": len(self.ips),
                "logins": c["login_failed"] + c["login_success"], "breaches": c["login_success"],
                "commands": c["command"], "payloads": c["download"],
            },
            "rate": self.rate(),
            "countries": [[n, self.cc_of.get(n, ""), k] for n, k in self.countries.most_common(8)],
            "creds": self.creds.most_common(8),
            "commands": self.commands.most_common(8),
            "ips": [[ip, k, geo(ip)["cc"]] for ip, k in self.ip_hits.most_common(8)],
            "origins": origins,
        }


S = State()
clients: set[WebSocket] = set()


async def broadcast(msg: dict) -> None:
    for ws in list(clients):
        try:
            await ws.send_json(msg)
        except Exception:  # noqa: BLE001
            clients.discard(ws)


# ── Чтение логов Cowrie (история + хвост в реальном времени) ─────────────────
def parse(line: bytes) -> dict | None:
    try:
        return json.loads(line)
    except Exception:  # noqa: BLE001
        return None


async def tail_loop() -> None:
    await asyncio.to_thread(ensure_geo_db)
    open_geo()

    for p in sorted(LOG_DIR.glob("cowrie.json.*")):     # ротированные файлы — только история
        try:
            with open(p, "rb") as f:
                for line in f:
                    if (e := parse(line)):
                        S.ingest(e, live=False)
        except OSError:
            pass

    cur = LOG_DIR / "cowrie.json"
    f, ino, backfill = None, None, True
    while True:
        try:
            st = cur.stat()
            if f is None or st.st_ino != ino:
                if f:
                    f.close()
                f, ino = open(cur, "rb"), st.st_ino
            elif st.st_size < f.tell():
                f.seek(0)
            got = False
            while True:
                pos = f.tell()
                line = f.readline()
                if not line:
                    break
                if not line.endswith(b"\n"):     # строка ещё дописывается
                    f.seek(pos)
                    break
                got = True
                if (e := parse(line)) and (ev := S.ingest(e, live=not backfill)) and not backfill:
                    await broadcast({"type": "event", "event": ev})
            backfill = False
            if not got:
                await asyncio.sleep(0.5)
        except FileNotFoundError:
            backfill = False
            await asyncio.sleep(2)
        except Exception as ex:  # noqa: BLE001
            print(f"[tail] {ex}", flush=True)
            await asyncio.sleep(2)


async def stats_loop() -> None:
    while True:
        await asyncio.sleep(3)
        if clients:
            await broadcast({"type": "stats", "stats": S.snapshot()})


@app.on_event("startup")
async def _startup() -> None:
    asyncio.create_task(tail_loop())
    asyncio.create_task(stats_loop())
    if not PASSPHRASE:
        print("[auth] SENTINEL_PASSPHRASE не задан — вход закрыт", flush=True)


# ── Доступ ───────────────────────────────────────────────────────────────────
_fails: dict[str, list] = {}   # ip -> [кол-во, время первой ошибки]


def authed(token: str | None) -> bool:
    if not token:
        return False
    try:
        signer.loads(token, max_age=SESSION_TTL)
        return True
    except BadSignature:
        return False


@app.post("/api/login")
async def login(req: Request):
    ip = req.client.host if req.client else "?"
    rec = _fails.get(ip)
    if rec and time.time() - rec[1] > 900:
        _fails.pop(ip, None)
        rec = None
    if rec and rec[0] >= 8:
        raise HTTPException(429, "locked")
    try:
        body = await req.json()
    except Exception:  # noqa: BLE001
        body = {}
    given = str(body.get("passphrase", "")).strip()
    await asyncio.sleep(0.7)
    if not PASSPHRASE or not hmac.compare_digest(given.encode(), PASSPHRASE.encode()):
        r = _fails.setdefault(ip, [0, time.time()])
        r[0] += 1
        raise HTTPException(401, "denied")
    _fails.pop(ip, None)
    resp = JSONResponse({"ok": True})
    resp.set_cookie(COOKIE, signer.dumps("operator"), max_age=SESSION_TTL, httponly=True, samesite="strict")
    return resp


@app.post("/api/logout")
async def logout():
    resp = JSONResponse({"ok": True})
    resp.delete_cookie(COOKIE)
    return resp


@app.get("/api/me")
async def me(req: Request):
    return {"ok": authed(req.cookies.get(COOKIE)), "sensor": SENSOR["name"]}


@app.get("/api/stats")
async def stats(req: Request):
    if not authed(req.cookies.get(COOKIE)):
        raise HTTPException(401)
    return S.snapshot()


@app.websocket("/ws")
async def ws_endpoint(ws: WebSocket):
    if not authed(ws.cookies.get(COOKIE)):
        await ws.close(code=4401)
        return
    await ws.accept()
    clients.add(ws)
    try:
        await ws.send_json({"type": "snapshot", "stats": S.snapshot(), "recent": list(S.recent)[-60:]})
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        pass
    finally:
        clients.discard(ws)


@app.get("/")
async def index():
    return FileResponse(WEB_DIR / "index.html", headers={"Cache-Control": "no-cache"})
