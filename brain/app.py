"""
SENTINEL brain — читает логи ловушек, строит сессии, кампании и аномалии,
подключает разведку, лабораторию малвари и ИИ-аналитика, стримит всё в интерфейс.
"""
import asyncio
import datetime as dt
import hmac
import ipaddress
import json
import re
import time

from fastapi import Depends, FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse
from itsdangerous import BadSignature, URLSafeTimedSerializer

import alerts
import analyst
import intel
import lab
import store
from config import DECOY_LOG, DEFAULTS, LOG_DIR, PASSPHRASE, SECRET, SECRET_KEYS, SETTABLE, WEB_DIR, _ENV, features, key
from core import Core, parse_ttylog, tty_path

COOKIE, SESSION_TTL = "sentinel_sid", 7 * 86400
signer = URLSafeTimedSerializer(SECRET, salt="sentinel-session")
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
C = Core()
clients: set[WebSocket] = set()
_bg: set = set()


def bg(coro) -> None:
    t = asyncio.create_task(coro)
    _bg.add(t)
    t.add_done_callback(_bg.discard)


async def broadcast(msg: dict) -> None:
    for ws in list(clients):
        try:
            await ws.send_json(msg)
        except Exception:  # noqa: BLE001
            clients.discard(ws)


# ── Обработка событий ────────────────────────────────────────────────────────
async def handle(e: dict) -> None:
    ev, anomalies = C.ingest(e)
    if e.get("eventid") == "cowrie.session.closed" and e.get("session"):
        anomalies += C.on_session_closed(e["session"])
        if C.live:
            bg(after_session(e["session"]))
    if not C.live:
        return
    if ev:
        await broadcast({"type": "event", "event": ev})
        if ev["kind"] == "download" and ev.get("sha"):
            bg(lab_and_notify(ev["sha"], ev["ip"]))
    for a in anomalies:
        await broadcast({"type": "anomaly", "anomaly": a})
        if a["kind"] != "payload":                     # про малварь пишем после разбора
            bg(alerts.send(a["kind"], f"⚠ SENTINEL · {a['kind'].upper()}\n{a['text']}" + (f"\nIP: {a['ip']}" if a.get("ip") else "")))


async def after_session(sid: str) -> None:
    s = C.sessions.get(sid)
    if not s or not s["commands"]:
        return
    if s["ok"] and s["score"] >= 3:
        g = f'{s["city"]}, {s["country"]}'.strip(", ")
        cmds = "\n".join("$ " + c[:120] for c in s["commands"][:6])
        bg(alerts.send("breach", f"🚨 BREACH · {s['ip']} ({g})\nTags: {', '.join(s['tags']) or '—'}\n{cmds}"))
    if analyst.enabled() and s["score"] >= 2:
        res = await analyst.analyze_session(s)
        if res:
            await broadcast({"type": "ai", "sid": sid, "ai": res})


async def lab_and_notify(sha: str, ip: str) -> None:
    await asyncio.sleep(3)                           # даём Cowrie дописать файл
    res = await lab.analyze(sha)
    await broadcast({"type": "payload", "payload": payload_view(sha)})
    st = res.get("static", {})
    await alerts.send("payload", f"☣ PAYLOAD from {ip}\n{st.get('type', '?')} {st.get('arch') or ''}\n"
                                 f"Verdict: {res.get('verdict') or 'unknown'}\nsha256: {sha}")


def payload_view(sha: str) -> dict:
    p = dict(C.payloads.get(sha) or {"sha": sha})
    p["analysis"] = store.get("payload", sha)
    return p


# ── Чтение логов (история, потом хвост в реальном времени) ──────────────────
class Tail:
    def __init__(self, path, history_glob=None):
        self.path, self.history_glob = path, history_glob
        self.f, self.ino = None, None

    def history(self):
        if not self.history_glob:
            return []
        return sorted(self.path.parent.glob(self.history_glob))

    def read_new(self) -> list[bytes]:
        try:
            st = self.path.stat()
        except FileNotFoundError:
            return []
        if self.f is None or st.st_ino != self.ino:
            if self.f:
                self.f.close()
            self.f, self.ino = open(self.path, "rb"), st.st_ino
        elif st.st_size < self.f.tell():
            self.f.seek(0)
        lines = []
        while len(lines) < 2000:
            pos = self.f.tell()
            line = self.f.readline()
            if not line:
                break
            if not line.endswith(b"\n"):
                self.f.seek(pos)
                break
            lines.append(line)
        return lines


def parse(line: bytes):
    try:
        return json.loads(line)
    except Exception:  # noqa: BLE001
        return None


async def tail_loop() -> None:
    await asyncio.to_thread(intel.load_dbs)
    tails = [Tail(LOG_DIR / "cowrie.json", "cowrie.json.*"), Tail(DECOY_LOG, DECOY_LOG.name + ".*")]
    for t in tails:                                  # история (ротированные файлы)
        for p in t.history():
            try:
                with open(p, "rb") as f:
                    for line in f:
                        if (e := parse(line)):
                            await handle(e)
            except OSError:
                pass
    for t in tails:                                  # текущие файлы до конца
        while (lines := t.read_new()):
            for line in lines:
                if (e := parse(line)):
                    await handle(e)
    C.live = True
    print(f"[core] history loaded: {len(C.sessions)} sessions, {len(C.ips)} hosts", flush=True)
    last_geo_refresh = time.time()
    while True:
        got = False
        for t in tails:
            try:
                for line in t.read_new():
                    got = True
                    if (e := parse(line)):
                        await handle(e)
            except Exception as ex:  # noqa: BLE001
                print(f"[tail] {ex}", flush=True)
        if time.time() - last_geo_refresh > 86400:
            last_geo_refresh = time.time()
            await asyncio.to_thread(intel.load_dbs)
        if not got:
            await asyncio.sleep(0.5)


async def stats_loop() -> None:
    while True:
        await asyncio.sleep(3)
        if clients:
            await broadcast({"type": "stats", "stats": C.snapshot()})


async def brief_loop() -> None:
    await asyncio.sleep(120)
    while True:
        last = store.last_brief()
        hour = dt.datetime.now(dt.timezone.utc).hour
        if analyst.enabled() and C.live and (not last or (time.time() - last["ts"] > 20 * 3600 and hour == 8)
                                             or time.time() - last["ts"] > 26 * 3600):
            await make_brief()
        await asyncio.sleep(600)


async def make_brief() -> str | None:
    payloads = [{"verdict": (payload_view(s)["analysis"] or {}).get("verdict"), "hosts": len(p["ips"]), "url": p["url"]}
                for s, p in list(C.payloads.items())[-10:]]
    text = await analyst.daily_brief(C.snapshot(), C.campaigns(), list(C.anomalies), payloads)
    if text:
        await broadcast({"type": "brief", "brief": store.last_brief()})
        await alerts.send("brief", "🛰 SENTINEL DAILY BRIEF\n\n" + text)
    return text


@app.on_event("startup")
async def _startup() -> None:
    bg(tail_loop())
    bg(stats_loop())
    bg(brief_loop())
    if not PASSPHRASE:
        print("[auth] SENTINEL_PASSPHRASE не задан — вход закрыт", flush=True)
    print(f"[features] {features()}", flush=True)


# ── Доступ ───────────────────────────────────────────────────────────────────
_fails: dict[str, list] = {}


def authed(token: str | None) -> bool:
    if not token:
        return False
    try:
        signer.loads(token, max_age=SESSION_TTL)
        return True
    except BadSignature:
        return False


def require(req: Request) -> None:
    if not authed(req.cookies.get(COOKIE)):
        raise HTTPException(401)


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
        _fails.setdefault(ip, [0, time.time()])[0] += 1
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
    return {"ok": authed(req.cookies.get(COOKIE))}


# ── Данные ───────────────────────────────────────────────────────────────────
SID_RE = re.compile(r"^[0-9a-f]{6,40}$")
SHA_RE = re.compile(r"^[0-9a-f]{64}$")


def valid_ip(ip: str) -> str:
    try:
        return str(ipaddress.ip_address(ip))
    except ValueError:
        raise HTTPException(400, "bad ip") from None


def get_session(sid: str) -> dict:
    if not SID_RE.match(sid) or sid not in C.sessions:
        raise HTTPException(404)
    return C.sessions[sid]


@app.get("/api/config", dependencies=[Depends(require)])
async def config():
    return {"features": features()}


@app.get("/api/stats", dependencies=[Depends(require)])
async def stats():
    return C.snapshot()


@app.get("/api/ip/{ip}", dependencies=[Depends(require)])
async def dossier(ip: str):
    ip = valid_ip(ip)
    g = intel.geo(ip)
    sids = C.ip_sessions.get(ip, [])
    sessions = [C.session_brief(C.sessions[s]) for s in reversed(sids) if s in C.sessions][:30]
    creds, cmds = {}, {}
    for s in sids:
        if s in C.sessions:
            for u, p, _ok in C.sessions[s]["logins"]:
                creds[f"{u}:{p}"] = creds.get(f"{u}:{p}", 0) + 1
            for c in C.sessions[s]["commands"]:
                cmds[c[:120]] = cmds.get(c[:120], 0) + 1
    try:
        ext = await asyncio.wait_for(intel.enrich(ip), timeout=9)
    except asyncio.TimeoutError:
        ext = None
    return {
        "ip": ip, "geo": g, "host_type": intel.host_type(g.get("org", "")),
        "first_seen": C.ip_first.get(ip), "last_seen": C.ip_last.get(ip), "hits": C.ip_hits.get(ip, 0),
        "sessions": sessions, "creds": sorted(creds.items(), key=lambda x: -x[1])[:12],
        "commands": sorted(cmds.items(), key=lambda x: -x[1])[:12],
        "web": list(C.ip_web.get(ip, []))[-15:], "intel": ext,
        "payloads": [p["sha"] for p in C.payloads.values() if ip in p["ips"]][:10],
        "max_score": max([s["score"] for s in sessions] or [0]),
    }


@app.get("/api/sessions", dependencies=[Depends(require)])
async def sessions(filter: str = "interesting", limit: int = 60):
    items = list(reversed(C.sessions.values()))
    if filter == "interesting":
        items = [s for s in items if s["commands"] or s["downloads"]]
    return [C.session_brief(s) | {"ai": store.get("ai", s.get("fp") or s["id"])} for s in items[:min(limit, 200)]]


@app.get("/api/session/{sid}", dependencies=[Depends(require)])
async def session(sid: str):
    s = get_session(sid)
    return s | {"ai": store.get("ai", s.get("fp") or s["id"]), "geo": intel.geo(s["ip"])}


@app.get("/api/session/{sid}/replay", dependencies=[Depends(require)])
async def replay(sid: str):
    s = get_session(sid)
    if s["ttylog"] and (p := tty_path(s["ttylog"])):
        frames = await asyncio.to_thread(parse_ttylog, p)
        if frames:
            return {"mode": "tty", "frames": frames}
    # запасной вариант: восстанавливаем из введённых команд
    frames, t = [], 0.0
    host = "root@srv-db-prod-01:~# "
    frames.append([t, host])
    for c in s["commands"]:
        for ch in c:
            t += 0.045
            frames.append([round(t, 3), ch])
        t += 0.25
        frames.append([round(t, 3), "\r\n" + host])
        t += 0.6
    return {"mode": "commands", "frames": frames}


@app.post("/api/session/{sid}/analyze", dependencies=[Depends(require)])
async def analyze(sid: str):
    s = get_session(sid)
    if not analyst.enabled():
        raise HTTPException(400, "AI is off: add your Claude API key in SETTINGS")
    ip_intel = store.get("intel", s["ip"])
    pays = [(store.get("payload", d["sha"]) or {}).get("static") for d in s["downloads"] if d.get("sha")]
    res = await analyst.analyze_session(s, ip_intel, pays)
    if not res:
        raise HTTPException(503, "AI unavailable or hourly budget used up")
    return res


@app.get("/api/campaigns", dependencies=[Depends(require)])
async def campaigns():
    out = C.campaigns()[:40]
    for c in out:
        s = C.sessions.get(c["sample"])
        c["ai"] = store.get("ai", s.get("fp")) if s else None
        c["sample_commands"] = s["commands"][:8] if s else []
    return out


@app.get("/api/payloads", dependencies=[Depends(require)])
async def payloads():
    out = []
    for sha in reversed(list(C.payloads)):
        v = payload_view(sha)
        if v["analysis"] is None and SHA_RE.match(sha):
            bg(lab.analyze(sha))
        out.append(v)
    return out[:60]


@app.get("/api/payload/{sha}", dependencies=[Depends(require)])
async def payload(sha: str):
    if not SHA_RE.match(sha):
        raise HTTPException(400)
    await lab.analyze(sha)
    return payload_view(sha)


@app.get("/api/intel", dependencies=[Depends(require)])
async def intel_feed():
    return {"brief": store.last_brief(), "anomalies": list(C.anomalies)[::-1], "features": features()}


_last_manual_brief = [0.0]


@app.post("/api/brief", dependencies=[Depends(require)])
async def brief_now():
    if not analyst.enabled():
        raise HTTPException(400, "AI is off: add your Claude API key in SETTINGS")
    if time.time() - _last_manual_brief[0] < 300:
        raise HTTPException(429, "Wait a few minutes between briefs")
    _last_manual_brief[0] = time.time()
    text = await make_brief()
    if not text:
        raise HTTPException(503, "AI unavailable")
    return store.last_brief()


# ── Настройки из интерфейса ──────────────────────────────────────────────────
def _mask(name: str, v: str) -> str:
    if not v:
        return ""
    return ("•••• " + v[-4:]) if name in SECRET_KEYS else v


@app.get("/api/settings", dependencies=[Depends(require)])
async def get_settings():
    out = []
    for n in SETTABLE:
        ui = (store.get("settings", n) or "").strip()
        src = "ui" if ui else "env" if _ENV.get(n) else "default" if n in DEFAULTS else ""
        out.append({"name": n, "set": bool(key(n)), "source": src, "value": _mask(n, key(n))})
    return {"settings": out, "features": features()}


@app.post("/api/settings", dependencies=[Depends(require)])
async def set_settings(req: Request):
    body = await req.json()
    for n, v in (body or {}).items():
        if n not in SETTABLE:
            raise HTTPException(400, f"unknown setting {n}")
        v = str(v or "").strip()
        if len(v) > 400 or any(c in v for c in "\n\r"):
            raise HTTPException(400, f"bad value for {n}")
        if n == "AI_MAX_PER_HOUR" and v and not v.isdigit():
            raise HTTPException(400, "AI_MAX_PER_HOUR must be a number")
        store.put("settings", n, v)
    await broadcast({"type": "features", "features": features()})
    return await get_settings()


@app.get("/api/settings/telegram-chats", dependencies=[Depends(require)])
async def telegram_chats():
    return await alerts.find_chats()


@app.post("/api/settings/test-telegram", dependencies=[Depends(require)])
async def test_telegram():
    ok = await alerts.send("test", "✅ SENTINEL is connected. Alerts will arrive here.", force=True)
    if not ok:
        raise HTTPException(400, "Telegram did not accept the message: check the token and chat id")
    return {"ok": True}


@app.websocket("/ws")
async def ws_endpoint(ws: WebSocket):
    if not authed(ws.cookies.get(COOKIE)):
        await ws.close(code=4401)
        return
    await ws.accept()
    clients.add(ws)
    try:
        await ws.send_json({"type": "snapshot", "stats": C.snapshot(), "recent": list(C.recent)[-60:],
                            "anomalies": list(C.anomalies)[-20:], "features": features()})
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        pass
    finally:
        clients.discard(ws)


@app.get("/")
async def index():
    return FileResponse(WEB_DIR / "index.html", headers={"Cache-Control": "no-cache"})
