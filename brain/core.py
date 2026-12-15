"""
Ядро: превращает сырые события ловушек в сессии, считает статистику,
группирует атакующих в кампании и ловит аномалии.
"""
import hashlib
import math
import re
import struct
import time
from collections import Counter, OrderedDict, deque

from config import COWRIE_DIR, MAX_SESSIONS, SENSOR
from intel import geo

# ── Классификатор поведения (эвристики по командам) ─────────────────────────
TTP_RULES = [
    ("miner",        r"xmrig|minerd|monero|stratum\+|c3pool|nanopool|cryptonight|\bxmr\b|kdevtmpfsi|kinsing"),
    ("loader",       r"(wget|curl|tftp|ftpget)\b.*(;|&&|\|).*(chmod|sh\b|bash\b|\./)"),
    ("download",     r"\b(wget|curl|tftp|ftpget)\b"),
    ("recon",        r"uname|/proc/cpuinfo|nproc|lscpu|free -m|cat /etc/(issue|os-release)|whoami|\bid\b|ifconfig|ip a|df -h|uptime"),
    ("persistence",  r"crontab|authorized_keys|\.bashrc|systemctl enable|/etc/rc\.local|/etc/init\.d"),
    ("credentials",  r"chpasswd|passwd|useradd|usermod"),
    ("anti-forensics", r"history -c|unset histfile|rm -rf /tmp/|rm -rf /var/log|> ?/var/log|shred"),
    ("competition",  r"pkill|killall|kill -9|chattr|lockr"),
    ("iot",          r"busybox|/bin/sh -c enable|\benable\b|\bsystem\b|\bshell\b|/dev/watchdog"),
    ("proxy",        r"3proxy|socks|microsocks|gost\b"),
    ("ssh-key",      r"ssh-rsa|ssh-ed25519"),
]
TTP_RE = [(t, re.compile(p, re.I)) for t, p in TTP_RULES]
SEVERITY = {"miner": 4, "loader": 4, "persistence": 4, "ssh-key": 4, "credentials": 3, "anti-forensics": 3,
            "competition": 3, "proxy": 3, "download": 3, "iot": 2, "recon": 1}


def classify(commands: list[str]) -> list[str]:
    text = "\n".join(commands)
    return [t for t, rx in TTP_RE if rx.search(text)]


def threat_score(s: dict) -> int:
    """0–5: насколько опасна сессия."""
    score = 0
    if s["logins"]:
        score = 1
    if s["ok"]:
        score = 2
    if s["tags"]:
        score = max(score, max(SEVERITY.get(t, 1) for t in s["tags"]))
    if s["downloads"]:
        score = max(score, 4)
    if s["downloads"] and ("loader" in s["tags"] or "miner" in s["tags"]):
        score = 5
    return score


# ── Отпечаток поведения для кластеризации ───────────────────────────────────
_NORM = [
    (re.compile(r"(https?|ftp|tftp)://\S+"), "<URL>"),
    (re.compile(r"\b\d{1,3}(\.\d{1,3}){3}(:\d+)?\b"), "<IP>"),
    (re.compile(r"\b[0-9a-f]{16,}\b", re.I), "<HEX>"),
    (re.compile(r"\b\d{3,}\b"), "<N>"),
    (re.compile(r"(?<=echo )['\"]?[A-Za-z0-9+/=]{20,}['\"]?"), "<B64>"),
    (re.compile(r"\s+"), " "),
]


def normalize(cmd: str) -> str:
    c = cmd.strip()
    for rx, rep in _NORM:
        c = rx.sub(rep, c)
    return c[:200]


def fingerprint(commands: list[str]) -> str | None:
    if not commands:
        return None
    return hashlib.sha1("\n".join(normalize(c) for c in commands).encode()).hexdigest()[:12]


def tokens(commands: list[str]) -> set[str]:
    return set(re.findall(r"[a-z_./<>-]{3,}", " ".join(normalize(c) for c in commands).lower()))


# ── TTY-лог Cowrie → кадры для replay ───────────────────────────────────────
_TTY_HDR = struct.Struct("<iLiiLL")   # op, tty, length, direction, sec, usec
OP_WRITE, TYPE_OUTPUT, TYPE_INTERACT = 3, 2, 3


def tty_path(rel: str):
    rel = (rel or "").lstrip("/")
    if rel.startswith("var/"):
        rel = rel[4:]
    p = (COWRIE_DIR / rel).resolve()
    return p if str(p).startswith(str(COWRIE_DIR.resolve())) and p.is_file() else None


def parse_ttylog(path, max_bytes=2_000_000) -> list[list]:
    """[[секунды_от_начала, текст], ...] — только то, что видел атакующий на экране."""
    frames, t0 = [], None
    data = path.read_bytes()[:max_bytes]
    i = 0
    while i + _TTY_HDR.size <= len(data):
        op, _tty, length, direction, sec, usec = _TTY_HDR.unpack_from(data, i)
        i += _TTY_HDR.size
        chunk = data[i:i + length]
        i += length
        if op != OP_WRITE or direction not in (TYPE_OUTPUT, TYPE_INTERACT) or length <= 0:
            continue
        t = sec + usec / 1e6
        t0 = t if t0 is None else t0
        frames.append([round(t - t0, 3), chunk.decode("utf-8", "replace")])
    return frames


# ── Состояние ────────────────────────────────────────────────────────────────
COWRIE_KINDS = {
    "cowrie.session.connect": "connect",
    "cowrie.login.failed": "login_failed",
    "cowrie.login.success": "login_success",
    "cowrie.command.input": "command",
    "cowrie.session.file_download": "download",
    "cowrie.session.file_upload": "download",
}
DECOY_KINDS = {"decoy.web": "web", "decoy.web.login": "web_login", "decoy.tcp": "scan"}


class Core:
    def __init__(self) -> None:
        self.counts: Counter = Counter()
        self.ips: set[str] = set()
        self.countries: Counter = Counter()
        self.cc_of: dict[str, str] = {}
        self.creds: Counter = Counter()
        self.commands: Counter = Counter()
        self.services: Counter = Counter()
        self.ip_hits: Counter = Counter()
        self.origins: dict[str, dict] = {}
        self.recent: deque = deque(maxlen=150)
        self.live_times: deque = deque()
        self.sessions: "OrderedDict[str, dict]" = OrderedDict()
        self.ip_sessions: dict[str, list] = {}
        self.ip_first: dict[str, str] = {}
        self.ip_last: dict[str, str] = {}
        self.ip_web: dict[str, deque] = {}
        self.fp_sessions: dict[str, list] = {}   # отпечаток → id сессий
        self.fp_tokens: dict[str, set] = {}
        self.fp_campaign: dict[str, str] = {}    # отпечаток → кампания
        self.payloads: dict[str, dict] = {}      # sha → {url, ips, n, first}
        self.anomalies: deque = deque(maxlen=60)
        self.seen_countries: set[str] = set()
        self.buckets: Counter = Counter()        # 5-минутные корзины подключений (live)
        self.last_spike = 0.0
        self.live = False                        # False пока читаем историю

    # ── приём события ──
    def ingest(self, e: dict) -> tuple[dict | None, list[dict]]:
        """Возвращает (событие для ленты, [аномалии])."""
        eid = e.get("eventid", "")
        ip = e.get("src_ip")
        if not ip:
            return None, []
        kind = COWRIE_KINDS.get(eid) or DECOY_KINDS.get(eid)
        sid = e.get("session")
        if eid.startswith("cowrie.") and sid:
            self._session_event(sid, eid, e)
        if not kind:
            return None, []

        g = geo(ip)
        ts = e.get("timestamp", "")
        ev = {"t": ts, "kind": kind, "ip": ip, "proto": e.get("protocol", ""), "cc": g["cc"], "country": g["country"],
              "city": g["city"], "lat": g["lat"], "lng": g["lng"], "sid": sid}
        self.counts[kind] += 1
        self.ip_first.setdefault(ip, ts)
        self.ip_last[ip] = ts
        anomalies: list[dict] = []

        if kind in ("connect", "web", "scan"):
            service = e.get("protocol") or e.get("service") or "?"
            ev["service"] = service
            self.services[service] += 1
            self.ips.add(ip)
            self.ip_hits[ip] += 1
            self.countries[g["country"]] += 1
            self.cc_of[g["country"]] = g["cc"]
            if g["lat"] is not None:
                self.origins[ip] = {"ip": ip, "lat": g["lat"], "lng": g["lng"], "cc": g["cc"], "n": self.ip_hits[ip]}
            if self.live:
                now = time.time()
                self.live_times.append(now)
                anomalies += self._check_spike(now)
                if g["cc"] and g["country"] not in self.seen_countries and len(self.seen_countries) > 5:
                    anomalies.append(self._anom("new-origin", f"First contact from {g['country']}", ip, 2))
            self.seen_countries.add(g["country"])
        if kind in ("login_failed", "login_success", "web_login"):
            ev["user"], ev["pass"] = str(e.get("username", ""))[:64], str(e.get("password", ""))[:64]
            self.creds[f'{ev["user"]}:{ev["pass"]}'] += 1
        if kind == "command":
            ev["cmd"] = str(e.get("input", ""))[:300]
            self.commands[ev["cmd"][:120]] += 1
        if kind == "download":
            sha = str(e.get("shasum") or "")
            ev["url"], ev["sha"] = str(e.get("url") or e.get("filename") or "")[:300], sha
            if sha:
                p = self.payloads.get(sha)
                if p is None:
                    p = self.payloads[sha] = {"sha": sha, "url": ev["url"], "ips": [], "n": 0, "first": ts}
                    if self.live:
                        anomalies.append(self._anom("payload", f"New payload captured from {ip}", ip, 4, sha=sha))
                p["n"] += 1
                p["last"] = ts
                if ip not in p["ips"] and len(p["ips"]) < 50:
                    p["ips"].append(ip)
        if kind in ("web", "web_login"):
            ev["method"], ev["path"] = str(e.get("method", ""))[:10], str(e.get("path", ""))[:200]
            if kind == "web_login":
                ev["method"], ev["path"] = ev["method"] or "AUTH", f'{ev["path"]} {ev["user"]}:{ev["pass"]}'.strip()
            ev["ua"] = str(e.get("user_agent", ""))[:160]
            self.ip_web.setdefault(ip, deque(maxlen=30)).append({"t": ts, "service": e.get("service"), "method": ev["method"], "path": ev["path"]})
        if kind == "scan":
            ev["port"], ev["preview"] = e.get("dst_port"), str(e.get("preview", ""))[:120]
            self.ip_web.setdefault(ip, deque(maxlen=30)).append({"t": ts, "service": e.get("service"), "method": "TCP", "path": ev["preview"]})

        self.recent.append(ev)
        return ev, anomalies

    def _session_event(self, sid: str, eid: str, e: dict) -> None:
        s = self.sessions.get(sid)
        if s is None:
            if eid != "cowrie.session.connect":
                return
            ip = e["src_ip"]
            g = geo(ip)
            s = self.sessions[sid] = {
                "id": sid, "ip": ip, "proto": e.get("protocol", ""), "start": e.get("timestamp", ""), "end": None,
                "duration": None, "client": "", "hassh": "", "logins": [], "ok": False, "commands": [],
                "downloads": [], "ttylog": None, "fp": None, "tags": [], "score": 0, "closed": False,
                "cc": g["cc"], "country": g["country"], "city": g["city"],
            }
            self.ip_sessions.setdefault(ip, []).append(sid)
            if len(self.sessions) > MAX_SESSIONS:
                old_id, old = self.sessions.popitem(last=False)
                lst = self.ip_sessions.get(old["ip"], [])
                if old_id in lst:
                    lst.remove(old_id)
            return
        if eid == "cowrie.client.version":
            s["client"] = str(e.get("version", ""))[:80]
        elif eid == "cowrie.client.kex":
            s["hassh"] = str(e.get("hassh", ""))[:40]
        elif eid in ("cowrie.login.failed", "cowrie.login.success"):
            ok = eid.endswith("success")
            if len(s["logins"]) < 40:
                s["logins"].append([str(e.get("username", ""))[:64], str(e.get("password", ""))[:64], ok])
            s["ok"] = s["ok"] or ok
        elif eid == "cowrie.command.input":
            if len(s["commands"]) < 200:
                s["commands"].append(str(e.get("input", ""))[:500])
        elif eid in ("cowrie.session.file_download", "cowrie.session.file_upload"):
            s["downloads"].append({"url": str(e.get("url") or e.get("filename") or "")[:300], "sha": e.get("shasum")})
        elif eid == "cowrie.log.closed":
            s["ttylog"] = e.get("ttylog")
        elif eid == "cowrie.session.closed":
            s["end"], s["duration"], s["closed"] = e.get("timestamp"), e.get("duration"), True
        s["tags"] = classify(s["commands"])
        s["score"] = threat_score(s)

    # ── кампании ──
    def on_session_closed(self, sid: str) -> list[dict]:
        s = self.sessions.get(sid)
        if not s or not s["commands"]:
            return []
        fp = fingerprint(s["commands"])
        s["fp"] = fp
        new_campaign = fp not in self.fp_sessions
        self.fp_sessions.setdefault(fp, []).append(sid)
        if new_campaign:
            self.fp_tokens[fp] = tokens(s["commands"])
            self.fp_campaign[fp] = self._match_campaign(fp)
        s["campaign"] = self.fp_campaign[fp]
        out = []
        if new_campaign and self.live and self.fp_campaign[fp] == fp:
            out.append(self._anom("new-ttp", f"Never-seen-before attack pattern ({', '.join(s['tags']) or 'unclassified'})",
                                  s["ip"], max(2, s["score"]), sid=sid))
        return out

    def _match_campaign(self, fp: str) -> str:
        """Похожие наборы команд (Jaccard ≥ 0.75) считаем одной кампанией."""
        a = self.fp_tokens[fp]
        if not a:
            return fp
        best, best_j = fp, 0.0
        for other, camp in list(self.fp_campaign.items())[-400:]:
            b = self.fp_tokens.get(other) or set()
            if not b:
                continue
            j = len(a & b) / len(a | b)
            if j > best_j:
                best, best_j = camp, j
        return best if best_j >= 0.75 else fp

    def campaigns(self) -> list[dict]:
        camps: dict[str, dict] = {}
        for fp, sids in self.fp_sessions.items():
            cid = self.fp_campaign.get(fp, fp)
            c = camps.setdefault(cid, {"id": cid, "name": "CMP-" + cid[:6].upper(), "sessions": 0, "ips": set(),
                                       "countries": Counter(), "tags": Counter(), "score": 0, "first": None, "last": None,
                                       "sample": None, "variants": 0})
            c["variants"] += 1
            for sid in sids:
                s = self.sessions.get(sid)
                if not s:
                    continue
                c["sessions"] += 1
                c["ips"].add(s["ip"])
                c["countries"][s["cc"] or "??"] += 1
                c["tags"].update(s["tags"])
                c["score"] = max(c["score"], s["score"])
                if s["start"]:
                    c["first"] = min(c["first"] or s["start"], s["start"])
                    c["last"] = max(c["last"] or s["start"], s["start"])
                if c["sample"] is None or len(s["commands"]) > len(self.sessions.get(c["sample"], {}).get("commands", [])):
                    c["sample"] = sid
        out = []
        for c in camps.values():
            if not c["sessions"]:
                continue
            c["hosts"] = len(c.pop("ips"))
            c["countries"] = c["countries"].most_common(5)
            c["tags"] = [t for t, _ in c["tags"].most_common(5)]
            out.append(c)
        out.sort(key=lambda c: (-c["hosts"], -c["sessions"]))
        return out

    # ── аномалии ──
    def _anom(self, kind: str, text: str, ip: str | None, level: int, **extra) -> dict:
        a = {"t": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "kind": kind, "text": text, "ip": ip, "level": level, **extra}
        self.anomalies.append(a)
        return a

    def _check_spike(self, now: float) -> list[dict]:
        b = int(now // 300)
        self.buckets[b] += 1
        for old in [k for k in self.buckets if k < b - 24]:
            del self.buckets[old]
        hist = [self.buckets.get(k, 0) for k in range(b - 12, b)]
        if sum(1 for h in hist if h) < 6 or now - self.last_spike < 900:
            return []
        mean = sum(hist) / len(hist)
        sd = math.sqrt(sum((h - mean) ** 2 for h in hist) / len(hist))
        if self.buckets[b] > max(15, mean + 3 * sd):
            self.last_spike = now
            return [self._anom("spike", f"Traffic spike: {self.buckets[b]} hits in 5 min (normal ≈ {mean:.0f})", None, 3)]
        return []

    # ── выдача ──
    def rate(self) -> int:
        cutoff = time.time() - 60
        while self.live_times and self.live_times[0] < cutoff:
            self.live_times.popleft()
        return len(self.live_times)

    def session_brief(self, s: dict) -> dict:
        return {k: s[k] for k in ("id", "ip", "proto", "start", "duration", "ok", "tags", "score", "cc", "country", "client")} | {
            "n_cmd": len(s["commands"]), "n_dl": len(s["downloads"]), "n_login": len(s["logins"]),
            "replay": bool(s["ttylog"]) or bool(s["commands"]), "campaign": s.get("campaign")}

    def snapshot(self) -> dict:
        c = self.counts
        origins = sorted(self.origins.values(), key=lambda o: -o["n"])[:400]
        return {
            "sensor": SENSOR,
            "totals": {
                "connections": c["connect"] + c["web"] + c["scan"], "unique_ips": len(self.ips),
                "logins": c["login_failed"] + c["login_success"] + c["web_login"], "breaches": c["login_success"],
                "commands": c["command"], "payloads": len(self.payloads),
            },
            "rate": self.rate(),
            "countries": [[n, self.cc_of.get(n, ""), k] for n, k in self.countries.most_common(8)],
            "services": self.services.most_common(10),
            "creds": self.creds.most_common(8),
            "commands": self.commands.most_common(8),
            "ips": [[ip, k, geo(ip)["cc"]] for ip, k in self.ip_hits.most_common(8)],
            "origins": origins,
            "campaigns": len({self.fp_campaign.get(f, f) for f in self.fp_sessions}),
        }
