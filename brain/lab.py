"""
Лаборатория малвари: статический разбор файлов, которые скачали боты.
Файлы НИКОГДА не запускаются — только читаются как байты.
"""
import re
import struct

import httpx

import store
from config import DOWNLOADS_DIR, key

ELF_MACHINES = {2: "SPARC", 3: "x86", 4: "m68k", 8: "MIPS", 20: "PowerPC", 21: "PowerPC64", 40: "ARM", 42: "SuperH",
                62: "x86-64", 183: "ARM64", 243: "RISC-V"}
FAMILIES = {
    "Mirai":     [b"mirai", b"/bin/busybox ", b"MIRAI", b"POST /cdn-cgi/", b"watchdog"],
    "Gafgyt":    [b"gafgyt", b"BASHLITE", b"HOLD", b"JUNK", b"LOLNOGTFO"],
    "XMRig":     [b"xmrig", b"stratum+tcp", b"donate-level", b"randomx"],
    "Tsunami":   [b"tsunami", b"kaiten", b"NOTICE %s"],
    "Mozi":      [b"Mozi", b"[ss]", b"dht."],
    "RedTail":   [b"redtail"],
    "Kinsing":   [b"kinsing", b"kdevtmpfsi"],
    "Outlaw":    [b"dota", b"tsm32", b"tsm64"],
}
URL_RE = re.compile(rb"(?:https?|ftp|tftp)://[\x21-\x7e]{4,200}")
IP_RE = re.compile(rb"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{2,5})?\b")


def _path(sha: str):
    if not re.fullmatch(r"[0-9a-f]{64}", sha or ""):
        return None
    p = DOWNLOADS_DIR / sha
    return p if p.is_file() else None


def static(sha: str) -> dict:
    p = _path(sha)
    if not p:
        return {"available": False}
    data = p.read_bytes()[:20_000_000]
    info = {"available": True, "size": p.stat().st_size, "type": "data", "arch": None, "families": [], "iocs": [], "preview": None}
    if data[:4] == b"\x7fELF" and len(data) > 20:
        bits = {1: "32-bit", 2: "64-bit"}.get(data[4], "?")
        endian = "<" if data[5] == 1 else ">"
        machine = struct.unpack_from(endian + "H", data, 18)[0]
        info["type"] = f"ELF {bits} executable"
        info["arch"] = ELF_MACHINES.get(machine, f"machine {machine}")
        if info["arch"] in ("ARM", "MIPS", "PowerPC", "SuperH", "m68k", "SPARC"):
            info["note"] = "Built for routers / IoT devices — typical botnet binary"
    elif data[:2] == b"#!" or re.match(rb"^[\x09\x0a\x0d\x20-\x7e]{20,}", data[:200]):
        info["type"] = "shell script" if data[:2] == b"#!" or b"wget" in data[:4000] or b"curl" in data[:4000] else "text"
        info["preview"] = data[:1500].decode("utf-8", "replace")
    elif data[:2] == b"\x1f\x8b":
        info["type"] = "gzip archive"
    elif data[:4] == b"PK\x03\x04":
        info["type"] = "zip archive"
    low = data.lower()
    info["families"] = [f for f, sigs in FAMILIES.items() if any(s.lower() in low for s in sigs)]
    iocs = {m.decode("ascii", "replace") for m in URL_RE.findall(data[:2_000_000])}
    iocs |= {m.decode() for m in IP_RE.findall(data[:2_000_000]) if not m.startswith((b"0.", b"127.", b"255."))}
    info["iocs"] = sorted(iocs)[:25]
    return info


async def external(sha: str) -> dict:
    out: dict = {}
    async with httpx.AsyncClient(timeout=10) as c:
        if key("VT_KEY"):
            try:
                r = await c.get(f"https://www.virustotal.com/api/v3/files/{sha}", headers={"x-apikey": key("VT_KEY")})
                if r.status_code == 200:
                    a = r.json()["data"]["attributes"]
                    st = a.get("last_analysis_stats", {})
                    out["virustotal"] = {
                        "malicious": st.get("malicious", 0), "total": sum(st.values()) if st else 0,
                        "label": (a.get("popular_threat_classification") or {}).get("suggested_threat_label"),
                        "names": a.get("names", [])[:5],
                    }
                elif r.status_code == 404:
                    out["virustotal"] = {"unknown": True}
            except Exception:  # noqa: BLE001
                pass
        if key("ABUSECH_KEY"):
            try:
                r = await c.post("https://mb-api.abuse.ch/api/v1/", data={"query": "get_info", "hash": sha},
                                 headers={"Auth-Key": key("ABUSECH_KEY")})
                j = r.json()
                if j.get("query_status") == "ok" and j.get("data"):
                    d = j["data"][0]
                    out["malwarebazaar"] = {"signature": d.get("signature"), "tags": d.get("tags") or [],
                                            "first_seen": d.get("first_seen"), "file_type": d.get("file_type")}
                else:
                    out["malwarebazaar"] = {"unknown": True}
            except Exception:  # noqa: BLE001
                pass
    return out


async def analyze(sha: str) -> dict:
    cached = store.get("payload", sha, max_age=7 * 86400)
    if cached and cached.get("static", {}).get("available"):
        return cached
    res = {"sha": sha, "static": static(sha)}
    res.update(await external(sha))
    labels = list(res["static"].get("families", []))
    if (vt := res.get("virustotal")) and vt.get("label"):
        labels.append(vt["label"])
    if (mb := res.get("malwarebazaar")) and mb.get("signature"):
        labels.append(mb["signature"])
    res["verdict"] = ", ".join(dict.fromkeys(labels)) or None
    store.put("payload", sha, res)
    return res
