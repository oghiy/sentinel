"""Геолокация, провайдер (ASN) и разведка по IP из открытых источников."""
import asyncio
import datetime as dt
import gzip
import shutil
import time
import urllib.request

import httpx
import maxminddb

import store
from config import STATE_DIR, key

DBS = {"city": STATE_DIR / "dbip-city-lite.mmdb", "asn": STATE_DIR / "dbip-asn-lite.mmdb"}
_readers: dict = {}
_cache: dict[str, dict] = {}


def _download(kind: str) -> None:
    path = DBS[kind]
    if path.exists() and time.time() - path.stat().st_mtime < 35 * 86400:
        return
    first = dt.date.today().replace(day=1)
    prev = (first - dt.timedelta(days=1)).replace(day=1)
    for m in (first, prev):
        url = f"https://download.db-ip.com/free/dbip-{kind}-lite-{m:%Y-%m}.mmdb.gz"
        tmp = path.with_suffix(".tmp")
        try:
            print(f"[geo] downloading {url}", flush=True)
            with urllib.request.urlopen(url, timeout=300) as r, gzip.GzipFile(fileobj=r) as gz, open(tmp, "wb") as f:
                shutil.copyfileobj(gz, f, 1 << 20)
            tmp.replace(path)
            return
        except Exception as e:  # noqa: BLE001
            print(f"[geo] {kind} failed: {e}", flush=True)
            tmp.unlink(missing_ok=True)


def load_dbs() -> None:
    for kind in DBS:
        _download(kind)
        if DBS[kind].exists():
            try:
                _readers[kind] = maxminddb.open_database(str(DBS[kind]), maxminddb.MODE_MMAP)
            except Exception as e:  # noqa: BLE001
                print(f"[geo] open {kind} failed: {e}", flush=True)
    _cache.clear()


def geo(ip: str) -> dict:
    if ip in _cache:
        return _cache[ip]
    g = {"cc": "", "country": "Unknown", "city": "", "lat": None, "lng": None, "asn": None, "org": ""}
    try:
        if (r := _readers.get("city")) and (rec := r.get(ip)):
            c = rec.get("country") or {}
            g["cc"] = c.get("iso_code", "")
            g["country"] = (c.get("names") or {}).get("en", "Unknown")
            g["city"] = ((rec.get("city") or {}).get("names") or {}).get("en", "")
            loc = rec.get("location") or {}
            g["lat"], g["lng"] = loc.get("latitude"), loc.get("longitude")
        if (r := _readers.get("asn")) and (rec := r.get(ip)):
            g["asn"] = rec.get("autonomous_system_number")
            g["org"] = rec.get("autonomous_system_organization", "")
    except Exception:  # noqa: BLE001
        pass
    if _readers:
        _cache[ip] = g
    return g


CLOUD_HINTS = ("amazon", "aws", "google", "microsoft", "azure", "digitalocean", "ovh", "hetzner", "linode", "akamai",
               "alibaba", "tencent", "huawei", "oracle", "vultr", "contabo", "scaleway", "choopa", "m247", "leaseweb")


def host_type(org: str) -> str:
    o = (org or "").lower()
    if any(h in o for h in CLOUD_HINTS):
        return "cloud / VPS"
    if any(h in o for h in ("telecom", "mobile", "broadband", "cable", "communications", "net", "isp", "unicom", "chinanet")):
        return "ISP (possibly an infected home device)"
    return "unknown"


async def _get_json(client: httpx.AsyncClient, url: str, **kw):
    try:
        r = await client.get(url, timeout=6, **kw)
        if r.status_code == 200:
            return r.json()
        if r.status_code == 404:
            return {}
    except Exception:  # noqa: BLE001
        pass
    return None


async def enrich(ip: str) -> dict:
    """Shodan InternetDB + GreyNoise community (+ AbuseIPDB, если есть ключ). Кэш 3 дня."""
    cached = store.get("intel", ip, max_age=3 * 86400)
    if cached is not None:
        return cached
    async with httpx.AsyncClient(headers={"User-Agent": "sentinel-honeypot"}) as c:
        tasks = [
            _get_json(c, f"https://internetdb.shodan.io/{ip}"),
            _get_json(c, f"https://api.greynoise.io/v3/community/{ip}"),
        ]
        if key("ABUSEIPDB_KEY"):
            tasks.append(_get_json(c, "https://api.abuseipdb.com/api/v2/check",
                                   params={"ipAddress": ip, "maxAgeInDays": 90},
                                   headers={"Key": key("ABUSEIPDB_KEY"), "Accept": "application/json"}))
        res = await asyncio.gather(*tasks)
    shodan, gn = res[0], res[1]
    abuse = (res[2] or {}).get("data") if len(res) > 2 and res[2] else None
    out = {
        "shodan": None if shodan is None else {
            "ports": shodan.get("ports", []), "hostnames": shodan.get("hostnames", [])[:5],
            "tags": shodan.get("tags", []), "vulns": shodan.get("vulns", [])[:15], "cpes": shodan.get("cpes", [])[:8],
        },
        "greynoise": None if gn is None else {
            "seen": bool(gn), "noise": gn.get("noise"), "riot": gn.get("riot"),
            "classification": gn.get("classification"), "name": gn.get("name"), "last_seen": gn.get("last_seen"),
        },
        "abuseipdb": None if not abuse else {
            "score": abuse.get("abuseConfidenceScore"), "reports": abuse.get("totalReports"),
            "usage": abuse.get("usageType"), "isp": abuse.get("isp"), "domain": abuse.get("domain"),
        },
        "fetched": time.time(),
    }
    if shodan is not None or gn is not None:
        store.put("intel", ip, out)
    return out
