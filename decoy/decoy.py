"""
SENTINEL decoy — приманки помимо SSH/Telnet: веб-админка, Docker API, Elasticsearch,
Redis, MySQL, RDP, VNC, Postgres, MSSQL. Ничего не выполняет: только притворяется,
записывает, что прислал бот, и отвечает правдоподобной заглушкой.
"""
import asyncio
import datetime as dt
import json
import os
import random
import secrets
import struct
from pathlib import Path
from urllib.parse import parse_qs, unquote

LOG = Path(os.getenv("DECOY_LOG", "/data/decoy.json"))
LOG.parent.mkdir(parents=True, exist_ok=True)
MAX_LOG = 50 * 1024 * 1024
SEM = asyncio.Semaphore(256)

# внутренний порт → (сервис, настоящий порт снаружи)
HTTP = {10080: ("http", 80), 18080: ("http-alt", 8080), 12375: ("docker", 2375), 19200: ("elastic", 9200)}
TCP = {13389: ("rdp", 3389), 13306: ("mysql", 3306), 16379: ("redis", 6379), 15900: ("vnc", 5900),
       15432: ("postgres", 5432), 11433: ("mssql", 1433)}


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def preview(b: bytes, n: int = 240) -> str:
    return "".join(chr(c) if 32 <= c < 127 else "·" for c in b[:n])


def log(ev: dict) -> None:
    ev.setdefault("timestamp", now())
    try:
        if LOG.exists() and LOG.stat().st_size > MAX_LOG:
            LOG.rename(LOG.with_name(LOG.name + "." + dt.datetime.now().strftime("%Y%m%d%H%M%S")))
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(json.dumps(ev, ensure_ascii=False) + "\n")
    except OSError as e:
        print(f"[log] {e}", flush=True)


def peer(w) -> tuple[str, int]:
    p = w.get_extra_info("peername") or ("?", 0)
    return p[0], p[1]


# ── HTTP-приманки ────────────────────────────────────────────────────────────
LOGIN_PAGE = """<!doctype html><html><head><title>{title}</title><style>body{{font-family:Arial;background:#f1f1f1}}
.b{{width:320px;margin:120px auto;background:#fff;padding:28px;border:1px solid #ddd}}input{{width:100%;margin:6px 0;padding:8px}}
</style></head><body><div class=b><h3>{title}</h3><form method=post action="{action}">
<input name=username placeholder=Username><input name=password type=password placeholder=Password>
<input type=submit value="Sign in"></form></div></body></html>"""
FAKE_ENV = """APP_ENV=production
APP_KEY=base64:{k1}
DB_CONNECTION=mysql
DB_HOST=10.0.3.17
DB_DATABASE=billing_prod
DB_USERNAME=billing
DB_PASSWORD={k2}
REDIS_HOST=10.0.3.21
MAIL_PASSWORD={k3}
"""
NGINX_404 = "<html><head><title>404 Not Found</title></head><body><center><h1>404 Not Found</h1></center><hr><center>nginx/1.18.0 (Ubuntu)</center></body></html>"


def http_response(service: str, method: str, path: str) -> tuple[int, str, str]:
    p = path.split("?")[0].lower()
    if service == "docker":
        if p.endswith("/version"):
            return 200, "application/json", json.dumps({"Version": "20.10.7", "ApiVersion": "1.41", "Os": "linux", "Arch": "amd64",
                                                        "KernelVersion": "5.4.0-150-generic", "GoVersion": "go1.13.8"})
        if p.endswith("/info"):
            return 200, "application/json", json.dumps({"ID": "QX7D:4JTL", "Containers": 3, "Images": 7, "Name": "prod-docker-01",
                                                        "OperatingSystem": "Ubuntu 20.04.6 LTS", "NCPU": 8, "MemTotal": 33554432000})
        if "/containers/json" in p or "/images/json" in p:
            return 200, "application/json", "[]"
        if method == "POST" and "/containers/create" in p:
            return 201, "application/json", json.dumps({"Id": secrets.token_hex(32), "Warnings": []})
        if method == "POST":
            return 204, "text/plain", ""
        return 404, "application/json", '{"message":"page not found"}'
    if service == "elastic":
        if p in ("/", ""):
            return 200, "application/json", json.dumps({"name": "es-node-1", "cluster_name": "prod-logs",
                                                        "version": {"number": "7.10.2", "lucene_version": "8.7.0"},
                                                        "tagline": "You Know, for Search"})
        return 200, "application/json", '{"took":1,"hits":{"total":{"value":0},"hits":[]}}'
    if p.endswith("/.env") or p.endswith(".env.production"):
        return 200, "text/plain", FAKE_ENV.format(k1=secrets.token_urlsafe(24), k2=secrets.token_urlsafe(12), k3=secrets.token_urlsafe(10))
    if "wp-login" in p:
        return 200, "text/html", LOGIN_PAGE.format(title="Log In ‹ WordPress", action="/wp-login.php")
    if "phpmyadmin" in p or "pma" in p:
        return 200, "text/html", LOGIN_PAGE.format(title="phpMyAdmin", action=path.split("?")[0])
    if p in ("/", "/login", "/admin", "/index.html"):
        if method == "POST":
            return 200, "text/html", LOGIN_PAGE.format(title="Invalid credentials", action="/login")
        return 200, "text/html", LOGIN_PAGE.format(title="Admin Portal", action="/login")
    return 404, "text/html", NGINX_404


def extract_creds(body: str, headers: dict) -> tuple[str, str] | None:
    import base64
    auth = headers.get("authorization", "")
    if auth.lower().startswith("basic "):
        try:
            u, _, p = base64.b64decode(auth[6:]).decode("utf-8", "replace").partition(":")
            return u, p
        except Exception:  # noqa: BLE001
            pass
    q = parse_qs(body)
    u = next((q[k][0] for k in ("username", "user", "log", "pma_username", "login", "email") if k in q), None)
    p = next((q[k][0] for k in ("password", "pass", "pwd", "pma_password") if k in q), None)
    return (u or "", p or "") if (u or p) else None


async def handle_http(r: asyncio.StreamReader, w: asyncio.StreamWriter, service: str, port: int) -> None:
    ip, sport = peer(w)
    head = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), timeout=10)
    lines = head[:8192].decode("latin-1").split("\r\n")
    parts = lines[0].split(" ")
    method, path = (parts + ["", ""])[:2]
    headers = {}
    for ln in lines[1:]:
        k, _, v = ln.partition(":")
        if k:
            headers[k.strip().lower()] = v.strip()
    body = b""
    try:
        clen = min(int(headers.get("content-length", "0") or 0), 16384)
        if clen:
            body = await asyncio.wait_for(r.readexactly(clen), timeout=10)
    except Exception:  # noqa: BLE001
        pass
    body_s = body.decode("utf-8", "replace")
    ev = {"eventid": "decoy.web", "src_ip": ip, "src_port": sport, "dst_port": port, "service": service,
          "method": method[:10], "path": unquote(path)[:400], "user_agent": headers.get("user-agent", "")[:300],
          "host": headers.get("host", "")[:100], "body": preview(body, 600)}
    log(ev)
    creds = extract_creds(body_s, headers)
    if creds:
        log({"eventid": "decoy.web.login", "src_ip": ip, "dst_port": port, "service": service, "method": method[:10],
             "path": unquote(path)[:400], "username": creds[0][:100], "password": creds[1][:100],
             "user_agent": headers.get("user-agent", "")[:300]})
    status, ctype, text = http_response(service, method, path)
    data = text.encode()
    reason = {200: "OK", 201: "Created", 204: "No Content", 404: "Not Found"}.get(status, "OK")
    server = "Docker/20.10.7 (linux)" if service == "docker" else "nginx/1.18.0 (Ubuntu)"
    w.write(f"HTTP/1.1 {status} {reason}\r\nServer: {server}\r\nContent-Type: {ctype}\r\n"
            f"Content-Length: {len(data)}\r\nConnection: close\r\n\r\n".encode() + data)
    await w.drain()


# ── TCP-приманки ─────────────────────────────────────────────────────────────
def mysql_greeting() -> bytes:
    salt = bytes(random.choice(range(33, 127)) for _ in range(20))
    p = (b"\x0a" + b"5.7.42-log\x00" + struct.pack("<I", random.randint(1000, 99999)) + salt[:8] + b"\x00"
         + struct.pack("<H", 0xF7FF) + b"\x21" + struct.pack("<H", 0x0002) + struct.pack("<H", 0x81FF)
         + b"\x15" + b"\x00" * 10 + salt[8:] + b"\x00" + b"mysql_native_password\x00")
    return struct.pack("<I", len(p))[:3] + b"\x00" + p


def mysql_user(pkt: bytes) -> str | None:
    try:
        body = pkt[4:]
        user = body[32:].split(b"\x00", 1)[0]
        return user.decode("utf-8", "replace")[:100] if user else None
    except Exception:  # noqa: BLE001
        return None


async def handle_tcp(r: asyncio.StreamReader, w: asyncio.StreamWriter, service: str, port: int) -> None:
    ip, sport = peer(w)
    if service == "mysql":
        w.write(mysql_greeting())
    elif service == "vnc":
        w.write(b"RFB 003.008\n")
    await w.drain()
    try:
        data = await asyncio.wait_for(r.read(2048), timeout=12)
    except asyncio.TimeoutError:
        data = b""
    log({"eventid": "decoy.tcp", "src_ip": ip, "src_port": sport, "dst_port": port, "service": service,
         "preview": preview(data), "bytes": len(data)})
    if service == "mysql" and data and (u := mysql_user(data)):
        log({"eventid": "decoy.web.login", "src_ip": ip, "dst_port": port, "service": "mysql", "username": u, "password": "<hashed>"})
        msg = f"Access denied for user '{u}'@'{ip}' (using password: YES)".encode()
        err = b"\xff" + struct.pack("<H", 1045) + b"#28000" + msg
        w.write(struct.pack("<I", len(err))[:3] + b"\x02" + err)
    elif service == "redis":
        for _ in range(6):
            if not data:
                break
            toks = [t for t in data.decode("utf-8", "replace").replace("\r", "").split("\n") if t and t[0] not in "*$"]
            if not toks and data:
                toks = data.decode("utf-8", "replace").split()
            first = toks[0].upper() if toks else ""
            if first == "AUTH" or first.startswith("AUTH "):
                args = toks[1:3] if first == "AUTH" else toks[0].split()[1:3]
                log({"eventid": "decoy.web.login", "src_ip": ip, "dst_port": port, "service": "redis",
                     "username": args[0] if len(args) == 2 else "default", "password": (args[-1] if args else "")[:100]})
                w.write(b"-WRONGPASS invalid username-password pair or user is disabled.\r\n")
            else:
                if toks:
                    log({"eventid": "decoy.tcp", "src_ip": ip, "dst_port": port, "service": "redis",
                         "preview": preview(" ".join(toks).encode()), "bytes": len(data)})
                w.write(b"-NOAUTH Authentication required.\r\n")
            await w.drain()
            try:
                data = await asyncio.wait_for(r.read(2048), timeout=8)
            except asyncio.TimeoutError:
                break
    await w.drain()


def server(handler, service: str, port: int):
    async def run(r, w):
        if SEM.locked():
            w.close()
            return
        async with SEM:
            try:
                await handler(r, w, service, port)
            except Exception:  # noqa: BLE001
                pass
            finally:
                try:
                    w.close()
                    await asyncio.wait_for(w.wait_closed(), timeout=3)
                except Exception:  # noqa: BLE001
                    pass
    return run


async def main() -> None:
    servers = []
    for inner, (svc, outer) in HTTP.items():
        servers.append(await asyncio.start_server(server(handle_http, svc, outer), "0.0.0.0", inner))
    for inner, (svc, outer) in TCP.items():
        servers.append(await asyncio.start_server(server(handle_tcp, svc, outer), "0.0.0.0", inner))
    print(f"[decoy] listening: {[v[1] for v in list(HTTP.values()) + list(TCP.values())]}", flush=True)
    await asyncio.gather(*(s.serve_forever() for s in servers))


if __name__ == "__main__":
    asyncio.run(main())
