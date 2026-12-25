"""Link parsing, scoring, Xray config and engine control."""
import base64, hashlib, io, ipaddress, json, os, platform, socket, statistics, subprocess, time, zipfile
from pathlib import Path
from urllib.parse import urlsplit, parse_qs, unquote
import threading
from urllib.request import Request, urlopen, build_opener, ProxyHandler
from engines import sysproxy

HOME = Path.home() / ".local/share/rahaaspeed"
HOME.mkdir(parents=True, exist_ok=True, mode=0o700)
XRAY = HOME / "xray"
SOCKS, HTTP = 10808, 10809
proc, active, mode = None, None, "fast"
API, since = "127.0.0.1:10086", 0

def b64(s):
    s = s.strip().replace("-", "+").replace("_", "/")
    return base64.b64decode(s + "=" * (-len(s) % 4)).decode()

def parse(link):
    """Return (name, host, port, outbound). Raises ValueError on unsupported links."""
    scheme = link.split("://")[0]
    if scheme == "vmess":
        j = json.loads(b64(link[8:]))
        name, host, port = j.get("ps", ""), j["add"], int(j["port"])
        q = {"type": j.get("net", "tcp"), "security": j.get("tls", ""), "path": j.get("path", ""), "host": j.get("host", ""), "sni": j.get("sni", "")}
        settings = {"address": host, "port": port, "id": j["id"], "security": j.get("scy", "auto")}
        proto = "vmess"
    else:
        if scheme == "ss" and "@" not in link:
            body, _, tag = link[5:].partition("#")
            link = "ss://" + b64(body) + "#" + tag
        u = urlsplit(link)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        name, host, port, user = unquote(u.fragment), u.hostname, u.port, unquote(u.username or "")
        if scheme == "vless":
            proto = "vless"
            settings = {"address": host, "port": port, "id": user, "encryption": q.get("encryption", "none")}
            if q.get("flow"): settings["flow"] = q["flow"]
        elif scheme == "trojan":
            proto = "trojan"
            q.setdefault("security", "tls")
            settings = {"address": host, "port": port, "password": user}
        elif scheme == "ss":
            proto = "shadowsocks"
            if "plugin" in q: raise ValueError("ss plugins are not supported")
            method, pw = (user, unquote(u.password)) if u.password else b64(user).split(":", 1)
            settings = {"address": host, "port": port, "method": method, "password": pw}
        elif scheme in ("wireguard", "wg"):
            proto = "wireguard"
            if not q.get("publickey") or not q.get("address"): raise ValueError("wireguard link needs publickey and address")
            peer = {"publicKey": q["publickey"], "endpoint": f"[{host}]:{port}" if ":" in host else f"{host}:{port}", "allowedIPs": ["0.0.0.0/0", "::/0"]}
            if q.get("presharedkey"): peer["preSharedKey"] = q["presharedkey"]
            settings = {"secretKey": user, "address": q["address"].split(","), "peers": [peer], "mtu": min(max(int(q.get("mtu") or 1280), 1280), 1500)}
            if q.get("reserved"): settings["reserved"] = [int(x) for x in q["reserved"].split(",")][:3]
        else:
            if scheme not in ("socks", "socks5"): raise ValueError("unsupported link")
            proto = "socks"
            settings = {"address": host, "port": port}
            if u.password: settings.update(user=user, **{"pass": unquote(u.password)})
    if not host or not port: raise ValueError("missing host or port")
    net, sec = q.get("type", "tcp"), q.get("security") or "none"
    if net not in ("tcp", "ws", "grpc", "xhttp", "httpupgrade"): raise ValueError("unsupported transport: " + net)
    st = {"network": net, "security": sec}
    sni = q.get("sni") or q.get("host") or host
    if sec == "tls": st["tlsSettings"] = {"serverName": sni, "fingerprint": q.get("fp", "chrome")}
    if sec == "reality": st["realitySettings"] = {"serverName": sni, "fingerprint": q.get("fp", "chrome"), "publicKey": q.get("pbk", ""), "shortId": q.get("sid", ""), "spiderX": q.get("spx", "")}
    if net == "ws": st["wsSettings"] = {"path": q.get("path") or "/", "headers": {"Host": q["host"]} if q.get("host") else {}}
    if net in ("xhttp", "httpupgrade"):
        st[net + "Settings"] = {"path": q.get("path") or "/", "host": q.get("host", ""), **({"mode": q["mode"]} if net == "xhttp" and q.get("mode") else {})}
    if net == "tcp" and q.get("headerType") == "http":
        st["tcpSettings"] = {"header": {"type": "http", "request": {"path": [q.get("path") or "/"], "headers": {"Host": [q.get("host") or host]}}}}
    if q.get("alpn") and sec == "tls": st["tlsSettings"]["alpn"] = q["alpn"].split(",")
    if net == "grpc": st["grpcSettings"] = {"serviceName": q.get("serviceName") or q.get("path", "")}
    outbound = {"tag": "proxy", "protocol": proto, "settings": settings, "streamSettings": st}
    if proto == "wireguard": del outbound["streamSettings"]  # UDP; no transport options
    return name or host, host, port, outbound

def add(text):
    text, source, n = text.strip(), "", 0
    if text.startswith("https://"):
        with urlopen(Request(text, headers={"User-Agent": "v2rayNG"}), timeout=20) as r:
            raw, info = r.read(2_000_000).decode(), r.headers.get("subscription-userinfo", "")
        source = text
        i = dict(p.strip().split("=", 1) for p in info.split(";") if "=" in p)
        num = lambda k: int(float(i.get(k) or 0))
        from panel.models import Subscription
        Subscription.objects.update_or_create(url=source, defaults={"used": num("upload") + num("download"), "total": num("total"), "expire": num("expire")})
        text = raw if "://" in raw else b64("".join(raw.split()))
    for line in text.split():
        try: name, host, port, _ = parse(line)
        except Exception: continue
        from panel.models import Server
        n += Server.objects.get_or_create(link=line, defaults={"name": name[:200], "host": host, "port": port, "sub": source})[1]
    return n

def score(host, port, tries=3):
    """TCP connect latency, jitter and failure rate. Lower is better; None means dead."""
    times = []
    for _ in range(tries):
        t = time.monotonic()
        try:
            socket.create_connection((host, port), 1.5).close()
            times.append((time.monotonic() - t) * 1000)
        except OSError:
            if not times: return None  # the first attempt failed: dead, do not wait for the rest
    if not times: return None
    return round(statistics.median(times) + 2 * statistics.pstdev(times) + 1000 * (1 - len(times) / tries), 1)

tested_at = 0

def test_all(max_age=0):
    """Score all servers at the same time. With max_age, recent results are reused."""
    global tested_at
    from concurrent.futures import ThreadPoolExecutor
    from panel.models import Server
    if max_age and time.time() - tested_at < max_age: return
    rows = list(Server.objects.all())
    with ThreadPoolExecutor(max_workers=64) as pool:
        results = list(pool.map(lambda r: 500.0 if r.link.startswith(("wireguard://", "wg://")) else score(r.host, r.port), rows))  # UDP cannot be probed with TCP
    for r, value in zip(rows, results):
        Server.objects.filter(id=r.id).update(score=value)
    tested_at = time.time()

def stop():
    global proc, active
    if active:
        sysproxy.set_proxy(False)
        log("disconnected")
    if proc: proc.terminate(); proc.wait(5)
    proc = active = None

def hops(ids):
    """Outbounds for a chain: each hop is dialed through the previous one, the last is the exit."""
    from panel.models import Server
    out = []
    for k, sid in enumerate(ids):
        row = Server.objects.filter(id=sid).first()
        if not row: raise ValueError("server not found")
        ob = parse(row.link)[3]
        if k and ob["protocol"] == "wireguard": raise ValueError("WireGuard can only be the first hop")
        ob["tag"] = "proxy" if k == len(ids) - 1 else f"hop{k}"
        if k: ob.setdefault("streamSettings", {}).setdefault("sockopt", {})["dialerProxy"] = f"hop{k - 1}"
        out.append(ob)
    return out

def connect(sid, lan_user="", lan_pass=""):
    global proc, active
    from panel.models import Server
    ids = sid if isinstance(sid, list) else [sid]
    sid = ids[-1]
    row = Server.objects.filter(id=sid).first()
    if not row: raise ValueError("server not found")
    if not XRAY.exists(): raise ValueError("install Xray first")
    lan = bool(lan_user and len(lan_pass) >= 8)
    listen = "0.0.0.0" if lan else "127.0.0.1"
    auth = {"accounts": [{"user": lan_user, "pass": lan_pass}]} if lan else {}
    cfg = {"log": {"loglevel": "warning"}, "outbounds": hops(ids), "inbounds": [
        {"listen": listen, "port": SOCKS, "protocol": "socks", "settings": {"udp": True, **auth, **({"auth": "password"} if lan else {})}},
        {"listen": listen, "port": HTTP, "protocol": "http", "settings": auth}]}
    routed(cfg)
    cfg.update({"stats": {}, "api": {"tag": "api", "listen": API, "services": ["StatsService"]},
                "policy": {"system": {"statsOutboundUplink": True, "statsOutboundDownlink": True}}})
    path = HOME / "config.json"
    path.write_text(json.dumps(cfg)); path.chmod(0o600)
    subprocess.run([XRAY, "run", "-test", "-c", path], check=True, capture_output=True)
    stop()
    proc = subprocess.Popen([XRAY, "run", "-c", path])
    time.sleep(1)
    if proc.poll() is not None:
        proc = None
        raise ValueError("Xray exited; is the port already in use?")
    active = sid
    global since
    since = time.time()
    log("connected: " + row.name)
    sysproxy.set_proxy(True)

def best(near=None):
    from panel.models import Server
    rows = list(Server.objects.exclude(score=None).order_by("score"))
    if near and rows:
        def gap(r):
            try: return abs(int(ipaddress.ip_address(socket.gethostbyname(r.host))) - near)
            except Exception: return 2**32
        return min(rows, key=gap)
    return rows[0] if rows else None

def watchdog():
    """Reconnect when the active server dies. LAN sharing is not restored automatically."""
    while True:
        time.sleep(30)
        try:
            if not active: continue
            from panel.models import Server
            r = Server.objects.get(id=active)
            if proc.poll() is None and score(r.host, r.port, 3) is not None: continue
            near = int(ipaddress.ip_address(socket.gethostbyname(r.host))) if mode == "fixed" else None
            test_all()
            log("server failed: " + r.name)
            pick = best(near)
            if pick: connect(pick.id)
        except Exception as e:
            print("watchdog:", type(e).__name__)

def install_xray():
    """Latest official release, checked against the SHA-256 in its .dgst file."""
    arch = {"x86_64": "64", "aarch64": "arm64-v8a", "armv7l": "arm32-v7a"}[platform.machine()]
    url = f"https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-{arch}.zip"
    with urlopen(url, timeout=120) as r:
        total, data = int(r.headers.get("Content-Length") or 0), bytearray()
        while chunk := r.read(65536):
            data += chunk
            if total: progress["percent"] = len(data) * 100 // total
    data = bytes(data)
    digest = urlopen(url + ".dgst", timeout=30).read().decode().lower()
    if hashlib.sha256(data).hexdigest() not in digest: raise ValueError("checksum mismatch")
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        if XRAY.exists(): XRAY.replace(HOME / "xray.previous")
        for n in ("xray", "geoip.dat", "geosite.dat"): (HOME / n).write_bytes(z.read(n))
    XRAY.chmod(0o700)

def split(value=None):
    """Read or save split-tunnel settings: mode is off, bypass (listed go direct) or only (listed use VPN)."""
    from panel.models import Setting
    if value: Setting.objects.update_or_create(key="split", defaults={"value": value})
    r = Setting.objects.filter(key="split").first()
    return r.value if r else {"mode": "off", "items": "", "iran": False}

def routed(cfg):
    s = split()
    ips, domains = [], []
    for x in s["items"].replace(",", " ").split():
        try: ips.append(str(ipaddress.ip_network(x, strict=False)))
        except ValueError:
            x = x.lower()
            if not all(ch.isalnum() or ch in ".-" for ch in x): raise ValueError("bad domain: " + x[:40])
            domains.append("domain:" + x)
    cfg["outbounds"] += [{"tag": "direct", "protocol": "freedom"}, {"tag": "block", "protocol": "blackhole"}]
    rules = [{"type": "field", "ip": ["127.0.0.0/8", "0.0.0.0/8", "::1/128"], "outboundTag": "block"},
             {"type": "field", "domain": ["full:localhost"], "outboundTag": "block"}]
    target = {"bypass": "direct", "only": "proxy"}.get(s["mode"])
    if s["iran"] and s["mode"] != "only":
        rules += [{"type": "field", "domain": ["domain:ir"], "outboundTag": "direct"},
                  {"type": "field", "ip": ["geoip:ir"], "outboundTag": "direct"}]
    if target:
        if domains: rules.append({"type": "field", "domain": domains, "outboundTag": target})
        if ips: rules.append({"type": "field", "ip": ips, "outboundTag": target})
    if s["mode"] == "only": rules.append({"type": "field", "network": "tcp,udp", "outboundTag": "direct"})
    cfg["routing"] = {"rules": rules}
    for i in cfg["inbounds"]: i["sniffing"] = {"enabled": True, "destOverride": ["http", "tls", "quic"]}
    return cfg

def traffic():
    """Total bytes through the VPN outbound since this connection started."""
    result = {"on": bool(active), "up": 0, "down": 0, "seconds": int(time.time() - since) if active else 0}
    if active:
        out = subprocess.run([XRAY, "api", "statsquery", "--server=" + API, "-pattern", "outbound>>>proxy>>>"], capture_output=True, text=True, timeout=3).stdout
        for s in json.loads(out or "{}").get("stat", []):
            result["up" if s["name"].endswith("uplink") else "down"] = int(s.get("value", 0))
    return result

def verify():
    """Real request through the tunnel; delay in ms, or None when no traffic passes."""
    opener = build_opener(ProxyHandler({"https": f"http://127.0.0.1:{HTTP}"}))
    t = time.monotonic()
    try: opener.open("https://www.gstatic.com/generate_204", timeout=6).close()
    except Exception: return None
    return round((time.monotonic() - t) * 1000)

def smart():
    """Try servers in score order and keep the first that really passes traffic."""
    from panel.models import Server
    test_all(max_age=300)
    reasons = []
    for s in Server.objects.exclude(score=None).order_by("score")[:8]:
        try:
            connect(s.id)
            if verify() is not None: return
            reasons.append("no traffic")
        except Exception as e:
            reasons.append(str(e)[:80] or type(e).__name__)
    stop()
    raise ValueError("no server passed a real traffic test" + (f" ({reasons[-1]})" if reasons else " (no reachable server)"))

progress = {"percent": None, "error": ""}

def install_async():
    if progress["percent"] is not None: return
    progress.update(percent=0, error="")
    def job():
        try:
            install_xray()
            progress["percent"] = None
        except Exception as e:
            progress.update(percent=None, error=type(e).__name__ + ": " + str(e)[:100])
    threading.Thread(target=job, daemon=True).start()

def public_ip(vpn):
    """Ask api.ipify.org which address it sees on this path."""
    if vpn and not active: return "not connected"
    proxy = {"https": f"http://127.0.0.1:{HTTP}"} if vpn else {}
    try:
        with build_opener(ProxyHandler(proxy)).open("https://api.ipify.org", timeout=8) as r: return r.read(64).decode()
    except Exception:
        return "unreachable"

def log(text):
    from panel.models import Event
    Event.objects.create(text=text[:250])
    old = Event.objects.order_by("-id").values_list("id", flat=True)[100:101]
    if old: Event.objects.filter(id__lte=old[0]).delete()

def rollback():
    backup = HOME / "xray.previous"
    if not backup.exists(): raise ValueError("no previous version")
    backup.replace(XRAY)

chain_state = {"running": False, "log": []}

def chain_auto(minutes):
    """Try single servers, then entry+exit pairs (entry = local SOCKS engine), until real traffic passes."""
    from panel.models import Server
    deadline, log = time.time() + min(max(int(minutes), 1), 5) * 60, chain_state["log"]
    chain_state.update(running=True, log=log)
    log.clear()
    try:
        test_all()
        live = list(Server.objects.exclude(score=None).order_by("score"))
        entries = [s for s in live if s.link.startswith(("socks://", "socks5://"))]
        exits = [s for s in live if s not in entries][:10]
        tries = [[s] for s in live] + [[e, x] for e in entries for x in exits]
        for chain in tries:
            if time.time() > deadline: break
            label = " > ".join(s.name[:30] for s in chain)
            try:
                connect([s.id for s in chain])
                ms = verify()
            except Exception:
                ms = None
            log.append(f"{'OK ' if ms is not None else 'no '} {label}")
            if ms is not None:
                log.append(f"connected through: {label}")
                return
        stop()
        log.append("no working chain found in the time limit")
    finally:
        chain_state["running"] = False

def chain_auto_async(minutes):
    if chain_state["running"]: raise ValueError("a chain search is already running")
    threading.Thread(target=chain_auto, args=(minutes,), daemon=True).start()
