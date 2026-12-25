"""VLESS users for LAN devices with expiry and quota, plus their subscription server."""
import base64, json, socket, subprocess, threading, time, uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from engines import xray as core

PORT, SUB_PORT, API = 8443, 8788, "127.0.0.1:10085"
proc, running = None, []
lock = threading.Lock()

def lan_ip():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try: s.connect(("1.1.1.1", 80)); return s.getsockname()[0]
        except OSError: return "127.0.0.1"

def alive(u):
    return (not u.expire or u.expire > time.time()) and (not u.quota or u.used < u.quota)

def link(u):
    return f"vless://{u.uid}@{lan_ip()}:{PORT}?type=tcp&encryption=none&security=none#RahaSpeed-{u.uid[:4]}"

def config(ids):
    return {"log": {"loglevel": "warning"}, "stats": {},
        "api": {"tag": "api", "listen": API, "services": ["StatsService"]},
        "policy": {"levels": {"0": {"statsUserUplink": True, "statsUserDownlink": True}}},
        "inbounds": [{"listen": "0.0.0.0", "port": PORT, "protocol": "vless",
            "settings": {"decryption": "none", "clients": [{"id": i, "email": i} for i in ids]}}],
        "outbounds": [{"protocol": "socks", "settings": {"address": "127.0.0.1", "port": core.SOCKS}}]}

def add(name, gb, days):
    from panel.models import Device
    gb, days = float(gb or 0), float(days or 0)
    Device.objects.create(uid=str(uuid.uuid4()), name=name[:40], quota=int(gb * 1e9), expire=int(time.time() + days * 86400) if days else 0)
    tick()

def remove(uid):
    from panel.models import Device
    Device.objects.filter(uid=uid).delete()
    tick()

def qr(u):
    return qr_text(link(u))

def qr_text(text):
    import segno
    return segno.make(text, micro=False).svg_inline(scale=1, border=3, light="#fff", omitsize=True)

def count():
    if not proc: return
    out = subprocess.run([core.XRAY, "api", "statsquery", "--server=" + API, "-pattern", "user>>>", "-reset"], capture_output=True, text=True, timeout=5).stdout
    from django.db.models import F
    from panel.models import Device
    for s in json.loads(out or "{}").get("stat", []):
        Device.objects.filter(uid=s["name"].split(">>>")[1]).update(used=F("used") + int(s.get("value", 0)))

def tick():
    """Count traffic, then restart Xray only when the set of valid users changed."""
    global proc, running
    with lock:
        count()
        from panel.models import Device
        ids = sorted(u.uid for u in Device.objects.all() if alive(u))
        if ids == running and (not ids or (proc and proc.poll() is None)): return
        if proc: proc.terminate(); proc.wait(5); proc = None
        running = ids
        if ids and core.XRAY.exists():
            path = core.HOME / "share.json"
            path.write_text(json.dumps(config(ids))); path.chmod(0o600)
            proc = subprocess.Popen([core.XRAY, "run", "-c", path])

class Sub(BaseHTTPRequestHandler):
    def do_GET(self):
        from panel.models import Device
        u = Device.objects.filter(uid=self.path.strip("/")).first()
        if not u: return self.send_error(404)
        self.send_response(200)
        self.send_header("subscription-userinfo", f"upload=0; download={u.used}; total={u.quota}; expire={u.expire}")
        self.end_headers()
        self.wfile.write(base64.b64encode(link(u).encode()) if alive(u) else b"")

    def log_message(self, *a): pass

def loop():
    while True:
        try: tick()
        except Exception as e: print("share:", type(e).__name__)
        time.sleep(10)

def start():
    global SUB_PORT
    for port in range(SUB_PORT, SUB_PORT + 20):
        try:
            server = ThreadingHTTPServer(("0.0.0.0", port), Sub)
        except OSError:
            continue
        SUB_PORT = port
        threading.Thread(target=server.serve_forever, daemon=True).start()
        break
    else:
        print("share: no free port for subscription links")
    threading.Thread(target=loop, daemon=True).start()

def shutdown():
    global proc, running
    with lock:
        if proc: proc.terminate(); proc.wait(5)
        proc, running = None, []
