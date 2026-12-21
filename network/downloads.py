"""Download manager on top of aria2 (segments, resume, queue). Route 'vpn' uses the local Xray HTTP proxy."""
import os, secrets, shutil, subprocess, threading, time, xmlrpc.client
from pathlib import Path
from engines import xray

PORT, SECRET = 6810, secrets.token_urlsafe(24)
FOLDER = Path.home() / "Downloads/RahaSpeed"
proc = None
interfaces = []  # uplinks used together for direct downloads
lock = threading.Lock()

def rpc(method, *args):
    start()
    api = xmlrpc.client.ServerProxy(f"http://127.0.0.1:{PORT}/rpc")
    return getattr(api.aria2, method)("token:" + SECRET, *args)

def start():
    global proc
    with lock:
        if proc and proc.poll() is None: return
        if not shutil.which("aria2c"): raise ValueError("aria2 is not installed")
        FOLDER.mkdir(parents=True, exist_ok=True)
        session = xray.HOME / "aria2.session"
        session.touch(mode=0o600)
        conf = xray.HOME / "aria2.conf"  # keeps the secret out of the process list
        conf.touch(mode=0o600)
        conf.write_text(f"rpc-secret={SECRET}\n")
        env = {k: v for k, v in os.environ.items() if not k.lower().endswith("_proxy")}
        proc = subprocess.Popen(["aria2c", f"--conf-path={conf}", "--enable-rpc", f"--rpc-listen-port={PORT}", f"--dir={FOLDER}",
            f"--input-file={session}", f"--save-session={session}", "--save-session-interval=10", "--continue=true",
            "--max-concurrent-downloads=3", "--min-split-size=1M", "--quiet=true"]
            + ([f"--multiple-interface={','.join(interfaces)}"] if interfaces else []), env=env)
        time.sleep(0.8)

def add(url, route, parts=8, limit=0, sha256="", at=""):
    url, sha256 = url.strip(), sha256.strip().lower()
    if not url.startswith(("http://", "https://", "ftp://")): raise ValueError("only http, https and ftp links")
    parts = max(1, min(int(parts or 8), 16))
    opts = {"split": str(parts), "max-connection-per-server": str(parts), "max-download-limit": f"{max(0, int(limit or 0))}K",
            "all-proxy": f"http://127.0.0.1:{xray.HTTP}" if route == "vpn" else ""}
    if sha256:
        if len(sha256) != 64 or any(c not in "0123456789abcdef" for c in sha256): raise ValueError("bad SHA-256")
        opts["checksum"] = "sha-256=" + sha256
    if at:  # local HH:MM, next occurrence
        h, m = map(int, at.split(":"))
        now = time.localtime()
        when = time.mktime((now.tm_year, now.tm_mon, now.tm_mday, h, m, 0, 0, 0, -1))
        if when <= time.time(): when += 86400
        opts["pause"] = "true"
    if interfaces and route == "vpn": raise ValueError("turn multi-link off to download through VPN")
    gid = rpc("addUri", [url], opts)
    if at: schedule(gid, when)
    return gid

def schedule(gid=None, when=None):
    from panel.models import Setting
    row, _ = Setting.objects.get_or_create(key="schedule", defaults={"value": {}})
    if gid:
        row.value[gid] = when
        row.save()
    return row

def control(action, gid):
    rpc({"pause": "pause", "resume": "unpause", "cancel": "remove", "clear": "removeDownloadResult"}[action], gid)

def listing():
    items = rpc("tellActive") + rpc("tellWaiting", 0, 100) + rpc("tellStopped", 0, 100)
    out = []
    for d in items:
        total, done, speed = int(d["totalLength"]), int(d["completedLength"]), int(d["downloadSpeed"])
        files = d.get("files") or [{}]
        uris = files[0].get("uris") or [{}]
        out.append({"gid": d["gid"], "name": Path(files[0].get("path") or uris[0].get("uri", "")).name, "status": d["status"],
            "percent": done * 100 // total if total else 0, "speed": speed, "left": total - done,
            "eta": (total - done) // speed if speed else None, "parts": int(d.get("connections", 0)),
            "error": d.get("errorMessage", "")})
    return out

def watch():
    """Start scheduled downloads."""
    while True:
        try:
            row = schedule()
            for gid, when in list(row.value.items()):
                if time.time() >= when:
                    del row.value[gid]; row.save()
                    control("resume", gid)
        except Exception as e:
            print("downloads:", type(e).__name__)
        time.sleep(15)

def use_interfaces(devs):
    global interfaces, proc
    if any(d["all-proxy"] for d in map(lambda x: rpc("getOption", x["gid"]), rpc("tellActive"))) and devs:
        raise ValueError("pause VPN downloads first")
    shutdown()
    proc, interfaces = None, devs
    start()

def boot():
    if shutil.which("aria2c"): start()
    threading.Thread(target=watch, daemon=True).start()

def shutdown():
    if proc and proc.poll() is None:
        try: rpc("saveSession"); rpc("shutdown"); proc.wait(5)
        except Exception: proc.terminate()
