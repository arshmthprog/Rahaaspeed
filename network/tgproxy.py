"""Password-protected SOCKS5 for Telegram on the LAN; its only exit is the active RahaSpeed tunnel."""
import json, secrets, subprocess
from urllib.parse import urlencode
from engines import xray
from network import share

proc = None

def config(save=None):
    from panel.models import Setting
    if save: Setting.objects.update_or_create(key="tgproxy", defaults={"value": save})
    row = Setting.objects.filter(key="tgproxy").first()
    return row.value if row else {"on": False, "port": 8444, "password": secrets.token_urlsafe(18)}

def build(c, listen):
    return {"log": {"loglevel": "warning"},
        "inbounds": [{"listen": listen, "port": c["port"], "protocol": "socks",
            "settings": {"auth": "password", "udp": False, "accounts": [{"user": "raha", "pass": c["password"]}]}}],
        "outbounds": [{"tag": "up", "protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": xray.SOCKS}]}},
            {"tag": "block", "protocol": "blackhole"}],
        "routing": {"rules": [
            {"type": "field", "ip": ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"], "outboundTag": "block"},
            {"type": "field", "source": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"], "outboundTag": "up"},
            {"type": "field", "network": "tcp", "outboundTag": "block"}]}}

def stop():
    global proc
    if proc: proc.terminate(); proc.wait(5)
    proc = None

def apply(c):
    global proc
    stop()
    if not c["on"]: return
    if not xray.XRAY.exists(): raise ValueError("install Xray first")
    path = xray.HOME / "tgproxy.json"
    path.write_text(json.dumps(build(c, share.lan_ip()))); path.chmod(0o600)
    proc = subprocess.Popen([xray.XRAY, "run", "-c", path])

def change(action, port=""):
    c = config()
    if port:
        if not 1024 <= int(port) <= 65535: raise ValueError("port must be 1024-65535")
        c["port"] = int(port)
    if action == "on": c["on"] = True
    elif action == "off": c["on"] = False
    elif action == "secret": c["password"] = secrets.token_urlsafe(18)
    apply(c)
    config(c)

def status():
    c = config()
    running = bool(proc and proc.poll() is None)
    out = subprocess.run(["ss", "-Htn", "state", "established", f"( sport = :{c['port']} )"], capture_output=True, text=True).stdout
    peers = {line.split()[-1].rsplit(":", 1)[0] for line in out.splitlines() if line.strip()}
    link = "tg://socks?" + urlencode({"server": share.lan_ip(), "port": c["port"], "user": "raha", "pass": c["password"]})
    return {**c, "running": running, "clients": len(peers), "link": link, "qr": share.qr_text(link), "vpn": bool(xray.active)}
