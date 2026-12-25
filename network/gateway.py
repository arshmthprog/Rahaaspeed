#!/usr/bin/env python3
"""LAN gateway: send chosen devices through RahaSpeed (TPROXY). Root only.
  Controlled by the web panel through a private pipe.
"""
import ipaddress, json, os, signal, subprocess, sys
from pathlib import Path

if os.geteuid(): sys.exit("run with sudo")
os.environ["HOME"] = "/var/lib/rahaaspeed-gw"  # root-owned copy of Xray
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from engines import xray as core

PORT, MARK, TABLE, PREF = 12345, "0x51", "151", "15100"

def run(*cmd, check=True, data=None):
    return subprocess.run(cmd, check=check, input=data, text=True, capture_output=True).stdout

def off():
    run("nft", "delete", "table", "ip", "raha_gw", check=False)
    run("ip", "rule", "del", "pref", PREF, check=False)
    run("ip", "route", "flush", "table", TABLE, check=False)

def lan():
    dev = json.loads(run("ip", "-j", "-4", "route", "show", "default"))[0]["dev"]
    a = json.loads(run("ip", "-j", "-4", "addr", "show", "dev", dev))[0]["addr_info"][0]
    return dev, a["local"], ipaddress.ip_network(f"{a['local']}/{a['prefixlen']}", strict=False)

def rules(dev, me, net, clients):
    src = str(net) if clients == ["all"] else None
    if not src:
        for c in clients:
            if ipaddress.ip_address(c) not in net or c == me: raise ValueError(f"bad client: {c}")
        src = "{ " + ", ".join(clients) + " }"
    m = f'iifname "{dev}" ip saddr {src} ip saddr != {me}'
    tp = f"tproxy to :{PORT} meta mark set {MARK} accept"
    return f"""table ip raha_gw {{
 chain pre {{ type filter hook prerouting priority mangle;
  {m} ip daddr {{ 224.0.0.0/4, 255.255.255.255 }} return
  {m} meta l4proto {{ tcp, udp }} th dport 53 {tp}
  {m} ip daddr {net} return
  {m} meta l4proto {{ tcp, udp }} {tp}
 }}
 chain leak {{ type filter hook forward priority -5;
  {m} ip daddr != {net} drop
 }}
}}
"""

CONFIG = {
    "log": {"loglevel": "warning"},
    "dns": {"servers": ["tcp://1.1.1.1"]},
    "inbounds": [{"tag": "gw", "port": PORT, "protocol": "dokodemo-door",
        "settings": {"network": "tcp,udp", "followRedirect": True},
        "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
        "streamSettings": {"sockopt": {"tproxy": "tproxy"}}}],
    "outbounds": [
        {"tag": "up", "protocol": "socks", "settings": {"address": "127.0.0.1", "port": core.SOCKS}},
        {"tag": "dns-out", "protocol": "dns"}],
    "routing": {"rules": [{"type": "field", "inboundTag": ["gw"], "port": "53", "outboundTag": "dns-out"}]},
}

def start(clients):
    if not core.XRAY.exists():
        print("Downloading Xray...")
        core.install_xray()
    dev, me, net = lan()
    text = rules(dev, me, net, clients)
    path = core.HOME / "gateway.json"
    path.write_text(json.dumps(CONFIG))
    run(str(core.XRAY), "run", "-test", "-c", str(path))
    off()
    run("nft", "-f", "-", data=text)
    run("ip", "route", "add", "local", "0.0.0.0/0", "dev", "lo", "table", TABLE)
    run("ip", "rule", "add", "pref", PREF, "fwmark", MARK, "lookup", TABLE)
    return me, subprocess.Popen([str(core.XRAY), "run", "-c", str(path)])

def serve(conn):
    """Root side: accepts only ('start', [ips]) and ('off', None)."""
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    proc = None
    while True:
        try: cmd, arg = conn.recv()
        except EOFError: break
        try:
            if cmd == "update":
                from network import updater
                conn.send((True, updater.install(arg["tag"], arg["proxy"])))
                continue
            if cmd in ("zapret_install", "zapret_on", "zapret_off"):
                from network import zapretd
                result = zapretd.install(arg) if cmd == "zapret_install" else zapretd.on(arg) if cmd == "zapret_on" else zapretd.off()
                conn.send((True, result or ""))
                continue
            if cmd in ("tun", "tun_off"):
                from network import tun
                tun.on(arg) if cmd == "tun" else tun.off()
                conn.send((True, ""))
                continue
            if cmd in ("links", "multi"):
                from network import multilink
                conn.send((True, multilink.links() if cmd == "links" else multilink.apply(arg)))
                continue
            if cmd == "devices":
                from network import devices
                conn.send((True, devices.devices(arg)))
                continue
            if proc: proc.terminate(); proc.wait(5); proc = None
            me = ""
            if cmd == "start": me, proc = start(arg)
            elif cmd == "off": off()
            conn.send((True, me))
        except Exception as e:
            conn.send((False, str(e)[:200]))
    if proc: proc.terminate()
    from network import tun, zapretd
    tun.close()
    zapretd.off()
