"""Root side: send the whole laptop through RahaSpeed with an Xray TUN device.

RahaSpeed's own processes run with the `rahaaspeed` group and bypass the TUN, which prevents loops.
The blackhole route keeps traffic blocked if the TUN process dies.
"""
import grp, json, re, subprocess, time
from network.gateway import run, core

DEV, MARK, TABLE, PREF, GROUP = "raha0", "0x52", "152", "15300", "rahaaspeed"
proc, strict = None, False

def config(domains):
    direct = [f"full:{d}" for d in domains if re.fullmatch(r"[A-Za-z0-9.-]{1,253}", d) and re.search("[A-Za-z]", d)]
    servers = ["tcp://1.1.1.1"]
    if direct: servers.insert(0, {"address": "tcp+local://1.1.1.1", "domains": direct, "skipFallback": True})
    return {"log": {"loglevel": "warning"}, "dns": {"servers": servers},
        "inbounds": [{"tag": "tun", "port": 0, "protocol": "tun", "settings": {"name": DEV, "MTU": 1500},
            "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]}}],
        "outbounds": [{"tag": "up", "protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": core.SOCKS}]}},
            {"tag": "dns-out", "protocol": "dns"}],
        "routing": {"rules": [{"type": "field", "inboundTag": ["tun"], "port": "53", "outboundTag": "dns-out"}]}}

def rules(gid):
    return f"""table inet raha_tun {{
 chain out {{ type route hook output priority mangle;
  meta skgid {gid} return
  oifname "lo" return
  meta nfproto ipv6 ip6 daddr != {{ ::1, fe80::/10, ff00::/8 }} drop
  ip daddr 127.0.0.0/8 return
  meta l4proto {{ tcp, udp }} th dport 53 meta mark set {MARK} return
  ip daddr {{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255 }} return
  meta nfproto ipv4 meta mark set {MARK}
 }}
}}
"""

def off():
    global proc
    run("nft", "delete", "table", "inet", "raha_tun", check=False)
    run("ip", "rule", "del", "pref", PREF, check=False)
    run("ip", "route", "flush", "table", TABLE, check=False)
    if proc: proc.terminate(); proc.wait(5)
    proc = None

def on(options):
    global proc, strict
    off()
    strict = bool(options.get("strict"))
    try: gid = grp.getgrnam(GROUP).gr_gid
    except KeyError: raise ValueError("run scripts/install.sh again")
    if not core.XRAY.exists(): core.install_xray()
    path = core.HOME / "tun.json"
    path.write_text(json.dumps(config(options.get("domains", []))))
    proc = subprocess.Popen([str(core.XRAY), "run", "-c", str(path)], group=gid)
    try:
        for _ in range(50):
            if proc.poll() is None and run("ip", "link", "show", DEV, check=False): break
            time.sleep(0.1)
        else:
            raise ValueError("this Xray version could not create the TUN device; update Xray")
        run("ip", "addr", "replace", "172.19.0.1/30", "dev", DEV)
        run("ip", "link", "set", DEV, "up")
        run("sysctl", "-w", f"net.ipv4.conf.{DEV}.rp_filter=0", check=False)
        run("sysctl", "-w", "net.ipv4.conf.all.rp_filter=2", check=False)
        run("ip", "route", "add", "default", "dev", DEV, "table", TABLE, "metric", "10")
        run("ip", "route", "add", "blackhole", "default", "table", TABLE, "metric", "100")
        run("ip", "rule", "add", "pref", PREF, "fwmark", MARK, "lookup", TABLE)
        run("nft", "-f", "-", data=rules(gid))
    except Exception:
        off()
        raise

def close():
    """Panel exit: release the network unless the kill switch is on."""
    if not strict: off()
