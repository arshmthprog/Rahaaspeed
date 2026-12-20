"""Root side: LAN device list, per-device traffic counters and blocking (nftables)."""
import ipaddress, json, socket, time
from network.gateway import run, lan

seen = {}
TABLE = """table ip raha_dev {{
 set blocked {{ type ipv4_addr; }}
 set up {{ type ipv4_addr; size 1024; flags dynamic; counter; }}
 set down {{ type ipv4_addr; size 1024; flags dynamic; counter; }}
 chain pre {{ type filter hook prerouting priority -160;
  iifname "{dev}" ip saddr @blocked drop
  iifname "{dev}" ip saddr {net} update @up {{ ip saddr }}
 }}
 chain out {{ type filter hook output priority 0;
  oifname "{dev}" ip daddr {net} update @down {{ ip daddr }}
 }}
}}
"""

def devices(blocked):
    dev, me, net = lan()
    router = json.loads(run("ip", "-j", "-4", "route", "show", "default"))[0].get("gateway")
    ok = lambda ip: ipaddress.ip_address(ip) in net and ip not in (me, router, str(net.broadcast_address))
    if not run("nft", "list", "table", "ip", "raha_dev", check=False):
        run("nft", "-f", "-", data=TABLE.format(dev=dev, net=net))
    blocked = [ip for ip in blocked if ok(ip)]
    batch = "flush set ip raha_dev blocked\n"
    if blocked: batch += "add element ip raha_dev blocked { " + ", ".join(blocked) + " }\n"
    run("nft", "-f", "-", data=batch)
    use = {"up": {}, "down": {}}
    for item in json.loads(run("nft", "-j", "list", "table", "ip", "raha_dev"))["nftables"]:
        s = item.get("set")
        if s and s["name"] in use:
            for e in s.get("elem", []):
                use[s["name"]][e["elem"]["val"]] = e["elem"]["counter"]["bytes"]
    macs = {n["dst"]: n.get("lladdr", "") for n in json.loads(run("ip", "-j", "-4", "neigh", "show", "dev", dev)) if n.get("lladdr")}
    out = []
    for ip in sorted(set(macs) | set(use["up"]) | set(blocked), key=ipaddress.ip_address):
        if not ok(ip): continue
        try: name = socket.gethostbyaddr(ip)[0]
        except OSError: name = ""
        out.append({"ip": ip, "mac": macs.get(ip, ""), "name": name, "blocked": ip in blocked,
            "up": round(use["up"].get(ip, 0) / 1e6, 1), "down": round(use["down"].get(ip, 0) / 1e6, 1),
            "since": time.strftime("%H:%M", time.localtime(seen.setdefault(ip, time.time())))})
    return out
