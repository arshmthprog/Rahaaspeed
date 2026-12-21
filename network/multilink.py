"""Root side: source-based routing so each uplink really carries its own connections."""
import json
from network.gateway import run

BASE = 200  # routing tables and rule priorities 15200+

def links():
    """Interfaces that are up and have their own IPv4 default route."""
    out, seen = [], set()
    for r in json.loads(run("ip", "-j", "-4", "route", "show", "default")):
        dev, gw = r.get("dev"), r.get("gateway")
        addr = json.loads(run("ip", "-j", "-4", "addr", "show", "dev", dev))[0]["addr_info"]
        if addr and dev not in seen:
            seen.add(dev)
            out.append({"dev": dev, "ip": addr[0]["local"], "gw": gw})
    return out

def clear():
    for i in range(8):
        run("ip", "rule", "del", "pref", str(15200 + i), check=False)
        run("ip", "route", "flush", "table", str(BASE + i), check=False)

def apply(devs):
    clear()
    chosen = [x for x in links() if x["dev"] in devs][:8]
    if devs and len(chosen) < 2: raise ValueError("select at least two connected links")
    for i, x in enumerate(chosen):
        via = ["via", x["gw"]] if x["gw"] else []
        run("ip", "route", "replace", "default", *via, "dev", x["dev"], "table", str(BASE + i))
        run("ip", "rule", "add", "pref", str(15200 + i), "from", x["ip"], "lookup", str(BASE + i))
    return chosen
