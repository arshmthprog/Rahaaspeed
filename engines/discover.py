"""Find open SOCKS5 proxies (no password) on the local network, e.g. a phone sharing its VPN."""
import asyncio, ipaddress, json, subprocess
from engines import xray

COMMON = (1080, 1081, 10808, 10809, 2080, 7890, 8086, 8087, 9050)

async def probe(host, port, gate):
    async with gate:
        writer = None
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), 0.6)
            writer.write(b"\x05\x01\x00")
            if await asyncio.wait_for(reader.readexactly(2), 0.8) == b"\x05\x00": return host, port
        except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError):
            pass
        finally:
            if writer: writer.close()

async def scan(targets):
    gate = asyncio.Semaphore(400)
    return [r for r in await asyncio.gather(*(probe(h, p, gate) for h, p in targets)) if r]

def ip_json(*args):
    return json.loads(subprocess.run(["ip", "-j", "-4", *args], capture_output=True, text=True, timeout=5).stdout or "[]")

def targets():
    """All ports on the default gateway (a hotspot phone), common ports on other neighbours."""
    gateways = {r["gateway"] for r in ip_json("route", "show", "default") if "gateway" in r}
    others = {n["dst"] for n in ip_json("neigh") if n.get("lladdr")} - gateways
    private = lambda h: ipaddress.ip_address(h).is_private
    return [(h, p) for h in gateways if private(h) for p in range(1024, 65536)] + \
           [(h, p) for h in list(others)[:64] if private(h) for p in COMMON]

def connect_phone():
    for host, port in asyncio.run(scan(targets()))[:5]:
        link = f"socks://{host}:{port}#phone-{host}"
        xray.add(link)
        from panel.models import Server
        xray.connect(Server.objects.get(link=link).id)
        if xray.verify() is not None: return
        xray.stop()
    raise ValueError("no working proxy found: connect to the phone hotspot and enable Share proxy on network")
