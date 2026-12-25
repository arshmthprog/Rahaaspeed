"""Import links from a text file or a QR code image (needs zbarimg)."""
import shutil, subprocess, tempfile
from urllib.parse import quote, urlencode
from engines import xray

def from_upload(f):
    if f.size > 5_000_000: raise ValueError("file is too large")
    data = f.read()
    if data.startswith((b"\x89PNG", b"\xff\xd8")):
        if not shutil.which("zbarimg"): raise ValueError("zbarimg is not installed")
        with tempfile.NamedTemporaryFile() as tmp:
            tmp.write(data); tmp.flush()
            data = subprocess.run(["zbarimg", "--quiet", "--raw", tmp.name], capture_output=True, timeout=15).stdout
        if not data: raise ValueError("no QR code found")
    text = data.decode("utf-8-sig", "replace")
    if "[Interface]" in text and "[Peer]" in text: text = wireguard(text)
    try: n = xray.add(text)
    except UnicodeDecodeError: raise ValueError("not a text file or PNG/JPEG image")
    if not n: raise ValueError("no new supported link found")
    return n

def wireguard(text):
    """A WireGuard .conf file (for example from a VPN provider's config generator) as a wireguard:// link."""
    cfg, section = {"Interface": {}, "Peer": {}}, None
    for line in text.splitlines():
        line = line.split("#")[0].strip()
        if line.startswith("["): section = line.strip("[]").strip().title(); continue
        if "=" in line and section in cfg and not cfg[section].get(line.split("=", 1)[0].strip().lower()):
            key, value = line.split("=", 1)
            cfg[section][key.strip().lower()] = value.strip()
    i, p = cfg["Interface"], cfg["Peer"]
    if not all((i.get("privatekey"), i.get("address"), p.get("publickey"), p.get("endpoint"))): raise ValueError("incomplete WireGuard file")
    host, port = p["endpoint"].rsplit(":", 1)
    q = {"publickey": p["publickey"], "address": i["address"].replace(" ", ""), "mtu": i.get("mtu", "1280")}
    if p.get("presharedkey"): q["presharedkey"] = p["presharedkey"]
    return f"wireguard://{quote(i['privatekey'], safe='')}@{host.strip('[]')}:{port}?{urlencode(q)}#WireGuard-{quote(host.strip('[]'))}"
