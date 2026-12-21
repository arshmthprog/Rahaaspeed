"""Read the last 20 posts of a source and import configs. All post content is untrusted."""
import html, ipaddress, json, re, socket
from urllib.parse import urlsplit
from urllib.request import Request, urlopen, build_opener, HTTPRedirectHandler
from django.utils import timezone
from engines import xray
from panel.models import Server, Source, Setting
from . import codec

LINK = re.compile(r"(?:vless|vmess|trojan|ss)://[^\s<>\"'`]+|RAHA1:[A-Za-z0-9_=-]+|https://[^\s<>\"'`]+")

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *a): return None

def public(host):
    try: return all(ipaddress.ip_address(a[4][0]).is_global for a in socket.getaddrinfo(host, None))
    except (OSError, ValueError): return False

def telegram(link):
    m = re.fullmatch(r"(?:https?://)?(?:t\.me/(?:s/)?|@)([A-Za-z]\w{3,31})/?", link)
    if not m: raise ValueError("use a public channel link like t.me/name")
    with urlopen(Request(f"https://t.me/s/{m[1]}", headers={"User-Agent": "RahaSpeed"}), timeout=20) as r:
        return posts(r.read(3_000_000).decode("utf-8", "replace"))

def posts(page):
    out = []
    for chunk in page.split('data-post="')[1:][-20:]:
        date = re.search(r'datetime="([^"]+)"', chunk)
        text = html.unescape(re.sub(r"<[^>]+>", "", re.sub(r"<br\s*/?>", "\n", chunk)))
        out.append((date[1][:16] if date else "", text))
    if not out: raise ValueError("no public posts: private, a group, or preview disabled")
    return out

def bale(link):
    """Official bot API: only chats where the user's own bot is a member or admin."""
    token = Setting.objects.filter(key="bale_token").first()
    if not token: raise ValueError("add your Bale bot token first")
    try:
        with urlopen(f"https://tapi.bale.ai/bot{token.value}/getUpdates", timeout=20) as r: updates = json.load(r)["result"]
    except Exception:
        raise ValueError("Bale API request failed; check the token")  # never echo the URL
    name, out = link.rstrip("/").split("/")[-1].lstrip("@").lower(), []
    for u in updates:
        m = u.get("channel_post") or u.get("message") or {}
        if str(m.get("chat", {}).get("username", "")).lower() == name:
            out.append((str(m.get("date", "")), m.get("text") or m.get("caption") or ""))
    if not out: raise ValueError("no posts received; add your bot to this chat as admin")
    return out[-20:]

def store(line, origin, date):
    try: name, host, port, outbound = xray.parse(line)
    except Exception: return 0
    if not public(host): return 0
    if any(xray.parse(s.link)[3] == outbound for s in Server.objects.filter(host=host, port=port)): return 0
    Server.objects.create(link=line, name=f"{name[:150]} · {origin} {date}", host=host, port=port, sub=origin)
    return 1

def run(source, passphrase=""):
    try:
        found = 0
        items = (telegram if source.kind == "telegram" else bale)(source.link)
        origin, fetched = f"{source.kind}:{source.link.rstrip('/').split('/')[-1]}", 0
        for date, text in items:
            for item in LINK.findall(text):
                if item.startswith("RAHA1:"):
                    if not passphrase: continue
                    try: item = codec.decode(item, passphrase)
                    except ValueError: continue
                if not item.startswith("https://"):
                    found += store(item, origin, date)
                    continue
                if fetched >= 5 or "sub" not in item.lower() or not public(urlsplit(item).hostname or ""): continue
                fetched += 1
                try:
                    with build_opener(NoRedirect).open(Request(item, headers={"User-Agent": "v2rayNG"}), timeout=15) as r: raw = r.read(1_000_000).decode()
                    raw = raw if "://" in raw else xray.b64("".join(raw.split()))
                    found += sum(store(x, origin, date) for x in raw.split()[:200])
                except Exception:
                    continue
        source.posts, source.found, source.status = len(items), found, "ok"
    except Exception as e:
        source.status = str(e)[:150] if isinstance(e, ValueError) else type(e).__name__
    source.checked = timezone.now()
    source.save()
    xray.log(f"collect {source.kind}: {source.status}, +{source.found}")
