"""Anti-DPI with zapret (nfqws, MIT). Presets live here so the unprivileged panel and the root helper share them.

Binary download, install and nfqueue rules happen in the root helper (network/zapretd.py).
"""
import threading, time
from urllib.request import Request, build_opener, ProxyHandler
from engines import xray

PRESETS = {
    "fake-split": ["--dpi-desync=fake,split2", "--dpi-desync-ttl=5", "--dpi-desync-fooling=md5sig"],
    "fake-disorder": ["--dpi-desync=fake,disorder2", "--dpi-desync-ttl=6", "--dpi-desync-fooling=md5sig"],
    "split": ["--dpi-desync=split2", "--dpi-desync-split-pos=1"],
    "multi-split": ["--dpi-desync=multisplit", "--dpi-desync-split-pos=1,3"],
}
TEST_URL = "https://www.youtube.com/"
state = {"running": False, "log": [], "active": ""}

def reachable():
    """A direct request (no proxy): milliseconds, or None."""
    t = time.monotonic()
    try: build_opener(ProxyHandler({})).open(Request(TEST_URL, headers={"User-Agent": "Mozilla/5.0"}), timeout=7).close()
    except Exception: return None
    return round((time.monotonic() - t) * 1000)

def auto():
    """Try each preset on this network and keep the first that opens the test site."""
    from network import bridge
    log = state["log"]
    log.clear()
    state["running"] = True
    try:
        if xray.active: raise ValueError("disconnect the VPN first: the test must use the direct connection")
        if bridge.tun_on: raise ValueError("turn TUN mode off first")
        bridge.call("zapret_off")
        ms = reachable()
        log.append(f"without zapret: {'reachable, ' + str(ms) + ' ms (no DPI block seen)' if ms else 'blocked'}")
        if ms: state["active"] = ""; return
        for name in PRESETS:
            bridge.call("zapret_on", name)
            time.sleep(1)
            ms = reachable()
            log.append(f"{'OK ' if ms else 'no '} {name}")
            if ms:
                state["active"] = name
                log.append(f"enabled: {name}")
                return
        bridge.call("zapret_off")
        log.append("no preset worked on this network")
    except Exception as e:
        log.append("error: " + (str(e)[:150] if isinstance(e, ValueError) else type(e).__name__))
    finally:
        state["running"] = False

def auto_async():
    if state["running"]: raise ValueError("a search is already running")
    threading.Thread(target=auto, daemon=True).start()
