"""Root side of zapret: install nfqws from the official release and manage the nfqueue rule."""
import io, platform, re, subprocess, tarfile, time
from urllib.request import Request, build_opener, ProxyHandler
from network.gateway import run, core
from engines.zapret import PRESETS

API = "https://api.github.com/repos/bol-van/zapret/releases/latest"
BASE = "https://github.com/bol-van/zapret/releases/download"
BIN = core.HOME / "nfqws"
QNUM = "200"
ARCH = {"x86_64": "linux-x86_64", "aarch64": "linux-arm64", "armv7l": "linux-arm"}
proc = None

def fetch(url, proxy, limit):
    op = build_opener(ProxyHandler({"https": "http://127.0.0.1:10809"} if proxy else {}))
    with op.open(Request(url, headers={"User-Agent": "RahaSpeed"}), timeout=60) as r: return r.read(limit)

def install(proxy=False):
    """Download the release, check nfqws against the release's sha256sum.txt and install it root-owned."""
    import hashlib, json
    arch = ARCH.get(platform.machine())
    if not arch: raise ValueError("unsupported CPU: " + platform.machine())
    try: tag = json.loads(fetch(API, proxy, 1_000_000))["tag_name"]
    except Exception: raise ValueError("could not read the latest zapret release")
    if not re.fullmatch(r"v\d+(\.\d+)*", tag): raise ValueError("unexpected release tag")
    member = f"zapret-{tag}/binaries/{arch}/nfqws"
    try:
        data = fetch(f"{BASE}/{tag}/zapret-{tag}.tar.gz", proxy, 60_000_000)
        sums = fetch(f"{BASE}/{tag}/sha256sum.txt", proxy, 1_000_000).decode()
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as t: binary = t.extractfile(member).read()
    except Exception:
        raise ValueError("download failed")
    want = next((l.split()[0] for l in sums.splitlines() if l.endswith(" " + member)), "")
    if not want or hashlib.sha256(binary).hexdigest() != want: raise ValueError("checksum mismatch; nothing was installed")
    BIN.parent.mkdir(parents=True, exist_ok=True)
    BIN.write_bytes(binary); BIN.chmod(0o755)
    return tag

def off():
    global proc
    run("nft", "delete", "table", "inet", "raha_zapret", check=False)
    if proc: proc.terminate(); proc.wait(5)
    proc = None

def on(name):
    global proc
    if name not in PRESETS: raise ValueError("unknown preset")
    if not BIN.exists(): raise ValueError("install zapret first")
    off()
    proc = subprocess.Popen([str(BIN), f"--qnum={QNUM}", "--uid=65534:65534", "--filter-tcp=80,443", *PRESETS[name]],
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    time.sleep(0.6)
    if proc.poll() is not None:
        err = (proc.stderr.read() or "")[-150:]
        proc = None
        raise ValueError("nfqws did not start: " + err.strip())
    rules = f"""table inet raha_zapret {{
 chain out {{ type filter hook postrouting priority mangle;
  oifname "lo" return
  meta mark and 0x40000000 != 0 return
  tcp dport {{ 80, 443 }} ct original packets 1-6 queue num {QNUM} bypass
 }}
}}
"""
    try: run("nft", "-f", "-", data=rules)
    except Exception:
        off()
        raise ValueError("could not install the nfqueue rule (is nfnetlink_queue available?)")
