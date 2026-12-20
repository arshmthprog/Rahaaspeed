"""Aras-GP relay (MIT, third_party/aras) as a connection option: a local SOCKS5 upstream for Xray."""
import json, re, secrets, shutil, ssl, subprocess, sys, time
from pathlib import Path
from urllib.request import build_opener, ProxyHandler, HTTPSHandler
from engines import xray

SOURCE = Path(__file__).resolve().parent.parent / "third_party/aras"
RUN = xray.HOME / "aras"
SOCKS, HTTP = 11080, 11085
proc = None

def settings():
    try: return json.loads((RUN / "config.json").read_text())
    except OSError: return {}

def save(script_id, worker_url):
    script_id, worker_url = script_id.strip(), worker_url.strip().rstrip("/")
    if not re.fullmatch(r"[\w-]{20,200}", script_id): raise ValueError("bad Apps Script deployment ID")
    if not re.fullmatch(r"https://[\w.-]+\.[a-z]{2,}", worker_url): raise ValueError("Worker URL must look like https://name.workers.dev")
    shutil.copytree(SOURCE, RUN, dirs_exist_ok=True)  # the engine writes its CA next to its code
    RUN.chmod(0o700)
    cfg = json.loads((SOURCE / "config.example.json").read_text())
    cfg.update(script_id=script_id, worker_url=worker_url, auth_key=settings().get("auth_key") or secrets.token_urlsafe(32),
               listen_host="127.0.0.1", listen_port=HTTP, socks5_port=SOCKS, lan_sharing=False)
    (RUN / "config.json").write_text(json.dumps(cfg)); (RUN / "config.json").chmod(0o600)

def deploy_file(name):
    """Deployment scripts with this user's key filled in."""
    c = settings()
    if not c: raise ValueError("save the settings first")
    if name == "Code.gs":
        text = (SOURCE / "deploy/gas/Code.gs").read_text(encoding="utf-8")
        return text.replace('"STRONG_SECRET_KEY"', json.dumps(c["auth_key"]), 1).replace('"https://example.workers.dev"', json.dumps(c["worker_url"]), 1)
    if name == "worker.js":
        text = (SOURCE / "deploy/cloudflare-worker/worker.js").read_text(encoding="utf-8")
        return text.replace('"__ARAS_AUTH_KEY__"', json.dumps(c["auth_key"]), 1).replace('"myworker.workers.dev"', json.dumps(c["worker_url"][8:]), 1)
    if name == "ca.crt": return (RUN / "ca/ca.crt").read_text()
    raise ValueError("unknown file")

def stop():
    global proc
    if proc: proc.terminate(); proc.wait(5)
    proc = None

def start():
    global proc
    if not settings(): raise ValueError("save the Aras settings first")
    stop()
    shutil.copytree(SOURCE, RUN, dirs_exist_ok=True, ignore=shutil.ignore_patterns("config.json"))
    proc = subprocess.Popen([sys.executable, "main.py", "--config", "config.json", "--no-cert-check"], cwd=RUN)
    time.sleep(3)
    if proc.poll() is not None: raise ValueError("Aras engine exited; see the terminal")

def relay_works():
    context = ssl.create_default_context()
    context.load_verify_locations(RUN / "ca/ca.crt")
    opener = build_opener(ProxyHandler({"https": f"http://127.0.0.1:{HTTP}"}), HTTPSHandler(context=context))
    try: opener.open("https://api.ipify.org", timeout=30).close()
    except Exception: return False
    return True

def connect():
    start()
    link = f"socks://127.0.0.1:{SOCKS}#Aras-GP"
    xray.add(link)
    from panel.models import Server
    xray.connect(Server.objects.get(link=link).id)
    if not relay_works(): raise ValueError("Aras started but the relay did not answer; check the Script ID and Worker")
