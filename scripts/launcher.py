#!/usr/bin/env python3
"""sudo rahaaspeed: fork the root helper, drop privileges, serve the panel."""
from pathlib import Path as _P
VERSION = (_P(__file__).resolve().parent.parent / "VERSION").read_text().strip()
import grp, os, pwd, secrets, sys, threading, webbrowser
from pathlib import Path
from wsgiref.simple_server import make_server

if "--version" in __import__("sys").argv:
    print("RahaSpeed", VERSION)
    raise SystemExit
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from network import bridge

if os.geteuid() == 0:
    name = os.environ.get("SUDO_USER") or os.environ.get("RAHA_USER")
    if not name or name == "root": sys.exit("Run with sudo from a normal user account (or set RAHA_USER in the service).")
    u = pwd.getpwnam(name)
    from multiprocessing import Pipe
    bridge.helper, child = Pipe()
    if os.fork() == 0:
        bridge.helper.close()
        from network import gateway
        gateway.serve(child)
        os._exit(0)
    child.close()
    try: gid = grp.getgrnam("rahaaspeed").gr_gid  # lets the TUN rules recognise our own traffic
    except KeyError: gid = u.pw_gid
    os.initgroups(name, u.pw_gid); os.setgid(gid); os.setuid(u.pw_uid)
    os.environ["HOME"] = u.pw_dir

key = os.environ["RAHA_KEY"] = secrets.token_urlsafe(24)
from config.wsgi import application
from django.core.management import call_command
from engines import xray
from network import share, downloads

call_command("migrate", verbosity=0)
os.chmod(xray.HOME / "data.db", 0o600)
server = make_server("127.0.0.1", 8787, application)
share.start()
downloads.boot()
from network import tgproxy
try: tgproxy.apply(tgproxy.config())
except Exception as e: print("telegram proxy:", type(e).__name__)
threading.Thread(target=xray.watchdog, daemon=True).start()
url = "http://127.0.0.1:8787/?key=" + key
print("RahaSpeed:", url)
if not os.environ.get("RAHA_NO_BROWSER"): webbrowser.open(url)
try: server.serve_forever()
except KeyboardInterrupt: pass
finally:
    from engines import aras
    aras.stop(); tgproxy.stop(); xray.stop(); share.shutdown(); downloads.shutdown()
