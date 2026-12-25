import ipaddress, secrets, time
from django.conf import settings
from django.http import HttpResponseForbidden, HttpResponseRedirect, JsonResponse, HttpResponse
from django.shortcuts import render, redirect
from engines import xray, importer, manager, discover, offline, aras
from collector import collect, codec
from network import bridge, netmap, share, downloads, monitor, tgproxy, updater
from engines import zapret
from .models import Source, Setting, Event, Server, Subscription, Device, BlockedIP

def act(p, files=None):
    a = p["action"]
    xray.mode = p.get("mode", xray.mode)
    if a == "add": xray.add(p["text"])
    elif a == "import":
        if not files or "file" not in files: raise ValueError("choose a file")
        importer.from_upload(files["file"])
    elif a == "stage":
        if not files or "file" not in files: raise ValueError("choose a file")
        offline.stage(files["file"], p.get("sha", ""))
    elif a == "offline_install":
        if bridge.gateway_ip: raise ValueError("turn the gateway off first")
        xray.stop(); share.shutdown(); tgproxy.stop(); offline.install()
    elif a == "offline_cancel": offline.staged.clear()
    elif a in ("tg_on", "tg_off", "tg_secret"): tgproxy.change(a[3:], p.get("port", ""))
    elif a == "aras_save": aras.save(p["script_id"], p["worker_url"])
    elif a == "aras_connect": aras.connect()
    elif a == "aras_stop":
        xray.stop(); aras.stop()
    elif a == "power":
        if p.get("id"):
            xray.connect(int(p["id"]))
            if xray.verify() is None: raise ValueError("no traffic passes through this server")
        else: xray.smart()
    elif a == "code_import":
        if not xray.add(codec.decode(p["code"], p["passphrase"])): raise ValueError("no new server in this code")
    elif a == "chain_manual":
        ids = [int(p[k]) for k in ("h1", "h2", "h3") if p.get(k)]
        if len(ids) < 2: raise ValueError("choose at least two hops")
        xray.connect(ids)
        if xray.verify() is None:
            xray.stop()
            raise ValueError("this chain passes no traffic")
    elif a == "chain_auto": xray.chain_auto_async(p.get("minutes", 2))
    elif a == "update_check":
        info = updater.check(bool(xray.active), force=True)
        raise ValueError(f"v{info['current']} → {info['tag']}" if info["new"] else f"up to date (v{info['current']})")
    elif a == "update_install":
        info = updater.check(bool(xray.active))
        if not info["new"]: raise ValueError("already up to date")
        done = bridge.call("update", {"tag": info["tag"], "proxy": bool(xray.active)})
        raise ValueError(f"updated to v{done}: restart RahaSpeed to use it")
    elif a == "zapret_install": raise ValueError("zapret " + bridge.call("zapret_install", bool(xray.active)) + " installed")
    elif a == "zapret_auto": zapret.auto_async()
    elif a == "zapret_on":
        if p.get("preset") not in zapret.PRESETS: raise ValueError("unknown preset")
        bridge.call("zapret_on", p["preset"]); zapret.state["active"] = p["preset"]
    elif a == "zapret_off":
        bridge.call("zapret_off"); zapret.state["active"] = ""
    elif a == "phone": discover.connect_phone()
    elif a == "updates": raise ValueError(manager.check_updates())
    elif a == "source_add":
        link = p["link"].strip()[:200]
        Source.objects.get_or_create(link=link, defaults={"kind": "telegram"})
    elif a == "source_run":
        for s in Source.objects.filter(enabled=True): collect.run(s, p.get("passphrase", ""))
    elif a == "source_toggle":
        s = Source.objects.get(id=p["id"]); s.enabled = not s.enabled; s.save()
    elif a == "source_delete": Source.objects.filter(id=p["id"]).delete()
    elif a == "encode": raise ValueError(codec.encode(p["url"].strip(), p["passphrase"], p["days"]))
    elif a == "prune":
        xray.test_all()
        Server.objects.filter(score=None, sub__in=[s.sub for s in Server.objects.all() if s.sub.startswith("telegram:")]).exclude(id=xray.active).delete()
    elif a == "rollback":
        if bridge.gateway_ip: raise ValueError("turn the gateway off first")
        xray.stop(); share.shutdown(); xray.rollback()
    elif a == "install":
        xray.stop(); share.shutdown(); xray.install_async()
    elif a == "remove_engine":
        if bridge.gateway_ip: raise ValueError("turn the gateway off first")
        xray.stop(); share.shutdown(); xray.XRAY.unlink(missing_ok=True)
    elif a == "test": xray.test_all()
    elif a == "stop":
        xray.stop()
        if bridge.tun_on and not bridge.tun_strict: bridge.call("tun_off")
    elif a == "tun_on":
        if not xray.active: raise ValueError("connect to a server first")
        domains = [s.host for s in Server.objects.all()] + ["www.google.com", "script.google.com"]
        bridge.call("tun", {"domains": domains, "strict": "strict" in p})
    elif a == "tun_off": bridge.call("tun_off")
    elif a == "smart":
        xray.smart()
    elif a == "connect":
        xray.connect(int(p["id"]))
        if xray.verify() is None: raise ValueError("Xray started but no traffic passes through this server")
    elif a == "check":
        ms = xray.verify() if xray.active else None
        raise ValueError(f"OK: {ms} ms" if ms is not None else "no traffic passes through the tunnel")
    elif a == "delete":
        if int(p["id"]) == xray.active: xray.stop()
        Server.objects.filter(id=p["id"]).delete()
    elif a in ("sub_update", "sub_delete"):
        sub = Subscription.objects.get(id=p["sid"])
        if a == "sub_update": xray.add(sub.url)
        else:
            old = Server.objects.filter(sub=sub.url)
            if old.filter(id=xray.active).exists(): xray.stop()
            old.delete(); sub.delete()
    elif a == "split":
        old = xray.split()
        xray.split({"mode": p["split_mode"], "items": p["items"][:4000], "iran": "iran" in p})
        try:
            if xray.active: xray.connect(xray.active)
        except Exception:
            xray.split(old)
            raise
    elif a == "gw_on":
        if not xray.active: raise ValueError("connect to a server first")
        bridge.call("start", p["ips"].replace(",", " ").split())
    elif a == "gw_off": bridge.call("off")
    elif a == "multi_on":
        devs = [x["dev"] for x in bridge.call("multi", p.getlist("dev"))]
        downloads.use_interfaces(devs)
    elif a == "multi_off":
        bridge.call("multi", [])
        downloads.use_interfaces([])
    elif a == "quality":
        raise ValueError(" | ".join(monitor.quality(x["dev"]) for x in monitor.counters()[:4]))
    elif a == "egress":
        raise ValueError(f"VPN: {xray.public_ip(True)} | Direct: {xray.public_ip(False)}")
    elif a == "user_add": share.add(p["name"], p["gb"], p["days"])
    elif a == "user_del": share.remove(p["uid"])
    elif a == "block": BlockedIP.objects.get_or_create(ip=str(ipaddress.IPv4Address(p["ip"])))
    elif a == "unblock": BlockedIP.objects.filter(ip=p["ip"]).delete()

def allowed(request):
    return secrets.compare_digest(request.COOKIES.get("raha_key", "").encode(), settings.PANEL_KEY.encode())

def stats(request):
    if not allowed(request): return HttpResponseForbidden()
    return JsonResponse({**xray.traffic(), **xray.progress, "chain": xray.chain_state, "zapret": zapret.state})

def ip(request):
    if not allowed(request): return HttpResponseForbidden()
    return JsonResponse({"ip": xray.public_ip(True)})

def link_api(request):
    if not allowed(request): return HttpResponseForbidden()
    return JsonResponse({"links": monitor.counters()})

def download_api(request):
    if not allowed(request): return HttpResponseForbidden()
    error = ""
    try:
        p = request.POST
        if request.method == "POST":
            if p["action"] == "add":
                if p["route"] == "vpn" and not xray.active: raise ValueError("connect to a server first")
                downloads.add(p["url"], p["route"], p["parts"], p["limit"], p["sha256"], p["at"])
            else: downloads.control(p["action"], p["gid"])
        return JsonResponse({"items": downloads.listing(), "error": ""})
    except Exception as e:
        error = str(e)[:200] if isinstance(e, ValueError) else type(e).__name__
    return JsonResponse({"items": [], "error": error})

def aras_file(request, name):
    if not allowed(request): return HttpResponseForbidden()
    try: body = aras.deploy_file(name)
    except (ValueError, OSError): return HttpResponse(status=404)
    response = HttpResponse(body, content_type="text/plain; charset=utf-8")
    response["Content-Disposition"] = f'attachment; filename="{name}"'
    return response

def download_page(request):
    if not allowed(request): return HttpResponseForbidden()
    return render(request, "panel/downloads.html")

def index(request, page="index"):
    key = settings.PANEL_KEY.encode()
    if secrets.compare_digest(request.GET.get("key", "").encode(), key):
        response = HttpResponseRedirect("/")
        response.set_cookie("raha_key", settings.PANEL_KEY, httponly=True, samesite="Strict")
        return response
    if not allowed(request):
        return HttpResponseForbidden("Open the address printed in the terminal.")
    error = ""
    if request.method == "POST":
        try:
            act(request.POST, request.FILES)
            return redirect(request.path)
        except Exception as e:
            error = str(e)[:200] if isinstance(e, ValueError) else type(e).__name__
    found = []
    try: found = bridge.call("devices", list(BlockedIP.objects.values_list("ip", flat=True)))
    except Exception as e: error = error or "devices: " + str(e)[:150]
    now = time.time()
    servers = sorted(Server.objects.all(), key=lambda s: (s.score is None, s.score or 0))
    subs = [{"id": s.id, "used_gb": round(s.used / 1e9, 2), "total": s.total, "total_gb": round(s.total / 1e9, 2),
             "days": max(0, int((s.expire - now) // 86400)) if s.expire else None} for s in Subscription.objects.all()]
    users = [{"id": u.uid, "name": u.name, "used": round(u.used / 1e9, 2), "quota": u.quota / 1e9,
              "days": round(max(0, u.expire - now) / 86400, 1) if u.expire else None, "ok": share.alive(u),
              "url": f"http://{share.lan_ip()}:{share.SUB_PORT}/{u.uid}", "sub_qr": share.qr_text(f"http://{share.lan_ip()}:{share.SUB_PORT}/{u.uid}"), "link": share.link(u), "qr": share.qr(u)}
             for u in Device.objects.all()]
    current = next((s.name for s in servers if s.id == xray.active), "")
    links = []
    if page == "share":
        try: links = bridge.call("links")
        except Exception: pass
        for x in links: x["on"] = x["dev"] in downloads.interfaces
    return render(request, f"panel/{page}.html", {"version": updater.current(), "presets": list(zapret.PRESETS), "zapret_active": zapret.state["active"], "tun_on": bridge.tun_on, "tun_strict": bridge.tun_strict, "aras": aras.settings(), "tg": tgproxy.status() if page == "share" else None, "staged": offline.staged, "sources": Source.objects.all(), "engines": manager.status() if page == "settings" else [], "collected": [s for s in servers if s.sub.startswith("telegram:")], "events": Event.objects.order_by("-id")[:12], "links": links, "servers": servers, "subs": subs, "users": users, "devices": found,
        "map": netmap.svg(found, current), "split": xray.split(), "active": xray.active, "mode": xray.mode,
        "installed": xray.XRAY.exists(), "gateway_ip": bridge.gateway_ip, "error": error})
