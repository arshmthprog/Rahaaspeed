"""Update RahaSpeed from the official repository's GitHub releases.

check() runs as the normal user. apply_tarball() and install() run in the root helper, because the
program files in /opt/rahaaspeed are root-owned. Only releases of REPO are ever downloaded.
"""
import io, json, re, shutil, subprocess, sys, tarfile, time
from pathlib import Path
from urllib.request import ProxyHandler, Request, build_opener

REPO = "arshmthprog/Rahaaspeed"
APP = Path(__file__).resolve().parent.parent
DIRS = ("config", "panel", "engines", "network", "collector", "scripts", "third_party")
FILES = ("manage.py", "requirements.txt", "LICENSE", "README.md", "CHANGELOG.md", "VERSION")
TAG = re.compile(r"v?\d+\.\d+\.\d+")
cache = {"at": 0, "info": None}

def version(text): return tuple(int(x) for x in text.strip().lstrip("v").split("."))

def current():
    try: return (APP / "VERSION").read_text().strip()
    except OSError: return "0.0.0"

def opener(proxy):
    return build_opener(ProxyHandler({"https": "http://127.0.0.1:10809"} if proxy else {}))

def check(proxy=False, force=False):
    """Latest release info, cached for an hour."""
    if not force and cache["info"] and time.time() - cache["at"] < 3600: return cache["info"]
    req = Request(f"https://api.github.com/repos/{REPO}/releases/latest", headers={"User-Agent": "RahaSpeed"})
    try:
        with opener(proxy).open(req, timeout=15) as r: data = json.load(r)
    except Exception:
        raise ValueError("could not reach GitHub; connect first or try later")
    tag = str(data.get("tag_name", ""))
    if not TAG.fullmatch(tag): raise ValueError("the latest release has no version tag like v1.0.1")
    info = {"tag": tag, "new": version(tag) > version(current()), "notes": str(data.get("body", ""))[:1500],
            "current": current(), "installed_from_opt": str(APP).startswith("/opt/")}
    cache.update(at=time.time(), info=info)
    return info

def apply_tarball(data, tag, app=APP, pip=True):
    """Validate and install a release archive. Raises ValueError before changing anything if it looks wrong."""
    if not TAG.fullmatch(tag): raise ValueError("bad tag")
    stage = Path(str(app) + ".new")
    shutil.rmtree(stage, ignore_errors=True)
    stage.mkdir(mode=0o755)
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as t:
            for m in t.getmembers():
                parts = Path(m.name).parts[1:]  # drop the top folder GitHub adds
                if not parts: continue
                if ".." in parts or m.name.startswith("/") or not (m.isfile() or m.isdir()): raise ValueError("unsafe archive")
                if not (parts[0] in DIRS or (len(parts) == 1 and parts[0] in FILES)): continue
                target = stage.joinpath(*parts)
                if m.isdir(): target.mkdir(parents=True, exist_ok=True); continue
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(t.extractfile(m).read()); target.chmod(0o644)
        for d in stage.rglob("*"):
            if d.is_dir(): d.chmod(0o755)
        try: new = (stage / "VERSION").read_text().strip()
        except OSError: raise ValueError("the release has no VERSION file")
        if version(new) != version(tag): raise ValueError("VERSION does not match the release tag")
        if version(new) <= version((Path(app) / "VERSION").read_text() if (Path(app) / "VERSION").exists() else "0.0.0"): raise ValueError("not newer than the installed version")
        if not all((stage / d).is_dir() for d in ("panel", "engines", "scripts")): raise ValueError("incomplete release")
        backup = Path(str(app) + ".backup")
        shutil.rmtree(backup, ignore_errors=True)
        backup.mkdir()
        moved = []
        try:
            for name in DIRS + FILES:
                if (stage / name).exists():
                    if (Path(app) / name).exists(): shutil.move(str(Path(app) / name), backup / name)
                    moved.append(name)
                    shutil.move(str(stage / name), Path(app) / name)
            if pip and (Path(app) / "requirements.txt").exists():
                subprocess.run([sys.executable, "-m", "pip", "install", "-q", "-r", str(Path(app) / "requirements.txt")], check=True, timeout=300)
        except Exception:
            for name in moved:  # put the previous version back
                shutil.rmtree(Path(app) / name, ignore_errors=True) if (Path(app) / name).is_dir() else (Path(app) / name).unlink(missing_ok=True)
                if (backup / name).exists(): shutil.move(str(backup / name), Path(app) / name)
            raise ValueError("the update failed and the previous version was restored")
        return new
    finally:
        shutil.rmtree(stage, ignore_errors=True)

def install(tag, proxy=False):
    """Root side: download the release archive of REPO and install it."""
    if not str(APP).startswith("/opt/"): raise ValueError("running from source; use git pull instead")
    if not TAG.fullmatch(tag): raise ValueError("bad tag")
    try:
        with opener(proxy).open(Request(f"https://github.com/{REPO}/archive/refs/tags/{tag}.tar.gz", headers={"User-Agent": "RahaSpeed"}), timeout=60) as r:
            data = r.read(60_000_000)
    except Exception:
        raise ValueError("download failed")
    return apply_tarball(data, tag)
