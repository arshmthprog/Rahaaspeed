"""Import links from a text file or a QR code image (needs zbarimg)."""
import shutil, subprocess, tempfile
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
    try: n = xray.add(data.decode("utf-8-sig"))
    except UnicodeDecodeError: raise ValueError("not a text file or PNG/JPEG image")
    if not n: raise ValueError("no new supported link found")
    return n
