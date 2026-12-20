"""Per-interface byte counters and ping quality. No root needed."""
import re, subprocess
from pathlib import Path

def counters():
    out = []
    for p in sorted(Path("/sys/class/net").iterdir()):
        try:
            if p.name == "lo" or (p / "operstate").read_text().strip() == "down": continue
            out.append({"dev": p.name, "rx": int((p / "statistics/rx_bytes").read_text()), "tx": int((p / "statistics/tx_bytes").read_text())})
        except OSError:
            continue
    return out

def quality(dev):
    try:
        text = subprocess.run(["ping", "-n", "-I", dev, "-c", "5", "-i", "0.2", "-W", "1", "1.1.1.1"], capture_output=True, text=True, timeout=8).stdout
    except (OSError, subprocess.TimeoutExpired):
        text = ""
    loss = re.search(r"([\d.]+)% packet loss", text)
    rtt = re.search(r"= [\d.]+/([\d.]+)/[\d.]+/([\d.]+) ms", text)
    return f"{dev}: ping {rtt[1]} ms, jitter {rtt[2]} ms, loss {loss[1]}%" if rtt and loss else f"{dev}: no reply"
