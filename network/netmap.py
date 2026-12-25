import math
from django.utils.html import escape

def svg(devices, server):
    """Logical map: devices around the laptop, laptop to the active server."""
    node = lambda x, y, r, color, text: f'<circle cx="{x}" cy="{y}" r="{r}" fill="#000" stroke="{color}" stroke-width="2"/><text x="{x}" y="{y+r+14}" fill="#f5f1ec" font-size="11" text-anchor="middle" direction="ltr">{escape(text[:22])}</text>'
    line = lambda x, y, color, dash="": f'<path d="M180 190L{x} {y}" stroke="{color}" stroke-width="1.5" stroke-dasharray="{dash}"/>'
    lines, nodes = [], []
    lines.append(line(180, 40, "#5cc8ff" if server else "#555", "" if server else "4"))
    nodes.append(node(180, 40, 14, "#5cc8ff" if server else "#555", server or "no server"))
    shown = devices[:12]
    for i, d in enumerate(shown):
        a = math.radians(-20 + 220 * (i + .5) / max(len(shown), 1))
        x, y = round(180 + 140 * math.cos(a)), round(190 + 140 * math.sin(a))
        color = "#666" if d["blocked"] else "#5cc8ff" if d["up"] else "#bbb"
        lines.append(line(x, y, color, "4" if d["blocked"] else ""))
        nodes.append(node(x, y, 10, color, d["name"] or d["ip"]))
    nodes.append(node(180, 190, 22, "#5cc8ff", "RahaSpeed"))
    return f'<svg viewBox="0 0 360 370" style="width:100%;height:auto;fill:none;stroke:none;stroke-width:0">{"".join(lines + nodes)}</svg>'
