"""Pipe to the root helper."""
helper, gateway_ip, tun_on, tun_strict = None, "", False, False

def call(cmd, arg=None):
    global gateway_ip, tun_on, tun_strict
    if not helper: raise ValueError("start with sudo rahaaspeed")
    helper.send((cmd, arg))
    ok, value = helper.recv()
    if not ok: raise ValueError(value)
    if cmd in ("start", "off"): gateway_ip = value
    if cmd in ("tun", "tun_off"):
        tun_on = cmd == "tun"
        tun_strict = tun_on and bool(arg["strict"])
    return value
