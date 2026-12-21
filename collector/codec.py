"""RAHA1 share codes: AES-256-GCM, key derived from a passphrase with scrypt."""
import base64, hashlib, json, os, time
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

PREFIX = "RAHA1:"

def key(passphrase, salt):
    return hashlib.scrypt(passphrase.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)

def encode(url, passphrase, days=0):
    if not url.startswith(("https://", "vless://", "vmess://", "trojan://", "ss://")): raise ValueError("use a subscription or a vless, vmess, trojan or ss link")
    if len(passphrase) < 10: raise ValueError("passphrase needs at least 10 characters")
    salt, nonce = os.urandom(16), os.urandom(12)
    data = json.dumps({"u": url, "e": int(time.time() + float(days) * 86400) if float(days or 0) else 0}).encode()
    return PREFIX + base64.urlsafe_b64encode(salt + nonce + AESGCM(key(passphrase, salt)).encrypt(nonce, data, PREFIX.encode())).decode()

def decode(code, passphrase):
    try:
        raw = base64.urlsafe_b64decode(code.strip().removeprefix(PREFIX))
        data = json.loads(AESGCM(key(passphrase, raw[:16])).decrypt(raw[16:28], raw[28:], PREFIX.encode()))
    except Exception:
        raise ValueError("invalid or tampered code, or wrong passphrase")
    if data["e"] and data["e"] < time.time(): raise ValueError("code has expired")
    return data["u"]
