#!/usr/bin/env python3
"""
✅ FIXED API — LAB ONLY. Pure Python 3 stdlib, offline, no real network.

Defenses:
  - scheme allow-list (https only),
  - host ALLOW-LIST of approved callback domains (positive model), and
  - block any host resolving to private / loopback / link-local ranges (defense-in-depth vs DNS tricks
    and redirects — re-validate the resolved IP after DNS and every redirect in production).

Run:  python3 fixed_api.py
See ../../API-SSRF.md.
"""
import ipaddress
from urllib.parse import urlparse

ALLOWED_HOSTS = {"hooks.example.com", "callbacks.example.com"}


def _internal(host):
    host = host.split(":")[0]
    if host in {"169.254.169.254", "127.0.0.1", "localhost", "0.0.0.0", "::1"}:
        return True
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
    except ValueError:
        return False


def register_webhook(url):
    p = urlparse(url)
    if p.scheme != "https":
        return {"status": 400, "error": "scheme not allowed"}
    host = p.hostname or ""
    if _internal(p.netloc or host):
        return {"status": 400, "error": "resolves to internal/loopback range"}
    if host not in ALLOWED_HOSTS:
        return {"status": 400, "error": f"{host} not in allow-list"}
    return {"status": 200, "fetched": "allow-listed", "url": url}


if __name__ == "__main__":
    print("[1] allow-listed external:", register_webhook("https://hooks.example.com/abc"))
    print("[2] cloud metadata:", register_webhook("http://169.254.169.254/latest/meta-data/"))
    print("[3] internal service:", register_webhook("http://10.0.0.5:8500/v1/kv/db-password"))
    print("[4] non-allow-listed https:", register_webhook("https://evil.example/x"))
    print("\n[=] Scheme + host allow-list + internal-range block → internal targets refused, CANARY-7F3A")
    print("    unreachable. Positive allow-list; re-validate IP after DNS + redirects. Closed.")
