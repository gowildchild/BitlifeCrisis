from __future__ import annotations

import ipaddress
import socket
import subprocess
from typing import Any, Dict, Optional


def _lookup_cymru_dns(ip_obj: ipaddress.IPv4Address) -> Optional[int]:
    """Query `<reversed-ip>.origin.asn.cymru.com` TXT record via stdlib/host tools if enabled."""
    rev = ".".join(reversed(str(ip_obj).split(".")))
    qname = f"{rev}.origin.asn.cymru.com"
    try:
        out = subprocess.check_output(
            ["nslookup", "-type=TXT", qname],
            stderr=subprocess.DEVNULL,
            timeout=1.5,
            text=True,
        )
        for line in out.splitlines():
            if '"' in line and "|" in line:
                txt = line.split('"', 1)[1].split('"', 1)[0]
                asn_part = txt.split("|", 1)[0].strip().split()[0]
                if asn_part.isdigit():
                    return int(asn_part)
    except Exception:
        return None
    return None


def resolve_ip_asn(
    live_context: Dict[str, Any],
    config: Dict[str, Any],
) -> Dict[str, Any]:
    """
    Resolve `connecting_ip` (or `client_ip` / `remote_addr`) into `connecting_asn`
    if `connecting_asn` is not already explicitly provided.
    """
    if "connecting_asn" in live_context and not config.get("force_resolve", False):
        return {}

    raw_ip = (
        live_context.get("connecting_ip")
        or live_context.get("client_ip")
        or live_context.get("remote_addr")
    )
    if not raw_ip:
        return {}

    try:
        ip_obj = ipaddress.ip_address(str(raw_ip).strip())
    except ValueError:
        return {}

    # 1. Check JSON-configured CIDR -> ASN map first (zero-hardcoding, deterministic)
    for cidr, asn_val in config.get("prefix_map", {}).items():
        try:
            if ip_obj in ipaddress.ip_network(cidr, strict=False):
                return {"connecting_asn": int(asn_val)}
        except ValueError:
            continue

    # 2. Private / Loopback fallback ASN if configured
    if ip_obj.is_private or ip_obj.is_loopback:
        private_asn = config.get("private_asn", 64512)
        return {"connecting_asn": int(private_asn)}

    # 3. Optional live Cymru DNS ASN lookup
    if config.get("dns_lookup", False) and isinstance(ip_obj, ipaddress.IPv4Address):
        resolved = _lookup_cymru_dns(ip_obj)
        if resolved is not None:
            return {"connecting_asn": resolved}

    return {}
