""" 
BitlifeCrisis (btlc) - Input Sanitization, Validation & Coercion Filters
Reads named rules from master/btlc_security.json without hardcoded field logic.
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
from typing import Any


def apply_sanitizer(value: Any, rule: str | None, spec: dict[str, Any]) -> tuple[bool, Any, str | None]:
    """Sanitize an input value using a named rule in btlc_security.json or a raw regex."""
    if not rule or rule == "NONE":
        return True, value, None

    if value is None:
        return False, None, "Value is None"

    text = str(value)
    sanitizers = spec.get("sanitizers", {})

    if rule in sanitizers:
        cfg = sanitizers[rule]
        mode = cfg.get("mode", "PASSTHROUGH").upper()
        if mode == "PASSTHROUGH":
            return True, text, None
        if mode == "STRIP":
            return True, text.strip(), None
        if mode == "REPLACE":
            cleaned = re.sub(cfg["pattern"], cfg.get("replacement", ""), text)
            match_pat = cfg.get("match")
            if match_pat and not re.fullmatch(match_pat, cleaned):
                return False, cleaned, f"Sanitized value failed pattern {match_pat}"
            return True, cleaned, None
        if mode == "MATCH":
            if not re.fullmatch(cfg["pattern"], text):
                return False, text, f"Input failed sanitizer {rule}"
            return True, text, None

    # Fallback: treat rule as a raw regular expression
    if not re.fullmatch(rule, text):
        return False, text, f"Input failed regex sanitizer {rule}"
    return True, text, None


def convert_value(value: Any, conv_mode: str | None, max_val: int = 0xFFFFFFFF) -> tuple[bool, int, str | None]:
    """Convert a sanitized string or integer into an unsigned register integer."""
    if isinstance(value, int) and not isinstance(value, bool):
        return True, value & max_val, None

    text = str(value).strip()
    mode = (conv_mode or "AUTO").upper()

    try:
        if mode == "INT_DEC":
            return True, int(text, 10) & max_val, None
        if mode == "INT_HEX":
            return True, int(text, 16) & max_val, None
        if mode == "IPV4_TO_U32":
            ip_part = text.split("/", 1)[0]
            return True, int(ipaddress.IPv4Address(ip_part)) & max_val, None
        if mode == "SHA256_TRUNC32":
            digest = hashlib.sha256(text.encode("utf-8")).digest()
            return True, int.from_bytes(digest[:4], "big") & max_val, None

        # AUTO fallback
        if text.lower().startswith("0x"):
            return True, int(text, 16) & max_val, None
        if "." in text and all(p.isdigit() for p in text.split("/", 1)[0].split(".")):
            ip_part = text.split("/", 1)[0]
            return True, int(ipaddress.IPv4Address(ip_part)) & max_val, None
        if text.isdigit():
            return True, int(text, 10) & max_val, None
        digest = hashlib.sha256(text.encode("utf-8")).digest()
        return True, int.from_bytes(digest[:4], "big") & max_val, None
    except Exception as exc:
        return False, 0, f"Conversion ({mode}) failed: {exc}"


def check_allow_deny(raw_val: Any, allowed: list[Any] | None, denied: list[Any] | None) -> tuple[bool, str | None]:
    """Enforce explicit denied and allowed lists (supports exact strings, ints, and IPv4 CIDRs)."""
    def _matches(entry: Any, candidate: Any) -> bool:
        if entry == candidate or str(entry) == str(candidate):
            return True
        if isinstance(entry, str) and "/" in entry:
            try:
                net = ipaddress.ip_network(entry, strict=False)
                ip = ipaddress.ip_address(str(candidate).split("/", 1)[0])
                return ip in net
            except ValueError:
                return False
        return False

    if denied:
        for item in denied:
            if _matches(item, raw_val):
                return False, f"Input '{raw_val}' is explicitly denied"

    if allowed:
        if not any(_matches(item, raw_val) for item in allowed):
            return False, f"Input '{raw_val}' is not in allowed list"

    return True, None


def validate_and_coerce(
    raw_val: Any,
    slot_gov: dict[str, Any],
    spec: dict[str, Any],
    max_val: int = 0xFFFFFFFF,
) -> tuple[bool, int, str | None]:
    """Full boundary pipeline: sanitize -> allow/deny -> verify -> convert to u32."""
    ok, cleaned, err = apply_sanitizer(raw_val, slot_gov.get("sanitize"), spec)
    if not ok:
        return False, 0, err

    ok, err = check_allow_deny(cleaned, slot_gov.get("allowed"), slot_gov.get("denied"))
    if not ok:
        return False, 0, err

    verify_name = slot_gov.get("verify")
    conv_mode = None
    if verify_name:
        v_cfg = spec.get("validators", {}).get(verify_name)
        if v_cfg:
            v_pat = v_cfg.get("sanitize")
            if v_pat and not re.fullmatch(v_pat, str(cleaned)):
                return False, 0, f"Input failed validator {verify_name}"
            conv_mode = v_cfg.get("convert")
        else:
            if not re.fullmatch(verify_name, str(cleaned)):
                return False, 0, f"Input failed custom verify regex {verify_name}"

    return convert_value(cleaned, conv_mode, max_val=max_val)
