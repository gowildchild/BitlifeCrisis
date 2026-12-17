""" 
BitlifeCrisis (btlc) - Profile Governance, Visibility & Custom Overlay Resolver
"""
from __future__ import annotations

import json
import pathlib
from typing import Any

from .security_filters import validate_and_coerce

ROOT = pathlib.Path(__file__).resolve().parents[2]
SECURITY_SPEC_PATH = ROOT / "master" / "btlc_security.json"
TEMPLATES_SECURITY_DIR = ROOT / "master" / "btlc" / "templates_security"


def load_security_spec() -> dict[str, Any]:
    return json.loads(SECURITY_SPEC_PATH.read_text(encoding="utf-8"))


def parse_bitmask(expr: str | int | None, table: dict[str, dict[str, Any]]) -> int:
    """Parse an integer or 'FLAG_A | FLAG_B' expression against a btlc_security.json table."""
    if expr is None:
        return 0
    if isinstance(expr, int):
        return expr
    total = 0
    for token in str(expr).split("|"):
        name = token.strip()
        if not name:
            continue
        if name.startswith("0x"):
            total |= int(name, 16)
        elif name in table:
            total |= int(table[name]["mask"], 16)
        else:
            raise ValueError(f"Unknown security flag: {name}")
    return total


def resolve_slot_governance(
    profile: dict[str, Any],
    profile_stem: str,
    mode: str = "prod",
    spec: dict[str, Any] | None = None,
) -> dict[str, dict[str, Any]]:
    """
    Resolve effective governance rules for every slot in a profile:
      - If visibility != 'custom', uses the matching preset in btlc_security.json.
      - If visibility == 'custom', merges master/btlc/templates_security/<stem>.json.
    """
    spec = spec or load_security_spec()
    visibility = str(profile.get("visibility", "public")).lower()
    presets = spec.get("visibility_presets", {})

    base_preset = dict(presets.get("public" if visibility == "custom" else visibility, presets.get("public", {})))
    custom_slots: dict[str, dict[str, Any]] = {}

    if visibility == "custom":
        overlay_path = TEMPLATES_SECURITY_DIR / f"{profile_stem}.json"
        if overlay_path.exists():
            overlay = json.loads(overlay_path.read_text(encoding="utf-8"))
            if "preset" in overlay and overlay["preset"] in presets:
                base_preset.update(presets[overlay["preset"]])
            custom_slots = overlay.get("slots", {})

    resolved: dict[str, dict[str, Any]] = {}
    for slot in profile.get("registers", {}).get("slots", []):
        alias = slot.get("alias") or slot.get("context_key") or f"R{slot.get('register', 0)}"
        merged = dict(base_preset)
        if isinstance(slot.get("govern"), dict):
            merged.update(slot["govern"])
        if alias in custom_slots:
            merged.update(custom_slots[alias])

        secrecy_mask = parse_bitmask(merged.get("secrecy"), spec["feature_secrecy"])
        special_mask = parse_bitmask(merged.get("special"), spec["feature_special"])
        storage_mask = parse_bitmask(merged.get("storage"), spec["feature_storage"])

        perms_mask = parse_bitmask(merged.get("perms"), spec["feature_input"])
        if mode == "debug":
            perms_mask |= parse_bitmask(merged.get("perms_debug"), spec["feature_input"])
        elif mode == "demo":
            perms_mask |= parse_bitmask(merged.get("perms_demo"), spec["feature_input"])

        merged["_masks"] = {
            "secrecy": secrecy_mask,
            "special": special_mask,
            "storage": storage_mask,
            "perms": perms_mask,
        }
        resolved[alias] = merged

    return resolved


def is_visible_to_role(slot_gov: dict[str, Any], caller_secrecy_mask: int) -> bool:
    """Return True if caller's secrecy bitmask overlaps with the slot's allowed secrecy."""
    slot_mask = slot_gov.get("_masks", {}).get("secrecy", 0)
    return bool(slot_mask & caller_secrecy_mask)


def prepare_context_inputs(
    raw_inputs: dict[str, Any],
    profile: dict[str, Any],
    profile_stem: str,
    mode: str = "prod",
) -> tuple[bool, dict[str, int], dict[str, str]]:
    """Sanitize, validate, and coerce all raw inputs into clean u32 context integers for the VM."""
    spec = load_security_spec()
    governed = resolve_slot_governance(profile, profile_stem, mode=mode, spec=spec)
    clean_ctx: dict[str, int] = {}
    errors: dict[str, str] = {}

    for slot in profile.get("registers", {}).get("slots", []):
        if slot.get("source") != "LIVE_CONTEXT":
            continue
        alias = slot.get("alias") or slot.get("context_key", "")
        ctx_key = slot.get("context_key") or alias
        gov = governed.get(alias, {})

        val = raw_inputs.get(ctx_key, raw_inputs.get(alias, gov.get("default")))
        if val is None:
            continue

        ok, u32_val, err = validate_and_coerce(val, gov, spec)
        if not ok:
            errors[ctx_key] = err or "Validation failed"
        else:
            clean_ctx[ctx_key] = u32_val

    return len(errors) == 0, clean_ctx, errors
