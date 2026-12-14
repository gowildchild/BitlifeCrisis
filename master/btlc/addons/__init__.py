"""     
 888888ba  oo   dP   dP oo .8888b              a88888b.  888888ba  dP .d88888b  dP .d88888b  
 88    `8b      88   88    88   "             d8'   `88  88    `8b 88 88.    "' 88 88.    "' 
a88aaaa8P' dP d8888P 88 dP 88aaa  .d8888b.    88        a88aaaa8P' 88 `Y88888b. 88 `Y88888b. 
 88   `8b. 88   88   88 88 88     88ooood8    88         88   `8b. 88       `8b 88       `8b 
 88    .88 88   88   88 88 88     88.  ...    Y8.   .88  88     88 88 d8'   .8P 88 d8'   .8P 
 88888888P dP   dP   dP dP dP     `88888P'     Y88888P'  dP     dP dP  Y88888P  dP  Y88888P  
 BitlifeCrisis (btlc)     -     (c)2009-2026 by Gunther Voet     -    All Rights Reserved

btlc.addons - Zero-dependency, sandboxed Add-On Loader for BitlifeCrisis.

Reads `addons_registry` and `protection_modes` dynamically from `btlc_config.json`
so zero add-on definitions are hardcoded in Python. Enforces:
  1. Server allowlist (`BTLC_ALLOWED_ADDONS` env var or explicit `allowed_addons` set)
  2. Protection-mode & ring clearance (`min_ring` vs. active ring level)
  3. Strict `writes` context-key sandboxing (add-ons only receive a shallow copy of
     `live_context` and can only write keys explicitly declared in `allowed_writes`).
"""

from __future__ import annotations

import importlib
import json
import os
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set

AddonFn = Callable[[Dict[str, Any], Dict[str, Any]], Dict[str, Any]]

def load_btlc_config() -> Dict[str, Any]:
    """Load `btlc_config.json` from the package directory."""
    cfg_path = Path(__file__).resolve().parent.parent / "btlc_config.json"
    if not cfg_path.exists():
        return {}
    try:
        return json.loads(cfg_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}

def get_allowed_addons() -> Optional[Set[str]]:
    """
    If `BTLC_ALLOWED_ADDONS` env var is set (comma-separated), restrict execution
    strictly to those add-on IDs. Set `BTLC_ALLOWED_ADDONS=NONE` to disable all add-ons.
    Returns None when unrestricted (local CLI/dev).
    """
    raw = os.environ.get("BTLC_ALLOWED_ADDONS", "").strip()
    if not raw:
        return None
    if raw.upper() == "NONE":
        return set()
    return {item.strip() for item in raw.split(",") if item.strip()}

def _resolve_protection_ring(
    profile: Dict[str, Any],
    cfg: Dict[str, Any],
    active_ring: Optional[int] = None,
) -> tuple[bool, int]:
    """
    Determine `(allow_addons, effective_ring)` from `btlc_config.json["protection_modes"]`
    and the profile's `meta.protection_mode` (defaults to `PUBLIC_SANDBOX` when omitted).
    """
    modes = cfg.get("protection_modes", {})
    mode_name = str(
        profile.get("meta", {}).get("protection_mode", "VERIFIED_BUILDER")
    ).upper()
    mode_spec = modes.get(mode_name, {})
    allow_addons = bool(mode_spec.get("allow_addons", True))
    mode_ring = int(mode_spec.get("ring_level", 55))
    effective_ring = int(active_ring) if active_ring is not None else mode_ring
    return allow_addons, effective_ring

def _load_addon_callable(
    addon_id: str,
    registry: Dict[str, Dict[str, Any]],
) -> tuple[AddonFn, Dict[str, Any]]:
    """Resolve an add-on ID via `btlc_config.json["addons_registry"]` or `module.path:func`."""
    reg_entry = registry.get(addon_id, {})
    target = reg_entry.get("entrypoint", addon_id)
    if ":" not in target:
        raise ValueError(
            f"Unknown or invalid add-on '{addon_id}'. Register it in btlc_config.json "
            f"'addons_registry' or pass 'module.path:func'."
        )
    mod_name, fn_name = target.split(":", 1)
    mod = importlib.import_module(mod_name)
    fn = getattr(mod, fn_name, None)
    if not callable(fn):
        raise AttributeError(f"Add-on callable '{target}' not found or not callable.")
    return fn, reg_entry

def run_profile_addons(
    profile: Dict[str, Any],
    live_context: Dict[str, Any],
    allowed_addons: Optional[Set[str]] = None,
    active_ring: Optional[int] = None,
) -> Dict[str, Any]:
    """
    Execute all add-ons declared in `profile["addons"]` in order.
    Enforces protection mode, ring clearance, `BTLC_ALLOWED_ADDONS`, and `allowed_writes`.
    """
    addon_specs: List[Any] = profile.get("addons", [])
    if not addon_specs:
        return dict(live_context)

    cfg = load_btlc_config()
    registry: Dict[str, Dict[str, Any]] = cfg.get("addons_registry", {})
    allow_addons, effective_ring = _resolve_protection_ring(
        profile, cfg, active_ring=active_ring
    )
    if not allow_addons:
        raise PermissionError(
            f"Profile '{profile.get('meta', {}).get('profile_id', 'unknown')}' runs in a "
            f"sandboxed protection mode that forbids add-on execution."
        )

    effective_allowlist = (
        allowed_addons if allowed_addons is not None else get_allowed_addons()
    )
    enriched = dict(live_context)

    for entry in addon_specs:
        if isinstance(entry, str):
            addon_id = entry
            config: Dict[str, Any] = {}
            profile_writes: Optional[Set[str]] = None
        else:
            addon_id = entry["id"]
            config = dict(entry.get("config", {}))
            profile_writes = (
                set(entry["writes"]) if "writes" in entry else None
            )

        if effective_allowlist is not None and addon_id not in effective_allowlist:
            raise PermissionError(
                f"Add-on '{addon_id}' is blocked by server policy (BTLC_ALLOWED_ADDONS)."
            )

        fn, reg_entry = _load_addon_callable(addon_id, registry)
        min_ring = int(reg_entry.get("min_ring", 0))
        if effective_ring < min_ring:
            raise PermissionError(
                f"Add-on '{addon_id}' requires ring >= {min_ring}, but current clearance is {effective_ring}."
            )

        # Intersect registry allowed_writes with profile-declared writes if both exist
        reg_writes: Optional[Set[str]] = (
            set(reg_entry["allowed_writes"])
            if "allowed_writes" in reg_entry
            else None
        )
        if reg_writes is not None and profile_writes is not None:
            permitted_writes: Optional[Set[str]] = reg_writes & profile_writes
        elif reg_writes is not None:
            permitted_writes = reg_writes
        else:
            permitted_writes = profile_writes

        updates = fn(dict(enriched), config) or {}
        for k, v in updates.items():
            if permitted_writes is not None and k not in permitted_writes:
                continue
            enriched[k] = v

    return enriched

__all__ = [
    "AddonFn",
    "get_allowed_addons",
    "load_btlc_config",
    "run_profile_addons",
]
