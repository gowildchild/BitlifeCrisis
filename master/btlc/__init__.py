""" (c)2009-2026 by Gunther Voet, All Rights Reserved
 __    ___         ___  ___     __   __     __     __  
|__) |  |  |    | |__  |__     /  ` |__) | /__` | /__` 
|__) |  |  |___ | |    |___    \__, |  \ | .__/ | .__/  (btlc)

Universal, Stateless, Sub-Milliwatt Bitstream Context Library

Public API for drop-in integration into Django, FastAPI, CLI and edge nodes:
  - btlc.issue(profile, wire_words, trailer_values=..., master_secret=...)
  - btlc.verify_and_step(token, profile, live_context=..., master_secret=...)
  - btlc.inspect(token, profile=..., master_secret=...)
  - btlc.summary(profile, master_secret=...)
  - btlc.trace(token, profile, live_context=..., master_secret=...)
  - btlc.debug(token, profile, live_context=..., master_secret=..., stream=...)  
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from .envelope import DecodedEnvelope, PolyCrisisEnvelope
from .polykinetic import PolyAmoric, PolyAmoricVerdict, PolyPerpetual
from .registers import RegisterBank, SlotSpec
from .tracer import build_summary, run_debug, run_trace
from .vm import AtomInstruction, BitlifeAssembler, BitlifeVM, VMExecutionResult

__version__ = "0.1.0"
__all__ = [
    "issue",
    "verify_and_step",
    "inspect",
    "summary",
    "trace",
    "debug",
    "load_profile",
    "RegisterBank",
    "SlotSpec",
    "PolyCrisisEnvelope",
    "DecodedEnvelope",
    "BitlifeAssembler",
    "BitlifeVM",
    "AtomInstruction",
    "VMExecutionResult",
    "PolyPerpetual",
    "PolyAmoric",
    "PolyAmoricVerdict",
]

_PKG_DIR = Path(__file__).resolve().parent


def load_profile(profile_or_name: Union[str, Path, Dict[str, Any]]) -> Dict[str, Any]:
    """Load a profile dictionary from a dict, file path, or bundled template name (e.g. '01_network_restrictions')."""
    if isinstance(profile_or_name, dict):
        return profile_or_name
    p = Path(profile_or_name)
    if p.exists():
        return json.loads(p.read_text(encoding="utf-8"))
    stem = str(profile_or_name).removesuffix(".json")
    candidate = _PKG_DIR / "templates" / f"{stem}.json"
    if candidate.exists():
        return json.loads(candidate.read_text(encoding="utf-8"))
    raise FileNotFoundError(f"BTLC profile not found: '{profile_or_name}'")


def issue(
    profile: Union[str, Path, Dict[str, Any]],
    wire_words: List[int],
    trailer_values: Optional[Dict[str, int]] = None,
    master_secret: Optional[Union[str, bytes]] = None,
) -> str:
    """Pack and sign/seal a stateless PC1 token capsule from a JSON profile."""
    prof = load_profile(profile)
    return PolyCrisisEnvelope.pack(
        prof,
        wire_words=wire_words,
        trailer_values=trailer_values,
        master_secret=master_secret,
    )


def verify_and_step(
    token: str,
    profile: Union[str, Path, Dict[str, Any]],
    live_context: Optional[Dict[str, Any]] = None,
    master_secret: Optional[Union[str, bytes]] = None,
) -> Dict[str, Any]:
    """Verify all JSON pipelines, evaluate failure branches, and ratchet PolyPerpetual forward."""
    prof = load_profile(profile)
    return PolyPerpetual.step(
        token=token,
        profile=prof,
        live_context=live_context,
        master_secret=master_secret,
    )


def inspect(
    token: str,
    profile: Optional[Union[str, Path, Dict[str, Any]]] = None,
    master_secret: Optional[Union[str, bytes]] = None,
) -> Dict[str, Any]:
    """Decode and inspect a PC1 token's header, PolySize flags, trailer fields, and registers."""
    decoded = PolyCrisisEnvelope.unpack(token, master_secret=master_secret)
    info: Dict[str, Any] = {
        "valid_envelope": decoded.valid,
        "reason": decoded.reason,
        "encrypted": decoded.encrypted,
        "polysize_flags": decoded.polysize_flags,
        "zones": decoded.zones,
        "trailer_mask": decoded.trailer_mask,
        "wire_words": decoded.wire_words,
        "trailer_map": decoded.trailer_map,
    }
    if decoded.valid and profile is not None:
        prof = load_profile(profile)
        vm = BitlifeVM(prof)
        vm.hydrate(decoded.wire_words, decoded.trailer_map)
        info["registers"] = vm.bank.dump()
        info["aliases"] = vm.bank.dump_aliases()
    return info


def summary(
    profile: Union[str, Path, Dict[str, Any]],
    master_secret: Optional[Union[str, bytes]] = None,
) -> Dict[str, Any]:
    """Return a complete structural, register, and bytecode summary of a template profile."""
    return build_summary(load_profile(profile), master_secret=master_secret)


def trace(
    token: str,
    profile: Union[str, Path, Dict[str, Any]],
    live_context: Optional[Dict[str, Any]] = None,
    master_secret: Optional[Union[str, bytes]] = None,
) -> Dict[str, Any]:
    """Execute a token and return the full step-by-step trace from start to end."""
    return run_trace(
        token=token,
        profile=load_profile(profile),
        live_context=live_context,
        master_secret=master_secret,
    )


def debug(
    token: str,
    profile: Union[str, Path, Dict[str, Any]],
    live_context: Optional[Dict[str, Any]] = None,
    master_secret: Optional[Union[str, bytes]] = None,
    stream: Optional[TextIO] = None,
) -> Dict[str, Any]:
    """Stream real-time step-by-step execution traces to stdout (or a custom stream)."""
    return run_debug(
        token=token,
        profile=load_profile(profile),
        live_context=live_context,
        master_secret=master_secret,
        stream=stream,
    )
