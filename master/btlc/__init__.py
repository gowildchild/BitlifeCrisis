"""
"Because hallucinating a poem shouldn't cost three towns
                                       their drinking water"
       ▀▀                 ▀▀
▒░▀▀██ ██ ▒░▀▒░▀░▒ █░     ██ ▒░▀▀░▒ ▒░▀▀██
░█  █▀ ░█    ░█    ░▒  ██ ░█ ░█▄▄   ░█▄▄  
██▀▀██ ▒░    ██    █░▄▄██ ▒░ ██     ██▄▄▄▄
▀▀▀▀▀▀       ▀▀              ▀▀        BitlifeCrisis (btlc)
                   ▀▀        ▀▀        (c)2009-2026 by Gunther Voet
     ▒░▀▀██ ▒░▀▀██ ██ ▒░▀▀██ ██ ▒░▀▀██ All Rights Reserved
     ░█  ▀▀ ░█▄▄█▀ ░█ ░█▄▄▄▄ ░█ ░█▄▄▄▄
     ██▄▄█░ ██  ██ ▒░ ▄▄  ██ ▒░ ▄▄  ██ github.com/gowildchild/BitlifeCrisis/
         ▀▀ ██  ▀▀    ▀▀▀▀▀▀    ▀▀▀▀▀▀

Public API for drop-in integration into Django, FastAPI, CLI and edge nodes:
  - btlc.issue(profile, wire_words, trailer_values=..., master_secret=...)
  - btlc.verify_and_step(token, profile, live_context=..., master_secret=..., state_dir=...)
  - btlc.inspect(token, profile=..., master_secret=...)
  - btlc.summary(profile, master_secret=...)
  - btlc.trace(token, profile, live_context=..., master_secret=...)
  - btlc.debug(token, profile, live_context=..., master_secret=..., stream=...)
  - btlc.execute_chain(chain_def, tokens_by_role, live_context=..., master_secret=...)
  - btlc.generate_manifest(repo_root=..., signer_secret=..., ring_mask=..., zones=...)
  - btlc.verify_manifest(manifest_path=..., repo_root=..., zone=..., supplied_ring_mask=..., signer_secret=...)
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, TextIO, Union

from .addons import run_profile_addons
from .chain import ChainExecutionResult, execute_chain, load_chain
from .envelope import DecodedEnvelope, PolyCrisisEnvelope
from .governance import GovernanceAuditResult, GovernanceValidator
from .polykinetic import PolyAmoric, PolyAmoricVerdict, PolyPerpetual
from .profiler import ProfileBenchmark, measure_execution
from .qr import render_svg_qr, render_terminal_qr
from .registers import RegisterBank, SlotSpec
from .state_store import ProfileStateStore
from .tracer import build_summary, run_debug, run_trace
from .vm import AtomInstruction, BitlifeAssembler, BitlifeVM, VMExecutionResult

_PKG_DIR = Path(__file__).resolve().parent


def _resolve_version() -> str:
    for cfg_path in (
        _PKG_DIR / "btlc_config.json",
        _PKG_DIR.parent / "btlc_config.json",
        _PKG_DIR.parent / "btlc_config_manifest.json",
    ):
        if cfg_path.exists():
            try:
                cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
                ver = cfg.get("meta", {}).get("version")
                if ver:
                    return str(ver)
            except (OSError, json.JSONDecodeError):
                continue
    return "0.1.21"


__version__ = _resolve_version()
__all__ = [
    "__version__",
    "issue",
    "verify_and_step",
    "inspect",
    "summary",
    "trace",
    "debug",
    "execute_chain",
    "load_chain",
    "generate_manifest",
    "verify_manifest",
    "load_profile",
    "render_terminal_qr",
    "render_svg_qr",
    "run_profile_addons",
    "measure_execution",
    "ProfileStateStore",
    "ProfileBenchmark",
    "ChainExecutionResult",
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
    "GovernanceValidator",
    "GovernanceAuditResult",
]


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
    state_dir: Optional[Union[str, Path]] = None,
    subject_key: str = "default",
) -> Dict[str, Any]:
    """
    Load any saved per-profile state, run declared sandboxed add-ons, verify all
    JSON pipelines, evaluate failure branches, ratchet PolyPerpetual forward,
    persist declared fields, and attach nanosecond/cycle benchmark telemetry.
    """
    prof = load_profile(profile)
    prof_id = prof.get("meta", {}).get("profile_id", "unnamed_profile")
    store = ProfileStateStore(Path(state_dir) if state_dir else None)

    saved_ctx = store.load(prof_id, subject_key=subject_key)
    merged_ctx = {**saved_ctx, **(live_context or {})}
    enriched_ctx = run_profile_addons(prof, merged_ctx)

    result, bench = measure_execution(
        prof,
        lambda: PolyPerpetual.step(
            token=token,
            profile=prof,
            live_context=enriched_ctx,
            master_secret=master_secret,
        ),
    )

    persisted_path = store.save(
        profile=prof,
        register_aliases=result.get("registers_after", {}),
        live_context=enriched_ctx,
        verdict=result.get("verdict", {}),
        subject_key=subject_key,
    )
    result["benchmark"] = bench.to_dict()
    if persisted_path is not None:
        result["persisted_state_file"] = str(persisted_path)
    return result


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
    prof = load_profile(profile)
    enriched_ctx = run_profile_addons(prof, dict(live_context or {}))
    res, bench = measure_execution(
        prof,
        lambda: run_debug(
            token=token,
            profile=prof,
            live_context=enriched_ctx,
            master_secret=master_secret,
            stream=stream,
        ),
        include_pack=False,
    )
    res["benchmark"] = bench.to_dict()
    return res


def generate_manifest(
    repo_root: Optional[Union[str, Path]] = None,
    signer_secret: Optional[str] = None,
    ring_mask: int = 246,
    zones: Optional[List[str]] = None,
    existing_manifest: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Scan configured zones and return a deterministic btlc_manifest.json dictionary."""
    validator = GovernanceValidator(Path(repo_root) if repo_root else None)
    return validator.generate_manifest(
        signer_secret=signer_secret,
        ring_mask=ring_mask,
        zones=zones,
        existing_manifest=existing_manifest,
    )


def verify_manifest(
    manifest_path: Optional[Union[str, Path]] = None,
    repo_root: Optional[Union[str, Path]] = None,
    zone: str = "master",
    supplied_ring_mask: Optional[int] = None,
    signer_secret: Optional[str] = None,
) -> GovernanceAuditResult:
    """Verify repository file SHA-256 hashes, build masks, and ring bitmask against btlc_manifest.json."""
    validator = GovernanceValidator(Path(repo_root) if repo_root else None)
    return validator.verify_manifest(
        manifest_path=Path(manifest_path) if manifest_path else None,
        zone=zone,
        supplied_ring_mask=supplied_ring_mask,
        signer_secret=signer_secret,
    )
