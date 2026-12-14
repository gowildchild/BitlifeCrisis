"""   1 clock-cycle is plenty when you stop importing 1/2 the net!
  .---.  _  .-. .-.   _  .--.       .--. .---. .-. .--. .-. .--. 
  : .; ::_;.' `.: :  :_;: .-'      : .--': .; :: :: .--': :: .--'
  :   .'.-.`. .': :  .-.: `;.--.   : :   :   .': :`. `. : :`. `. 
  : .; :: : : : : :_ : :: :' '_.'  : :__ : :.`.: : _`, :: : _`, :
  :___.':_; :_; `.__;:_;:_;`.__.'  `.__.':_;:_;:_;`.__.':_;`.__.' 

btlc.profiler - Zero-dependency latency (ns) & deterministic VM 
clock-cycle profiler for BitlifeCrisis. Cycle weights are loaded 
dynamically from JSON configuration (`cycle_weights` in 
btlc_config.json or the active profile) with zero hardcoding.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple, TypeVar

T = TypeVar("T")

_DEFAULT_FALLBACK_WEIGHTS: Dict[str, int] = {
    "envelope_unpack": 12,
    "envelope_pack": 14,
    "register_hydrate": 4,
    "step_base": 3,
    "transform_NONE": 1,
    "transform_CRC32": 8,
    "transform_SHA256": 32,
    "transform_XOR_MASK": 2,
    "transform_HKDF": 48,
    "transform_AES_256_GCM": 64,
    "ratchet_step": 10,
}


def load_cycle_weights(profile: Optional[Dict[str, Any]] = None) -> Dict[str, int]:
    """Load cycle weights from profile overrides -> btlc_config.json -> minimal fallback."""
    weights = dict(_DEFAULT_FALLBACK_WEIGHTS)
    cfg_path = Path(__file__).resolve().parent / "btlc_config.json"
    if cfg_path.exists():
        try:
            cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
            weights.update(cfg.get("cycle_weights", {}))
        except (OSError, json.JSONDecodeError):
            pass
    if profile and isinstance(profile.get("cycle_weights"), dict):
        weights.update(profile["cycle_weights"])
    return weights


@dataclass
class ProfileBenchmark:
    profile_id: str
    elapsed_ns: int
    elapsed_us: float
    estimated_cycles: int
    steps_executed: int
    breakdown: Dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "profile_id": self.profile_id,
            "elapsed_ns": self.elapsed_ns,
            "elapsed_us": round(self.elapsed_us, 3),
            "estimated_cycles": self.estimated_cycles,
            "steps_executed": self.steps_executed,
            "breakdown": self.breakdown,
        }


def measure_execution(
    profile: Dict[str, Any],
    fn: Callable[[], T],
    executed_steps: Optional[List[Dict[str, Any]]] = None,
    include_pack: bool = True,
) -> Tuple[T, ProfileBenchmark]:
    """
    Execute `fn()` while measuring exact wall-clock nanoseconds via
    `time.perf_counter_ns()` and computing deterministic VM cycle cost.
    """
    t0 = time.perf_counter_ns()
    result = fn()
    t1 = time.perf_counter_ns()
    elapsed_ns = max(0, t1 - t0)

    weights = load_cycle_weights(profile)
    breakdown: Dict[str, int] = {
        "envelope_unpack": int(weights.get("envelope_unpack", 12)),
        "register_hydrate": int(weights.get("register_hydrate", 4))
        * int(profile.get("registers", {}).get("register_count", 4)),
    }
    if include_pack:
        breakdown["envelope_pack"] = int(weights.get("envelope_pack", 14))
        breakdown["ratchet_step"] = int(weights.get("ratchet_step", 10))

    steps = executed_steps if executed_steps is not None else [
        step
        for pipe in profile.get("pipelines", [])
        for step in pipe.get("steps", [])
    ]
    step_cycles = 0
    for st in steps:
        tf = str(st.get("transform", "NONE")).upper()
        step_cycles += int(weights.get("step_base", 3)) + int(
            weights.get(f"transform_{tf}", weights.get("transform_NONE", 1))
        )
    breakdown["pipeline_steps"] = step_cycles

    total_cycles = sum(breakdown.values())
    bench = ProfileBenchmark(
        profile_id=profile.get("meta", {}).get("profile_id", "unnamed"),
        elapsed_ns=elapsed_ns,
        elapsed_us=elapsed_ns / 1_000.0,
        estimated_cycles=total_cycles,
        steps_executed=len(steps),
        breakdown=breakdown,
    )
    return result, bench
