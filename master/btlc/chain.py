"""     "Code sharp to rock,
       without renting a nuclear power plant!"
       
┏┓ ╻╺┳╸╻  ╻┏━╸┏━╸   ┏━╸┏━┓╻┏━┓╻┏━┓   
┣┻┓┃ ┃ ┃  ┃┣╸ ┣╸    ┃  ┣┳┛┃┗━┓┃┗━┓  
┗━┛╹ ╹ ┗━╸╹╹  ┗━╸   ┗━╸╹┗╸╹┗━┛╹┗━┛        BitlifeCrisis (btlc)
                                  (c)2009-2026 by Gunther Voet
╭─╴╭─╮╷╭─╮╷╭─╮     ┏┓ ╻╺┳╸╻  ╻┏━╸┏━╸       All Rights Reserved
│  ├┬╯│╰─╮│╰─╮     ┣┻┓┃ ┃ ┃  ┃┣╸ ┣╸  
╰─╴╵╰╴╵╰─╯╵╰─╯     ┗━┛╹ ╹ ┗━╸╹╹  ┗━╸

btlc.chain - Zero-dependency, JSON-driven Profile
Chaining Engine for BitlifeCrisis.

Supports:
  - ORDERED chains: executes profiles sequentially, forwarding verified
    context, stored profile state, and authenticated subject attributes
    from step N into step N+1.
    
  - PARALLEL / ANY_MATCH chains: evaluates multiple candidate profiles
    (e.g., authenticated user profile vs. guest sandbox profile) and selects
    the matching clearance branch.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from .addons import run_profile_addons
from .state_store import ProfileStateStore


@dataclass
class ChainStepReport:
    step_index: int
    profile_id: str
    role: str
    valid: bool
    polyamoric_state: str
    action_code: str
    next_token: Optional[str] = None
    persisted_to: Optional[str] = None
    details: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ChainExecutionResult:
    valid: bool
    chain_id: str
    mode: str
    active_profile_id: Optional[str]
    polyamoric_state: str
    action_code: str
    merged_context: Dict[str, Any]
    steps: List[ChainStepReport] = field(default_factory=list)


def load_chain(chain_or_path: Union[str, Path, Dict[str, Any]]) -> Dict[str, Any]:
    if isinstance(chain_or_path, dict):
        return chain_or_path
    p = Path(chain_or_path)
    if p.exists():
        return json.loads(p.read_text(encoding="utf-8"))
    pkg_dir = Path(__file__).resolve().parent
    stem = str(chain_or_path).removesuffix(".json")
    candidate = pkg_dir / "chains" / f"{stem}.json"
    if candidate.exists():
        return json.loads(candidate.read_text(encoding="utf-8"))
    raise FileNotFoundError(f"BTLC chain definition not found: '{chain_or_path}'")


def execute_chain(
    chain_def: Union[str, Path, Dict[str, Any]],
    tokens_by_role: Dict[str, str],
    live_context: Optional[Dict[str, Any]] = None,
    master_secret: Optional[Union[str, bytes]] = None,
    state_dir: Optional[Path] = None,
) -> ChainExecutionResult:
    """
    Execute an ORDERED or ANY_MATCH chain of BTLC profiles.
    Each step loads its persisted state, runs its declared add-ons, verifies &
    ratchets its token, saves updated state, and forwards outputs to the next step.
    """
    from . import load_profile, verify_and_step

    chain = load_chain(chain_def)
    meta = chain.get("meta", {})
    chain_id = meta.get("chain_id", "unnamed_chain")
    mode = str(chain.get("mode", "ORDERED")).upper()
    links: List[Dict[str, Any]] = chain.get("links", [])
    guest_fallback = chain.get("guest_fallback_profile")

    store = ProfileStateStore(state_dir)
    shared_ctx = dict(live_context or {})
    reports: List[ChainStepReport] = []

    if not links:
        return ChainExecutionResult(
            valid=False,
            chain_id=chain_id,
            mode=mode,
            active_profile_id=None,
            polyamoric_state="RED",
            action_code="EMPTY_CHAIN",
            merged_context=shared_ctx,
        )

    for idx, link in enumerate(links):
        role = link.get("role", f"step_{idx}")
        prof_ref = link["profile"]
        prof = load_profile(prof_ref)
        prof_id = prof.get("meta", {}).get("profile_id", str(prof_ref))
        subject_key = str(shared_ctx.get(link.get("subject_key", "username"), "default"))

        # 1. Load saved per-profile state into context
        saved_fields = store.load(prof_id, subject_key=subject_key)
        step_ctx = {**saved_fields, **shared_ctx}

        # 2. Run JSON-declared add-ons (e.g., ip_asn_resolver)
        step_ctx = run_profile_addons(prof, step_ctx)

        token = tokens_by_role.get(role) or tokens_by_role.get(prof_id)
        if not token:
            # Handle guest / missing token fallback if configured
            if link.get("optional", False):
                reports.append(
                    ChainStepReport(
                        step_index=idx,
                        profile_id=prof_id,
                        role=role,
                        valid=True,
                        polyamoric_state="ORANGE",
                        action_code="SKIPPED_OPTIONAL",
                    )
                )
                continue
            if guest_fallback and mode == "ORDERED":
                return ChainExecutionResult(
                    valid=True,
                    chain_id=chain_id,
                    mode=mode,
                    active_profile_id=guest_fallback,
                    polyamoric_state="ORANGE",
                    action_code="GUEST_SANDBOX_FALLBACK",
                    merged_context=step_ctx,
                    steps=reports,
                )
            reports.append(
                ChainStepReport(
                    step_index=idx,
                    profile_id=prof_id,
                    role=role,
                    valid=False,
                    polyamoric_state="RED",
                    action_code="MISSING_ROLE_TOKEN",
                )
            )
            if mode == "ORDERED":
                return ChainExecutionResult(
                    valid=False,
                    chain_id=chain_id,
                    mode=mode,
                    active_profile_id=prof_id,
                    polyamoric_state="RED",
                    action_code="MISSING_ROLE_TOKEN",
                    merged_context=step_ctx,
                    steps=reports,
                )
            continue

        # 3. Verify & ratchet the step's token
        res = verify_and_step(
            token=token,
            profile=prof,
            live_context=step_ctx,
            master_secret=master_secret,
        )
        verdict = res.get("verdict", {})
        is_valid = bool(verdict.get("valid", False))
        poly_state = str(verdict.get("polyamoric_state", "RED"))
        action_code = str(verdict.get("action_code", "UNKNOWN"))

        # 4. Persist declared fields to local per-profile JSON store
        saved_path = store.save(
            profile=prof,
            register_aliases=res.get("registers_after", {}),
            live_context=step_ctx,
            verdict=verdict,
            subject_key=subject_key,
        )

        # 5. Export declared context keys forward to subsequent links in the chain
        for export_key in link.get("export_context", []):
            if export_key in res.get("registers_after", {}):
                shared_ctx[export_key] = res["registers_after"][export_key]
            elif export_key in step_ctx:
                shared_ctx[export_key] = step_ctx[export_key]

        reports.append(
            ChainStepReport(
                step_index=idx,
                profile_id=prof_id,
                role=role,
                valid=is_valid,
                polyamoric_state=poly_state,
                action_code=action_code,
                next_token=res.get("next_token"),
                persisted_to=str(saved_path) if saved_path else None,
                details=verdict,
            )
        )

        if mode == "ORDERED" and not is_valid:
            return ChainExecutionResult(
                valid=False,
                chain_id=chain_id,
                mode=mode,
                active_profile_id=prof_id,
                polyamoric_state=poly_state,
                action_code=action_code,
                merged_context=shared_ctx,
                steps=reports,
            )

        if mode == "ANY_MATCH" and is_valid:
            return ChainExecutionResult(
                valid=True,
                chain_id=chain_id,
                mode=mode,
                active_profile_id=prof_id,
                polyamoric_state=poly_state,
                action_code=action_code,
                merged_context=shared_ctx,
                steps=reports,
            )

    overall_valid = all(r.valid for r in reports) if mode == "ORDERED" else any(r.valid for r in reports)
    final_step = reports[-1]
    return ChainExecutionResult(
        valid=overall_valid,
        chain_id=chain_id,
        mode=mode,
        active_profile_id=final_step.profile_id,
        polyamoric_state=final_step.polyamoric_state,
        action_code=final_step.action_code,
        merged_context=shared_ctx,
        steps=reports,
    )
