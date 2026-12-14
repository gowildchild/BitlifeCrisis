"""                  "Code sharp to rock, 
  without renting a nuclear power plant!"
,-----.  ,--.  ,--.  ,--.,--. ,---.        
|  |) /_ `--',-'  '-.|  |`--'/  .-' ,---.  
|  .-.  \,--.'-.  .-'|  |,--.|  `-,| .-. : BitlifeCrisis (btlc)
|  '--' /|  |  |  |  |  ||  ||  .-'\   --. (c)2009-2026 by Gunther Voet,
`------' `--'  `--'  `--'`--'`--'   `----' All Rights Reserved        
 ,-----.,------. ,--. ,---.  ,--. ,---.    
'  .--./|  .--. '|  |'   .-' |  |'   .-'   ---
|  |    |  '--'.'|  |`.  `-. |  |`.  `-.   Execution Tracer & 
'  '--'\|  |\  \ |  |.-'    ||  |.-'    |  Real-Time Debugger and Code Summary
 `-----'`--' '--'`--'`-----' `--'`-----'   ---
 
Produces deterministic step-by-step register snapshots and >BBBBI atom traces
for cross-language porting (JavaScript, Berry, Lua, Forth, eBPF, Subleq, ...)
"""

from __future__ import annotations

import struct
import sys
import time
from typing import Any, Callable, Dict, List, Optional, TextIO, Union

from .cryptographics import hkdf_sha256, sha256_trunc32, u32
from .envelope import PolyCrisisEnvelope
from .polykinetic import PolyPerpetual
from .registers import RegisterBank
from .vm import BitlifeAssembler, BitlifeVM


def build_summary(
    profile: Dict[str, Any],
    master_secret: Optional[Union[str, bytes]] = None,
) -> Dict[str, Any]:
    """Return a complete structural and bytecode summary of a BTLC JSON profile."""
    bank = RegisterBank.from_profile(profile)
    env = profile.get("envelope", {})
    use_aead = "AEAD_ENVELOPE" in env.get("crypto", [])

    key_fingerprint: Optional[str] = None
    if use_aead and master_secret is not None:
        sec = master_secret.encode("utf-8") if isinstance(master_secret, str) else master_secret
        derived = hkdf_sha256(sec, b"\x00\x00\x00\x00", b"btlc-aead-v1", 32)
        key_fingerprint = f"{sha256_trunc32(derived):08x}"

    slots_summary = []
    for slot in bank.slots.values():
        slots_summary.append(
            {
                "alias": slot.alias,
                "register": f"R{slot.register_index}",
                "span": slot.register_span,
                "datasize": slot.datasize,
                "slice_index": slot.slice_index,
                "bit_offset": slot.bit_offset,
                "bit_mask": f"0x{slot.bit_mask:08x}" if slot.bit_mask is not None else None,
                "source": slot.source,
                "pillar": slot.pillar,
            }
        )

    pipelines_summary = []
    for pipe in profile.get("execution_pipelines", []):
        steps_out = []
        for step in pipe.get("steps", []):
            atom = BitlifeAssembler.compile_step(step, bank)
            steps_out.append(
                {
                    "step_id": step.get("step_id"),
                    "transform": step.get("transform", "NONE"),
                    "lexicon": step.get("lexicon", {}),
                    "target": step.get("target_alias"),
                    "operand": step.get("operand_alias"),
                    "salt": step.get("salt_alias"),
                    "atom_hex": atom.pack().hex(),
                }
            )
        pipelines_summary.append(
            {
                "pipeline_id": pipe.get("pipeline_id"),
                "description": pipe.get("description", ""),
                "group_mode": pipe.get("group_mode", "CHAIN_ALL"),
                "steps": steps_out,
                "on_pass_action": pipe.get("on_pass_action"),
                "on_fail_branch": pipe.get("on_fail_branch"),
            }
        )

    return {
        "meta": profile.get("meta", {}),
        "protocol": profile.get("protocol", {}),
        "envelope": {
            "prefix": env.get("prefix", "PC1"),
            "magic_hex": env.get("magic_hex", "4152"),
            "encrypted_aead": use_aead,
            "key_fingerprint": key_fingerprint,
            "crypto": env.get("crypto", []),
            "algorithms": env.get("algorithms", []),
            "verify": env.get("verify", []),
            "trailer_fields": env.get("trailer_fields", []),
        },
        "registers": {
            "count": bank.count,
            "word_width_bits": 32,
            "slots": slots_summary,
        },
        "pipelines": pipelines_summary,
        "failure_branches": profile.get("failure_branches", {}),
        "endpoint_contract": profile.get("endpoint_contract", {}),
        "ratchet_and_state": profile.get("ratchet_and_state", {}),
    }


def run_trace(
    token: str,
    profile: Dict[str, Any],
    live_context: Optional[Dict[str, Any]] = None,
    master_secret: Optional[Union[str, bytes]] = None,
    on_event: Optional[Callable[[str, Dict[str, Any]], None]] = None,
) -> Dict[str, Any]:
    """Execute a token with full step-by-step register & atom tracing."""
    ctx = dict(live_context or {})
    now_epoch = int(ctx.get("now_epoch", time.time()))
    events: List[Dict[str, Any]] = []

    def emit(stage: str, payload: Dict[str, Any]) -> None:
        entry = {"stage": stage, **payload}
        events.append(entry)
        if on_event is not None:
            on_event(stage, entry)

    decoded = PolyCrisisEnvelope.unpack(token, master_secret=master_secret)
    emit(
        "UNPACK_ENVELOPE",
        {
            "valid": decoded.valid,
            "reason": decoded.reason,
            "encrypted": decoded.encrypted,
            "wire_words_hex": [f"0x{w:08x}" for w in decoded.wire_words],
            "trailer_map": decoded.trailer_map,
        },
    )

    if not decoded.valid:
        deflect = profile.get("failure_branches", {}).get("DEFAULT_DEFLECT", {})
        verdict = {
            "valid": False,
            "vm_state": deflect.get("vm_state", "State.DEFLECT"),
            "polyamoric_state": deflect.get("polyamoric_state", "HONEY_SNARE_DEFLECT"),
            "action_code": deflect.get("action_code", decoded.reason),
            "triggered_branch": "DEFAULT_DEFLECT",
        }
        emit("VERDICT", verdict)
        return {"verdict": verdict, "events": events, "next_token": None, "next_endpoint_uri": None}

    vm = BitlifeVM(profile)
    vm.hydrate(decoded.wire_words, decoded.trailer_map, ctx)
    emit(
        "HYDRATE_REGISTERS",
        {
            "registers_hex": {k: f"0x{v:08x}" for k, v in vm.bank.dump().items()},
            "aliases": vm.bank.dump_aliases(),
        },
    )

    failed_branches: List[str] = []
    pipelines = profile.get("execution_pipelines", [])

    for pipe in pipelines:
        pipe_id = pipe["pipeline_id"]
        group_mode = pipe.get("group_mode", "CHAIN_ALL")
        steps = pipe.get("steps", [])
        passed_count = 0

        for step in steps:
            atom_hex = BitlifeAssembler.compile_step(step, vm.bank).pack().hex()
            t_alias = step["target_alias"]
            o_alias = step.get("operand_alias", t_alias)
            s_alias = step.get("salt_alias")
            before_t = vm.bank.read_alias(t_alias)
            before_o = vm.bank.read_alias(o_alias)
            before_s = vm.bank.read_alias(s_alias) if s_alias else None

            ok = vm._evaluate_step(step, ctx)
            after_t = vm.bank.read_alias(t_alias)
            if ok:
                passed_count += 1

            emit(
                "STEP_EXEC",
                {
                    "pipeline_id": pipe_id,
                    "step_id": step.get("step_id"),
                    "atom_hex": atom_hex,
                    "transform": step.get("transform", "NONE"),
                    "lexicon": step.get("lexicon", {}),
                    "target": {"alias": t_alias, "before": before_t, "after": after_t},
                    "operand": {"alias": o_alias, "value": before_o},
                    "salt": {"alias": s_alias, "value": before_s} if s_alias else None,
                    "passed": ok,
                },
            )
            if not ok and group_mode == "CHAIN_ALL":
                break

        total = len(steps)
        if group_mode == "CHAIN_ANY":
            pipe_passed = passed_count >= 1
        elif group_mode == "CHAIN_QUORUM":
            pipe_passed = passed_count >= int(pipe.get("quorum_min", 1))
        else:
            pipe_passed = passed_count == total

        fail_branch = pipe.get("on_fail_branch", "DEFAULT_DEFLECT")
        if not pipe_passed:
            failed_branches.append(fail_branch)
        emit(
            "PIPELINE_RESULT",
            {
                "pipeline_id": pipe_id,
                "passed": pipe_passed,
                "passed_steps": passed_count,
                "total_steps": total,
                "branch_id": None if pipe_passed else fail_branch,
            },
        )

    stepped = PolyPerpetual.step(token, profile, live_context=ctx, master_secret=master_secret)
    verdict = {
        "valid": stepped["valid"],
        "vm_state": stepped["vm_state"],
        "polyamoric_state": stepped["polyamoric_state"],
        "action_code": stepped["action_code"],
        "triggered_branch": stepped["triggered_branch"],
    }
    emit("VERDICT", verdict)

    if stepped.get("next_token"):
        emit(
            "RATCHET_STEP",
            {
                "next_token": stepped["next_token"],
                "next_endpoint_uri": stepped["next_endpoint_uri"],
                "next_aliases": stepped["aliases"],
            },
        )

    return {
        "verdict": verdict,
        "events": events,
        "next_token": stepped.get("next_token"),
        "next_endpoint_uri": stepped.get("next_endpoint_uri"),
    }


def run_debug(
    token: str,
    profile: Dict[str, Any],
    live_context: Optional[Dict[str, Any]] = None,
    master_secret: Optional[Union[str, bytes]] = None,
    stream: Optional[TextIO] = None,
) -> Dict[str, Any]:
    """Stream real-time execution steps to stdout (or a custom stream) while tracing."""
    out = stream or sys.stdout

    def _printer(stage: str, entry: Dict[str, Any]) -> None:
        if stage == "UNPACK_ENVELOPE":
            out.write(
                f"[BTLC:UNPACK] valid={entry['valid']} reason={entry['reason']} "
                f"aead={entry['encrypted']} words={entry['wire_words_hex']}\n"
            )
        elif stage == "HYDRATE_REGISTERS":
            out.write(f"[BTLC:HYDRATE] regs={entry['registers_hex']}\n")
        elif stage == "STEP_EXEC":
            t = entry["target"]
            o = entry["operand"]
            out.write(
                f"[BTLC:STEP] {entry['pipeline_id']}.{entry['step_id']} "
                f"atom={entry['atom_hex']} tf={entry['transform']} "
                f"{t['alias']}:{t['before']}->{t['after']} vs {o['alias']}:{o['value']} "
                f"=> {'PASS' if entry['passed'] else 'FAIL'}\n"
                )
        elif stage == "PIPELINE_RESULT":
            out.write(
                f"[BTLC:PIPE] {entry['pipeline_id']} passed={entry['passed']} "
                f"({entry['passed_steps']}/{entry['total_steps']}) branch={entry['branch_id']}\n"
                )
        elif stage == "VERDICT":
            out.write(
                f"[BTLC:VERDICT] valid={entry['valid']} vm={entry['vm_state']} "
                f"poly={entry['polyamoric_state']} action={entry['action_code']}\n"
            )
        elif stage == "RATCHET_STEP":
            out.write(
                f"[BTLC:RATCHET] next_uri={entry['next_endpoint_uri']} "
                f"next_token={entry['next_token'][:36]}...\n"
            )
          
        out.flush()

    return run_trace(
        token=token,
        profile=profile,
        live_context=live_context,
        master_secret=master_secret,
        on_event=_printer,
    )
