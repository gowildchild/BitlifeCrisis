""" "Because hallucinating a poem shouldn't cost three towns 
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
Zero-Hardcoded Bitlife-Assembler & Token Virtual Machine

Dynamically loads register maps, execution pipelines, chains (CHAIN_ALL, CHAIN_ANY,
CHAIN_QUORUM) and granular failure branches directly from JSON profiles.

Supports both semantic JSON steps and deterministic 64-bit (>BBBBI) instruction atoms.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple, Union

from .cryptographics import (
    MASK_32,
    MASK_64,
    crc32_u32,
    hmac_sha256_trunc32,
    rotl32,
    rotr32,
    sha256_trunc32,
    sha256_trunc64,
    totp_60s_u32,
    u32,
    u64,
)
from .registers import RegisterBank


@dataclass
class AtomInstruction:
    """Fixed-width 64-bit (8-byte) >BBBBI instruction atom for cross-language ABI parity."""

    b0_op_comp: int
    b1_shift_arith: int
    b2_eval_valid: int
    b3_reg_slice: int
    u32_imm: int

    def pack(self) -> bytes:
        return struct.pack(
            ">BBBBI",
            self.b0_op_comp & 0xFF,
            self.b1_shift_arith & 0xFF,
            self.b2_eval_valid & 0xFF,
            self.b3_reg_slice & 0xFF,
            u32(self.u32_imm),
        )

    @classmethod
    def unpack(cls, raw8: bytes) -> "AtomInstruction":
        if len(raw8) != 8:
            raise ValueError("Instruction atom must be strictly 8 bytes (>BBBBI).")
        b0, b1, b2, b3, imm = struct.unpack(">BBBBI", raw8)
        return cls(b0, b1, b2, b3, imm)


@dataclass
class PipelineOutcome:
    pipeline_id: str
    passed: bool
    group_mode: str
    passed_steps: int
    total_steps: int
    action: str
    branch_id: Optional[str] = None


@dataclass
class VMExecutionResult:
    valid: bool
    vm_state: str
    polyamoric_state: str
    action_code: str
    lexicon_grants: str
    lexicon_response: str
    http_status_hint: int
    triggered_branch: Optional[str]
    pipeline_outcomes: List[PipelineOutcome] = field(default_factory=list)
    registers: Dict[str, int] = field(default_factory=dict)
    aliases: Dict[str, int] = field(default_factory=dict)
    bytecode_atoms: List[str] = field(default_factory=list)


class BitlifeAssembler:
    """Compiles JSON profile execution steps into deterministic 64-bit (>BBBBI) atoms."""

    @staticmethod
    def compile_step(step: Dict[str, Any], bank: RegisterBank) -> AtomInstruction:
        atom = step.get("atom_encoding", {})
        imm_ref = atom.get("u32_imm_ref")
        imm_val = 0
        if isinstance(imm_ref, int):
            imm_val = u32(imm_ref)
        elif isinstance(imm_ref, str) and imm_ref in bank.slots:
            imm_val = u32(bank.read_alias(imm_ref) & MASK_32)
        return AtomInstruction(
            b0_op_comp=int(atom.get("b0_op_comp", 0)),
            b1_shift_arith=int(atom.get("b1_shift_arith", 0)),
            b2_eval_valid=int(atom.get("b2_eval_valid", 0)),
            b3_reg_slice=int(atom.get("b3_reg_slice", 0)),
            u32_imm=imm_val,
        )

    @classmethod
    def compile_profile(cls, profile: Dict[str, Any], bank: RegisterBank) -> List[AtomInstruction]:
        atoms: List[AtomInstruction] = []
        for pipe in profile.get("execution_pipelines", []):
            for step in pipe.get("steps", []):
                atoms.append(cls.compile_step(step, bank))
        return atoms


class BitlifeVM:
    """
    Zero-hardcoding BitlifeCrisis Virtual Machine.
    Hydrates RegisterBank dynamically from wire words, trailer fields, and live_context,
    then executes JSON pipelines without assuming fixed register meanings.
    """

    def __init__(self, profile: Dict[str, Any]) -> None:
        self.profile = profile
        self.bank = RegisterBank.from_profile(profile)
        self.raw_context: Dict[str, Any] = {}

    def hydrate(
        self,
        wire_words: List[int],
        trailer_map: Optional[Dict[str, int]] = None,
        live_context: Optional[Dict[str, Any]] = None,
    ) -> None:
        trailer_map = trailer_map or {}
        live_context = live_context or {}
        self.raw_context.clear()

        # Load wire payload words sequentially across WIRE_PAYLOAD slots
        payload_slots = [
            s for s in self.bank.slots.values() if s.source == "WIRE_PAYLOAD"
        ]
        word_cursor = 0
        reg_to_word_idx: Dict[int, int] = {}
        for slot in payload_slots:
            if slot.datasize == "QWORD_MERGED" or slot.register_span == 2:
                hi = wire_words[word_cursor] if word_cursor < len(wire_words) else 0
                lo = wire_words[word_cursor + 1] if (word_cursor + 1) < len(wire_words) else 0
                self.bank.write_alias(slot.alias, ((hi << 32) | lo) & MASK_64)
                word_cursor += 2
            else:
                if slot.bit_mask is not None and slot.bit_offset is not None:
                    # Packed sub-slices sharing a single wire word
                    if slot.register_index not in reg_to_word_idx:
                        reg_to_word_idx[slot.register_index] = word_cursor
                        word_cursor += 1
                    idx = reg_to_word_idx[slot.register_index]
                    raw_w = wire_words[idx] if idx < len(wire_words) else 0
                    val = (raw_w & slot.bit_mask) >> slot.bit_offset
                    self.bank.write_alias(slot.alias, val)
                else:
                    val = wire_words[word_cursor] if word_cursor < len(wire_words) else 0
                    self.bank.write_alias(slot.alias, val)
                    word_cursor += 1

        # Load trailer slots by matching trailer field keys or slot alias
        for slot in self.bank.slots.values():
            if slot.source == "WIRE_TRAILER":
                matched_val: Optional[int] = None
                if slot.alias in trailer_map:
                    matched_val = trailer_map[slot.alias]
                else:
                    for key, tval in trailer_map.items():
                        if (
                            ("COUNTER" in slot.alias and "COUNTER" in key)
                            or ("COUNTDOWN" in slot.alias and "COUNTER" in key)
                            or ("SALT" in slot.alias and "SALT" in key)
                            or (("TTL" in slot.alias or "EXPIR" in slot.alias or "LOCK_RELEASE" in slot.alias) and "EXPIRES" in key)
                            or ("WINDOW" in slot.alias and "WINDOW" in key)
                            or ("CANARY" in slot.alias and "CANARY" in key)
                            or ("METHOD" in slot.alias and "METHOD" in key)
                            or (("TARGET" in slot.alias or "PROFILE_UUID" in slot.alias or "CARD_PROFILE" in slot.alias) and "TARGET_OBJECT" in key)
                            or ("CRC16" in slot.alias and "CRC16" in key)
                            or ("EXT_" in slot.alias and "EXTENSION" in key)
                        ):
                            matched_val = tval
                            break
                if matched_val is not None:
                    if slot.bit_mask is not None and slot.bit_offset is not None:
                        matched_val = (matched_val & slot.bit_mask) >> slot.bit_offset
                    self.bank.write_alias(slot.alias, matched_val)

        # Load live runtime context values
        for slot in self.bank.slots.values():
            if slot.source == "LIVE_CONTEXT":
                ctx_key = slot.context_key or slot.alias
                if ctx_key in live_context and live_context[ctx_key] is not None:
                    raw_val = live_context[ctx_key]
                    self.raw_context[slot.alias] = raw_val
                    if isinstance(raw_val, str):
                        # Accept hex strings or deterministic CRC32/SHA256 numeric conversion
                        if raw_val.startswith("0x"):
                            num_val = int(raw_val, 16)
                        elif raw_val.isdigit():
                            num_val = int(raw_val)
                        else:
                            num_val = sha256_trunc32(raw_val)
                    else:
                        num_val = int(raw_val)
                    self.bank.write_alias(slot.alias, num_val)

    def _apply_transform(
        self,
        transform: str,
        operand_val: int,
        salt_val: int,
        target_val: int,
        step: Dict[str, Any],
        live_context: Dict[str, Any],
    ) -> int:
        tf = transform.upper().strip()
        if tf == "NONE":
            return operand_val
        if tf == "CRC32":
            return crc32_u32(struct.pack(">I", u32(operand_val)))
        if tf == "SHA256_TRUNC32":
            op_alias = step.get("operand_alias", "")
            raw_key = step.get("raw_context_key")
            if raw_key and raw_key in live_context:
                raw_input: Union[int, str] = live_context[raw_key]
            elif op_alias in self.raw_context and isinstance(self.raw_context[op_alias], str):
                raw_input = self.raw_context[op_alias]
            else:
                raw_input = u32(operand_val)
            return sha256_trunc32(raw_input, u32(salt_val))
        if tf in ("SHA256_TRUNC64", "SHA256_64"):
            op_alias = step.get("operand_alias", "")
            raw_key = step.get("raw_context_key")
            if raw_key and raw_key in live_context:
                raw_input64: Union[int, str] = live_context[raw_key]
            elif op_alias in self.raw_context and isinstance(self.raw_context[op_alias], str):
                raw_input64 = self.raw_context[op_alias]
            else:
                raw_input64 = u64(operand_val)
            return sha256_trunc64(raw_input64, u32(salt_val))
        if tf == "HMAC_SHA256_128":
            op_alias = step.get("operand_alias", "")
            if op_alias in self.raw_context and isinstance(self.raw_context[op_alias], str):
                return sha256_trunc64(self.raw_context[op_alias], u32(salt_val))
            return hmac_sha256_trunc32(u32(salt_val), struct.pack(">I", u32(operand_val)))

        if tf == "ADD_ONE":
            return u32(u32(operand_val) + 1)          
        if tf == "TOTP_60S":
            return totp_60s_u32(u32(salt_val), u32(operand_val))
        if tf == "CIDR_AND":
            return u32(operand_val) & u32(salt_val)
        if tf == "XOR_MASK":
            return u32(operand_val) ^ u32(salt_val)
        if tf == "BIT_OR":
            return u32(target_val) | u32(operand_val)
        if tf == "SHL":
            return u32(operand_val) << (u32(salt_val) & 31)
        if tf == "SHR":
            return u32(operand_val) >> (u32(salt_val) & 31)
        if tf == "ROTL":
            return rotl32(operand_val, salt_val)
        if tf == "ROTR":
            return rotr32(operand_val, salt_val)
        if tf == "ADD_MOD32":
            return u32(u32(target_val) + u32(operand_val))
        if tf == "SUB_MOD32":
            return u32(u32(target_val) - u32(operand_val))
        raise ValueError(f"Unknown VM transform '{transform}'.")

    def _evaluate_step(self, step: Dict[str, Any], live_context: Dict[str, Any]) -> bool:
        target_alias = step["target_alias"]
        operand_alias = step.get("operand_alias", target_alias)
        salt_alias = step.get("salt_alias")
        transform = step.get("transform", "NONE")
        lex = step.get("lexicon", {})

        target_val = self.bank.read_alias(target_alias)
        operand_val = self.bank.read_alias(operand_alias)
        salt_val = self.bank.read_alias(salt_alias) if salt_alias else 0

        alu_transforms = {
            "CIDR_AND", "XOR_MASK", "BIT_OR", "SHL", "SHR",
            "ROTL", "ROTR", "ADD_MOD32", "SUB_MOD32", "ADD_ONE",
        }
        has_comparator = any(
            k in lex for k in ("Compares", "Operators", "Evaluation")
        ) and transform.upper() not in alu_transforms      
        #has_comparator = any(
        #    k in lex for k in ("Compares", "Operators", "Evaluation")
        #)

        # Transform-only ALU / crypto step (stores into target_alias and succeeds)
        if transform.upper() != "NONE" and not has_comparator:
            computed = self._apply_transform(
                transform, operand_val, salt_val, target_val, step, live_context
            )
            self.bank.write_alias(target_alias, computed)
            return True

        lhs = (
            self._apply_transform(transform, operand_val, salt_val, target_val, step, live_context)
            if transform.upper() != "NONE"
            else target_val
        )
        rhs = int(step["immediate"]) if "immediate" in step else operand_val

        op = lex.get("Operators", "")
        cmp_op = lex.get("Compares", "")
        eval_op = lex.get("Evaluation", "")
        shift_op = lex.get("Shifts", "")

        # Bitmask AND evaluation (e.g., Evaluation: ZERO / NON)
        if shift_op == "AND" and not op and not cmp_op:
            masked = u32(lhs) & u32(rhs)
            if eval_op == "ZERO":
                return masked == 0
            if eval_op == "NON":
                return masked != 0
            return masked == u32(rhs)

        # Explicit Compares lexicon keys
        if cmp_op == "NOT_EQUAL" or op == "OUT":
            return lhs != rhs
        if cmp_op == "GREATER":
            return lhs > rhs
        if cmp_op == "LESS":
            return lhs < rhs
        if cmp_op == "GREATER_EQUAL":
            return lhs >= rhs
        if cmp_op == "LESS_EQUAL":
            return lhs <= rhs

        # Operators lexicon keys (MIN, MAX, LESSER, BIGGER, INCLUDES, EXCLUDES, BETWEEN, IN)
        if op == "MIN":
            return lhs > rhs if eval_op == "ABOVE" and step.get("strict") else lhs >= rhs
        if op == "MAX":
            return lhs < rhs if eval_op == "BELOW" and step.get("strict") else lhs <= rhs
        if op == "BIGGER":
            return lhs >= rhs if eval_op == "EQUAL" else lhs > rhs
        if op == "LESSER":
            return lhs <= rhs if eval_op == "EQUAL" else lhs < rhs
        if op == "INCLUDES":
            return (u32(lhs) & u32(rhs)) == u32(rhs)
        if op == "EXCLUDES":
            return (u32(lhs) & u32(rhs)) == 0
        if op == "BETWEEN":
            hi = salt_val if salt_alias else rhs
            return rhs <= lhs <= hi

        return lhs == rhs

    def execute(self, live_context: Optional[Dict[str, Any]] = None) -> VMExecutionResult:
        live_context = live_context or {}
        atoms = [a.pack().hex() for a in BitlifeAssembler.compile_profile(self.profile, self.bank)]
        branches = self.profile.get("failure_branches", {})
        pipelines = self.profile.get("execution_pipelines", [])

        outcomes: List[PipelineOutcome] = []
        failed_branches: List[str] = []
        primary_pipelines = [
            p for p in pipelines if p.get("group_mode", "CHAIN_ALL") != "OPTIONAL_FALLBACK"
        ]
        pipeline_by_id = {p["pipeline_id"]: p for p in pipelines}

        for pipe in primary_pipelines:
            pipe_id = pipe["pipeline_id"]
            group_mode = pipe.get("group_mode", "CHAIN_ALL")
            steps = pipe.get("steps", [])
            passed_count = 0

            for step in steps:
                if self._evaluate_step(step, live_context):
                    passed_count += 1
                elif group_mode == "CHAIN_ALL":
                    break

            total = len(steps)
            if group_mode == "CHAIN_ALL":
                pipe_passed = passed_count == total
            elif group_mode == "CHAIN_ANY":
                pipe_passed = passed_count >= 1
            elif group_mode == "CHAIN_QUORUM":
                quorum = int(pipe.get("quorum_min", 1))
                pipe_passed = passed_count >= quorum
            else:
                pipe_passed = passed_count == total

            fail_branch = pipe.get("on_fail_branch", "DEFAULT_DEFLECT")
            outcomes.append(
                PipelineOutcome(
                    pipeline_id=pipe_id,
                    passed=pipe_passed,
                    group_mode=group_mode,
                    passed_steps=passed_count,
                    total_steps=total,
                    action=pipe.get("on_pass_action", "Grants.ACCEPT") if pipe_passed else fail_branch,
                    branch_id=None if pipe_passed else fail_branch,
                )
            )
            if not pipe_passed:
                failed_branches.append(fail_branch)

        if not failed_branches:
            self.bank.write_reg(0, 1)  # State.FREE
            return VMExecutionResult(
                valid=True,
                vm_state="State.FREE",
                polyamoric_state="GREEN_ALL_CLEAR",
                action_code="ALLOW",
                lexicon_grants="Grants.ACCEPT",
                lexicon_response="Response.SIGNAL",
                http_status_hint=200,
                triggered_branch=None,
                pipeline_outcomes=outcomes,
                registers=self.bank.dump(),
                aliases=self.bank.dump_aliases(),
                bytecode_atoms=atoms,
            )

        # Compound all-fail override (e.g., PoC 04 WARN_USER when every pipeline fails)
        ratchet_cfg = self.profile.get("ratchet_and_state", {})
        compound_branch = ratchet_cfg.get("compound_all_fail_branch")
        if compound_branch and len(failed_branches) == len(primary_pipelines) and len(primary_pipelines) > 1:
            chosen_branch_id = compound_branch
        else:
            chosen_branch_id = failed_branches[0]

        default_deflect_spec = {
            "action_code": "HONEY_SNARE",
            "vm_state": "State.DEFLECT",
            "polyamoric_state": "HONEY_SNARE_DEFLECT",
            "lexicon_grants": "Grants.DROP",
            "lexicon_response": "Response.CRITICAL",
            "http_status_hint": 403,
        }
        branch_spec = branches.get(
            chosen_branch_id,
            branches.get("DEFAULT_DEFLECT", default_deflect_spec),
        )

        # Run OPTIONAL_FALLBACK pipeline if declared by the triggered failure branch
        fb_pipe_id = branch_spec.get("fallback_pipeline")
        if fb_pipe_id and fb_pipe_id in pipeline_by_id:
            fb_pipe = pipeline_by_id[fb_pipe_id]
            fb_steps = fb_pipe.get("steps", [])
            fb_passed = sum(1 for st in fb_steps if self._evaluate_step(st, live_context))
            fb_ok = fb_passed == len(fb_steps)
            chosen_branch_id = (
                fb_pipe.get("on_pass_action", "Grants.GRANT")
                if fb_ok
                else fb_pipe.get("on_fail_branch", chosen_branch_id)
            )
            if chosen_branch_id in branches:
                branch_spec = branches.get(
                    chosen_branch_id,
                    branches.get("DEFAULT_DEFLECT", default_deflect_spec),
                )
            elif fb_ok:
                self.bank.write_reg(0, 1)
                return VMExecutionResult(
                    valid=True,
                    vm_state="State.FREE",
                    polyamoric_state="GREEN_ALL_CLEAR",
                    action_code="ALLOW_FALLBACK",
                    lexicon_grants=chosen_branch_id,
                    lexicon_response="Response.SIGNAL",
                    http_status_hint=200,
                    triggered_branch=None,
                    pipeline_outcomes=outcomes,
                    registers=self.bank.dump(),
                    aliases=self.bank.dump_aliases(),
                    bytecode_atoms=atoms,
                )

        self.bank.write_reg(0, 0)
        return VMExecutionResult(
            valid=False,
            vm_state=branch_spec.get("vm_state", "State.DEFLECT"),
            polyamoric_state=branch_spec.get("polyamoric_state", "RED_LOCK_BREACH"),
            action_code=branch_spec.get("action_code", "DENY"),
            lexicon_grants=branch_spec.get("lexicon_grants", "Grants.DENY"),
            lexicon_response=branch_spec.get("lexicon_response", "Response.CRITICAL"),
            http_status_hint=int(branch_spec.get("http_status_hint", 403)),
            triggered_branch=chosen_branch_id,
            pipeline_outcomes=outcomes,
            registers=self.bank.dump(),
            aliases=self.bank.dump_aliases(),
            bytecode_atoms=atoms,
        )
