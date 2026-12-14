""" One clock-cycle is plenty, when you stop importing half 
    the internet . . .           █▀█   ▀ ▄█▄  █   ▀  █▀ █▀█
                                 █▀▀█  █  █ ▄ █   █ ▀█▀ █▀▀       
    █▀▀ █▀█  ▀█▀ █▀▀ ▀█▀ █▀▀     ▀▀▀▀  ▀   ▀  ▀▀  ▀  ▀  ▀▀▀
    █   █▀▀█  █  ▀▀█  █  ▀▀█          Bitlife  Crisis (btlc)         
    ▀▀▀ ▀  ▀ ▀▀▀ ▀▀▀ ▀▀▀ ▀▀▀          bitlifecrisis.xsrv.net
    (c)2009-2026 by Gunther Voet,        All Rights Reserved 

PolyKinetic:
PolyAmoric Handshake Engine and PolyPerpetual Kinetic motion.

Deterministic, stateless wire mutation and GREEN / ORANGE / RED anti-spoofing state engine.
The colors will later dynamic customizable with colors and codes.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple, Union

from .cryptographics import sha256_trunc32, u32
from .envelope import PolyCrisisEnvelope
from .registers import RegisterBank
from .vm import BitlifeVM, VMExecutionResult


@dataclass
class PolyAmoricVerdict:
    state: str  # GREEN_ALL_CLEAR | ORANGE_DRIFT_WARN | RED_LOCK_BREACH | HONEY_SNARE_DEFLECT
    color_hex: str
    lock_seconds_remaining: int = 0
    soft_reset_required: bool = False
    matched_factors: int = 0
    required_factors: int = 0
    detail: str = ""


class PolyAmoric:
    """
    Stateful-in-wire BGP anti-spoofing chain & dynamic arbitrary-order endpoint handshake.
    """

    COLORS = {
        "GREEN_ALL_CLEAR": "#198754",
        "ORANGE_DRIFT_WARN": "#fd7e14",
        "RED_LOCK_BREACH": "#dc3545",
        "HONEY_SNARE_DEFLECT": "#6f42c1",
    }

    @classmethod
    def evaluate_bgp_chain(
        cls,
        prev_counter: int,
        next_counter: int,
        down_counter: int,
        scale: int,
        prev_asn: int,
        next_asn: int,
        last_lock_epoch: int = 0,
        now_epoch: Optional[int] = None,
        lock_duration: int = 15,
    ) -> PolyAmoricVerdict:
        now = int(now_epoch if now_epoch is not None else time.time())
        if last_lock_epoch > 0 and (now - last_lock_epoch) < lock_duration:
            rem = lock_duration - (now - last_lock_epoch)
            return PolyAmoricVerdict(
                state="RED_LOCK_BREACH",
                color_hex=cls.COLORS["RED_LOCK_BREACH"],
                lock_seconds_remaining=rem,
                soft_reset_required=True,
                detail=f"RED lock active ({rem}s remaining) or soft reset required.",
            )

        # Check paired mirror invariant: counter_up + counter_down == scale - 1
        if ((next_counter + down_counter) % scale) != (scale - 1):
            return PolyAmoricVerdict(
                state="RED_LOCK_BREACH",
                color_hex=cls.COLORS["RED_LOCK_BREACH"],
                lock_seconds_remaining=lock_duration,
                soft_reset_required=True,
                detail="Mirror counter invariant broken (up + down != scale - 1).",
            )

        # Counter must strictly advance forward
        if next_counter <= prev_counter:
            return PolyAmoricVerdict(
                state="RED_LOCK_BREACH",
                color_hex=cls.COLORS["RED_LOCK_BREACH"],
                lock_seconds_remaining=lock_duration,
                soft_reset_required=True,
                detail="Counter reversed or stalled (replay/tamper detected).",
            )

        # BGP anti-spoofing progression: next_asn == prev_asn + 1 -> GREEN, else ORANGE
        if u32(next_asn) == u32(prev_asn + 1):
            return PolyAmoricVerdict(
                state="GREEN_ALL_CLEAR",
                color_hex=cls.COLORS["GREEN_ALL_CLEAR"],
                detail="Counter incremented and next_asn == prev_asn + 1.",
            )

        return PolyAmoricVerdict(
            state="ORANGE_DRIFT_WARN",
            color_hex=cls.COLORS["ORANGE_DRIFT_WARN"],
            detail="Counter valid, but ASN chain drifted (next_asn != prev_asn + 1).",
        )

    @classmethod
    def negotiate_dynamic_factors(
        cls,
        advertised_factors: List[str],
        provided_factors: Dict[str, Any],
        expected_hashes: Dict[str, int],
        salt: int,
        anchor_factor: str = "username_hash",
    ) -> PolyAmoricVerdict:
        """
        Evaluates endpoint-advertised factors arriving in arbitrary order.
        Succeeds (GREEN) when all advertised factors match AND the anchor factor is verified.
        """
        if not advertised_factors:
            return PolyAmoricVerdict(
                state="ORANGE_DRIFT_WARN",
                color_hex=cls.COLORS["ORANGE_DRIFT_WARN"],
                detail="No dynamic factors advertised by endpoint.",
            )

        matched = 0
        anchor_ok = False
        for factor in advertised_factors:
            if factor not in provided_factors or factor not in expected_hashes:
                continue
            raw_val = provided_factors[factor]
            computed = (
                sha256_trunc32(raw_val, u32(salt))
                if isinstance(raw_val, str)
                else u32(raw_val)
            )
            if computed == u32(expected_hashes[factor]):
                matched += 1
                if factor == anchor_factor:
                    anchor_ok = True

        total = len(advertised_factors)
        if matched == total and anchor_ok:
            return PolyAmoricVerdict(
                state="GREEN_ALL_CLEAR",
                color_hex=cls.COLORS["GREEN_ALL_CLEAR"],
                matched_factors=matched,
                required_factors=total,
                detail="All dynamic handshake factors verified in arbitrary order.",
            )
        if matched > 0 and anchor_ok:
            return PolyAmoricVerdict(
                state="ORANGE_DRIFT_WARN",
                color_hex=cls.COLORS["ORANGE_DRIFT_WARN"],
                matched_factors=matched,
                required_factors=total,
                detail="Anchor factor verified, partial secondary factors matched.",
            )
        return PolyAmoricVerdict(
            state="RED_LOCK_BREACH",
            color_hex=cls.COLORS["RED_LOCK_BREACH"],
            matched_factors=matched,
            required_factors=total,
            detail="Dynamic factor handshake failed or missing anchor factor.",
        )


class PolyPerpetual:
    """
    Kinetic Stateless Ratchet:
    Validates current token via BitlifeVM, advances mirror counters, mutates rolling salts,
    renders dynamic next endpoint URI, and emits the next PC1 capsule.
    """

    @staticmethod
    def mutate_salt(base_salt: int, context_seed: int, counter_up: int, epoch_seconds: int) -> int:
        minute_bucket = int(epoch_seconds) // 60
        return u32(u32(base_salt) ^ u32(context_seed) ^ u32(counter_up) ^ u32(minute_bucket))

    @staticmethod
    def render_endpoint_uri(
        profile: Dict[str, Any],
        next_salt: int,
        counter_up: int,
        epoch_seconds: int,
        context: Optional[Dict[str, Any]] = None,
    ) -> Optional[str]:
        contract = profile.get("endpoint_contract", {})
        if not contract.get("generates_dynamic_endpoint"):
            return None
        template = str(contract.get("route_template", "/btlc/{id}/{next_salt_hex}"))
        ctx = context or {}
        subs = {
            "id": profile.get("meta", {}).get("id", "default"),
            "next_salt_hex": f"{u32(next_salt):08x}",
            "counter": str(counter_up),
            "epoch_window": str(int(epoch_seconds) // 60),
            "target_object_id": str(ctx.get("target_object_id", "0")),
        }
        uri = template
        for k, v in subs.items():
            uri = uri.replace("{" + k + "}", v)
        return uri

    @classmethod
    def step(
        cls,
        token: str,
        profile: Dict[str, Any],
        live_context: Optional[Dict[str, Any]] = None,
        master_secret: Optional[Union[str, bytes]] = None,
    ) -> Dict[str, Any]:
        live_context = dict(live_context or {})
        now_epoch = int(live_context.get("now_epoch", time.time()))
        decoded = PolyCrisisEnvelope.unpack(token, master_secret=master_secret)

        if not decoded.valid:
            branches = profile.get("failure_branches", {})
            deflect = branches.get("DEFAULT_DEFLECT", {})
            return {
                "valid": False,
                "vm_state": deflect.get("vm_state", "State.DEFLECT"),
                "polyamoric_state": deflect.get("polyamoric_state", "HONEY_SNARE_DEFLECT"),
                "action_code": deflect.get("action_code", decoded.reason),
                "envelope_reason": decoded.reason,
                "next_token": None,
                "next_endpoint_uri": None,
                "registers": {},
                "aliases": {},
            }

        vm = BitlifeVM(profile)
        vm.hydrate(decoded.wire_words, decoded.trailer_map, live_context)
        result: VMExecutionResult = vm.execute(live_context)

        ratchet_cfg = profile.get("ratchet_and_state", {})
        next_token: Optional[str] = None
        next_uri: Optional[str] = None

        if result.valid and ratchet_cfg.get("emit_next_token", False):
            scale = int(ratchet_cfg.get("counter_scale", 65536))
            up_alias = ratchet_cfg.get("up_counter_alias")
            down_alias = ratchet_cfg.get("down_counter_alias")
            salt_alias = ratchet_cfg.get("salt_alias")

            cur_up = vm.bank.read_alias(up_alias) if up_alias and up_alias in vm.bank.slots else 0
            next_up = (cur_up + 1) % scale
            next_down = (scale - 1) - next_up

            if up_alias and up_alias in vm.bank.slots:
                vm.bank.write_alias(up_alias, next_up)
            if down_alias and down_alias in vm.bank.slots:
                vm.bank.write_alias(down_alias, next_down)

            cur_salt = (
                vm.bank.read_alias(salt_alias)
                if salt_alias and salt_alias in vm.bank.slots
                else decoded.trailer_map.get("ROLLING_SALT_32", 0)
            )
            ctx_seed = sha256_trunc32(str(sorted(live_context.items()))) if live_context else 0xA5A55A5A
            next_salt = cls.mutate_salt(cur_salt, ctx_seed, next_up, now_epoch)
            if salt_alias and salt_alias in vm.bank.slots:
                vm.bank.write_alias(salt_alias, next_salt)

            next_trailer = dict(decoded.trailer_map)
            if "MONOTONIC_COUNTER" in next_trailer:
                if ratchet_cfg.get("counter_direction") == "PAIRED_MIRROR" and scale in (4096, 65536):
                    next_trailer["MONOTONIC_COUNTER"] = ((next_up & 0xFFFF) << 16) | (next_down & 0xFFFF)
                else:
                    next_trailer["MONOTONIC_COUNTER"] = next_up
            if "ROLLING_SALT_32" in next_trailer:
                next_trailer["ROLLING_SALT_32"] = next_salt


            next_wire_words = cls._extract_wire_words(vm.bank, len(decoded.wire_words))
            next_token = PolyCrisisEnvelope.pack(
                profile,
                next_wire_words,
                trailer_values=next_trailer,
                master_secret=master_secret,
            )
            next_uri = cls.render_endpoint_uri(
                profile, next_salt, next_up, now_epoch, live_context
            )

        return {
            "valid": result.valid,
            "vm_state": result.vm_state,
            "polyamoric_state": result.polyamoric_state,
            "action_code": result.action_code,
            "lexicon_grants": result.lexicon_grants,
            "lexicon_response": result.lexicon_response,
            "http_status_hint": result.http_status_hint,
            "triggered_branch": result.triggered_branch,
            "next_token": next_token,
            "next_endpoint_uri": next_uri,
            "registers": result.registers,
            "aliases": result.aliases,
            "bytecode_atoms": result.bytecode_atoms,
        }

    @staticmethod
    def _extract_wire_words(bank: RegisterBank, expected_len: int) -> List[int]:
        payload_slots = [s for s in bank.slots.values() if s.source == "WIRE_PAYLOAD"]
        words: List[int] = []
        used_regs: set[int] = set()
        for slot in payload_slots:
            if slot.datasize == "QWORD_MERGED" or slot.register_span == 2:
                words.append(bank.read_reg(slot.register_index))
                words.append(bank.read_reg(slot.register_index + 1))
                used_regs.add(slot.register_index)
                used_regs.add(slot.register_index + 1)
            else:
                if slot.bit_mask is not None and slot.bit_offset is not None:
                    if slot.register_index not in used_regs:
                        words.append(bank.read_reg(slot.register_index))
                        used_regs.add(slot.register_index)
                else:
                    words.append(bank.read_reg(slot.register_index))
                    used_regs.add(slot.register_index)
        while len(words) < expected_len:
            words.append(0)
        return words[:expected_len]

