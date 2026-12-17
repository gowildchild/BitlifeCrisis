#!/usr/bin/env python3 
""" Universal, Stateless, Sub-Milliwatt Bitstream Context Library
┏┓ ╻╺┳╸╻  ╻┏━╸┏━╸  ┏━╸┏━┓╻┏━┓╻┏━┓   (c)2009-2026 by Gunther Voet
┣┻┓┃ ┃ ┃  ┃┣╸ ┣╸   ┃  ┣┳┛┃┗━┓┃┗━┓   All Rights Reserved
┗━┛╹ ╹ ┗━╸╹╹  ┗━╸  ┗━╸╹┗╸╹┗━┛╹┗━┛   https://github.com/gowildchild/BitlifeCrisis/

100% schema- & lexicon-driven golden vector and developer blueprint generator.
Zero hardcoded field names, register indices, opcodes, or template counts.
"""
from __future__ import annotations

import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "master"))

import btlc  # noqa: E402
from btlc.cryptographics import crc32_u32, sha256_trunc32, totp_60s_u32, u32  # noqa: E402

def _field(obj: object, name: str, default: object = None) -> object:
    return obj.get(name, default) if isinstance(obj, dict) else getattr(obj, name, default)

def _load_master_specs() -> tuple[dict[str, set[str]], dict[str, int]]:
    """Load all valid ASM routine names and Datasize bit-widths from master/btlc_lexicon.json."""
    lex_path = ROOT / "master" / "btlc_lexicon.json"
    if not lex_path.exists():
        return {}, {}
    raw = json.loads(lex_path.read_text(encoding="utf-8"))
    classes = raw.get("classes", raw)
    lexicon = {cls: set(members.keys()) for cls, members in classes.items() if isinstance(members, dict)}

    width_bits: dict[str, int] = {}
    datasize_cls = classes.get("Datasize") or classes.get("DATASIZE") or {}
    if isinstance(datasize_cls, dict):
        for name, entry in datasize_cls.items():
            key = str(name).upper()
            if isinstance(entry, dict):
                if isinstance(entry.get("bits"), int):
                    width_bits[key] = min(32, max(1, int(entry["bits"])))
                elif isinstance(entry.get("bit_width"), int):
                    width_bits[key] = min(32, max(1, int(entry["bit_width"])))
                else:
                    v = entry.get("value", entry.get("mask", 0))
                    if isinstance(v, str):
                        v = int(v, 0)
                    if isinstance(v, int) and v > 0:
                        width_bits[key] = min(32, 1 << (v.bit_length() - 1)) if v > 1 else 1
            else:
                v = int(entry, 0) if isinstance(entry, str) else entry
                if isinstance(v, int) and v > 0:
                    width_bits[key] = min(32, 1 << (v.bit_length() - 1)) if v > 1 else 1
    return lexicon, width_bits

def _bits_for_slot(slot: dict, width_bits: dict[str, int]) -> int:
    ds = str(slot.get("datasize", "DOUBLE")).upper()
    if ds == "QWORD_MERGED" or int(slot.get("register_span", 1)) == 2:
        return 64
    if ds in width_bits:
        return width_bits[ds]
    return int(slot.get("bit_width", 32))

def _max_for_slot(slot: dict, width_bits: dict[str, int]) -> int:
    bits = min(64, max(1, _bits_for_slot(slot, width_bits)))
    return (1 << bits) - 1

def _reg_index(slot: dict) -> int:
    if "register_index" in slot:
        return int(slot["register_index"])
    reg = str(slot.get("register", "R0"))
    return int(reg[1:]) if reg.upper().startswith("R") and reg[1:].isdigit() else 0

def _pack_wire_words(slots: list[dict], wire_values: dict[str, int], width_bits: dict[str, int]) -> list[int]:
    """Pack sub-sliced & QWORD_MERGED WIRE_PAYLOAD aliases into big-endian 32-bit register words."""
    wire_slots = [s for s in slots if s.get("source") == "WIRE_PAYLOAD"]
    if not wire_slots:
        return [1]
    reg_indices_set: set[int] = set()
    for s in wire_slots:
        ri = _reg_index(s)
        reg_indices_set.add(ri)
        if _bits_for_slot(s, width_bits) == 64:
            reg_indices_set.add(ri + 1)
    reg_indices = sorted(reg_indices_set)
    reg_to_pos = {r: idx for idx, r in enumerate(reg_indices)}
    words = [0] * len(reg_indices)
    for s in wire_slots:
        alias = s.get("alias", "")
        val = int(wire_values.get(alias, 1)) & _max_for_slot(s, width_bits)
        bits = _bits_for_slot(s, width_bits)
        pos = reg_to_pos[_reg_index(s)]
        if bits == 64:
            words[pos] = (val >> 32) & 0xFFFFFFFF
            words[pos + 1] = val & 0xFFFFFFFF
        else:
            slice_idx = int(s.get("slice_index", s.get("index", 0)))
            shift = slice_idx * bits
            words[pos] = (words[pos] | (val << shift)) & 0xFFFFFFFF
    return words


def _solve_step(
    lhs_val: int,
    rhs_val: int | None,
    max_val: int,
    tokens: set[str],
    lexicon: dict[str, set[str]],
) -> tuple[int, str]:
    """Solve any ASM operator, comparator, shift, evaluation, or math routine for a valid LHS."""
    ops = lexicon.get("Operators", set())
    cmps = lexicon.get("Compares", set())
    shifts = lexicon.get("Shifts", set())
    evals = lexicon.get("Evaluation", set())
    maths = lexicon.get("Math", set())

    # 1. Unary evaluation routines (ZERO, NON, EVEN, ODD, NEGATIVE, POSITIVE, OVERFLOW, UNDERFLOW)
    if "ZERO" in tokens and "ZERO" in evals:
        return 0, "== 0"
    if "NON" in tokens and "NON" in evals:
        return max(1, lhs_val or 1), "!= 0"
    if "EVEN" in tokens and "EVEN" in evals:
        return (lhs_val & ~1) & max_val, "EVEN (bit 0 == 0)"
    if "ODD" in tokens and "ODD" in evals:
        return (lhs_val | 1) & max_val, "ODD (bit 0 == 1)"

    if rhs_val is None:
        return lhs_val, " ".join(sorted(tokens)) or "MATCH"

    r_int = int(rhs_val) & max_val

    # 2. Bitmask & shift routines (AND, OR, XOR, NOT, IN, OUT, INCLUDES, EXCLUDES)
    if ("AND" in tokens and "AND" in shifts) or ({"IN", "INCLUDES"} & tokens and {"IN", "INCLUDES"} & ops):
        return (lhs_val | r_int) & max_val, f"bitmask includes 0x{r_int:x}"
    if ("EXCLUDES" in tokens and "EXCLUDES" in ops) or ("NOT" in tokens and "NOT" in shifts):
        return (lhs_val & ~r_int) & max_val, f"bitmask excludes 0x{r_int:x}"
    if "XOR" in tokens and "XOR" in shifts:
        return (r_int ^ 1) & max_val, f"xor non-zero with 0x{r_int:x}"

    # 3. Inequality & range comparators (GREATER/BIGGER/HIGHER/ABOVE, LESS/LESSER/LOWER/BELOW)
    gt_tokens = {"BIGGER", "GREATER", "HIGHER", "ABOVE", "MORE"} & (ops | cmps | evals)
    if tokens & gt_tokens:
        return min(max_val, r_int + 1), f"> {r_int}"

    lt_tokens = {"LESSER", "LESS", "LOWER", "BELOW", "FEWER"} & (ops | cmps | evals)
    if tokens & lt_tokens:
        return max(0, r_int - 1), f"< {r_int}"

    # 4. Inequality / apart checks (OUT, NOT_EQUAL, APART, DIFFERENT)
    neq_tokens = {"OUT", "NOT_EQUAL", "APART", "DIFFERENT"} & (ops | cmps)
    if tokens & neq_tokens:
        return (r_int ^ 1) & max_val, f"!= {r_int}"

    # 5. Arithmetic / delta alignment (SUB, ADD, DIFF, DELTA)
    if tokens & ({"SUB", "DIFF", "DELTA"} & (maths | ops | cmps)):
        return r_int, f"delta == 0 vs {r_int}"

    # 6. Default equality / exact match (IS, EQUAL, SAME, MATCH, EXACT, MOV, LOAD)
    return r_int, f"== {r_int}"

def synthesize_context(
    profile: dict,
    lexicon: dict[str, set[str]],
    width_bits: dict[str, int] | None = None,
) -> tuple[dict, dict, list[dict], list[int]]:
    """Derive valid_context, drift_context, developer blueprint and packed wire_words."""
    from btlc.cryptographics import crc32_u32, sha256_trunc32, totp_60s_u32, u32

    rm = profile.get("registers") or profile.get("register_map") or {}
    slots = rm.get("slots", [])
    pipes = profile.get("pipelines") or profile.get("execution_pipelines") or []

    def slot_max(s: dict) -> int:
        return _max_for_slot(s, width_bits or {})

    slot_by_alias = {s["alias"]: s for s in slots if "alias" in s}
    valid_ctx: dict[str, int] = {}
    wire_values: dict[str, int] = {}
    derived_scratch: dict[str, int] = {}
    blueprint: list[dict] = []

    # 1. Seed initial slot defaults by source (LIVE_CONTEXT vs WIRE_PAYLOAD / CONSTANT)
    for s in slots:
        alias = s.get("alias", "")
        source = s.get("source", "WIRE_PAYLOAD")
        max_val = slot_max(s)
        raw_def = s.get("default_value") if s.get("default_value") is not None else s.get("immediate")
        default_val = int(raw_def) & max_val if raw_def is not None else min(1, max_val)

        if source == "LIVE_CONTEXT":
            key = s.get("context_key") or alias.lower()
            valid_ctx[key] = default_val
            blueprint.append({
                "context_key": key,
                "register": f"R{_reg_index(s)}",
                "alias": alias,
                "width": s.get("datasize", "DOUBLE"),
                "max_value": max_val,
                "required": True,
                "constraints": [],
            })
        elif source in ("WIRE_PAYLOAD", "CONSTANT"):
            wire_values[alias] = default_val

    bp_by_key = {b["context_key"]: b for b in blueprint}

    # 2. Walk every primary pipeline & step to satisfy transforms, ASM routines and comparators
    for pipe in pipes:
        mode = pipe.get("group_mode", "CHAIN_ALL")
        if mode == "OPTIONAL_FALLBACK":
            continue
        steps = pipe.get("steps", [])
        target_steps = steps[:1] if mode in ("ANY_MATCH", "CHAIN_ANY") and steps else steps

        for step in target_steps:
            t_alias = step.get("target_alias", "")
            o_alias = step.get("operand_alias", "")
            s_alias = o_alias or step.get("source_alias", "")
            salt_alias = step.get("salt_alias") or step.get("source_alias", "")
            t_slot = slot_by_alias.get(t_alias, {})
            s_slot = slot_by_alias.get(s_alias, {})
            o_slot = slot_by_alias.get(o_alias, {})

            # Handle transform steps (SHA256_TRUNC32, TOTP_60S, CRC32, XOR_MASK)
            tf = str(step.get("transform", "NONE")).upper()
            if tf != "NONE":
                in_slot = o_slot if o_alias else t_slot
                in_alias = o_alias or t_alias
                in_key = in_slot.get("context_key") or in_alias.lower()
                raw_in = int(valid_ctx.get(in_key, wire_values.get(in_alias, 1)))
                salt = wire_values.get(salt_alias) if salt_alias else None

                if tf == "SHA256_TRUNC32":
                    raw_bytes = u32(raw_in).to_bytes(4, "big")
                    derived = (
                        sha256_trunc32(raw_bytes, int(salt))
                        if salt is not None
                        else sha256_trunc32(raw_bytes)
                    )
                elif tf == "TOTP_60S":
                    epoch = int(valid_ctx.get("unix_epoch", raw_in))
                    seed = int(wire_values.get(salt_alias, step.get("immediate") or in_slot.get("default_value") or 0))
                    derived = totp_60s_u32(u32(seed), u32(epoch))
                elif tf == "CRC32":
                    derived = crc32_u32(u32(raw_in).to_bytes(4, "big"))
                elif tf == "XOR_MASK":
                    mask = int(step.get("immediate") or wire_values.get(salt_alias, 0))
                    derived = u32(raw_in ^ mask)
                else:
                    derived = raw_in

                derived &= slot_max(t_slot)
                derived_scratch[t_alias] = derived
                if t_slot.get("source") == "WIRE_PAYLOAD":
                    wire_values[t_alias] = derived
                continue

            # Collect all lexicon routine tokens declared on the step or nested inside step["lexicon"]
            lex_dict = step.get("lexicon") if isinstance(step.get("lexicon"), dict) else {}
            tokens = {
                str(v).upper()
                for k, v in {**step, **lex_dict}.items()
                if k not in (
                    "step_id", "target_alias", "source_alias", "operand_alias",
                    "salt_alias", "raw_context_key", "transform", "immediate",
                    "comment", "description", "on_fail", "lexicon", "atom_encoding",
                )
                and isinstance(v, str)
            }

            imm = step.get("immediate")
            if t_alias in derived_scratch and s_slot.get("source") == "WIRE_PAYLOAD":
                # Sync expected WIRE_PAYLOAD anchor with the transform output computed in an earlier step
                wire_values[s_alias] = derived_scratch[t_alias] & slot_max(s_slot)
                continue

            if imm is not None:
                rhs: int | None = int(imm)
            elif s_alias in derived_scratch:
                rhs = derived_scratch[s_alias]
            elif s_slot.get("source") in ("WIRE_PAYLOAD", "CONSTANT"):
                rhs = wire_values.get(s_alias, 1)
            elif s_slot.get("source") == "LIVE_CONTEXT":
                s_key = s_slot.get("context_key") or s_alias.lower()
                rhs = valid_ctx.get(s_key, 1)
            else:
                rhs = s_slot.get("default_value")

            if t_slot.get("source") == "LIVE_CONTEXT":
                key = t_slot.get("context_key") or t_alias.lower()
                max_val = slot_max(t_slot)
                cur = int(valid_ctx.get(key, 0))
                solved, rule = _solve_step(cur, rhs, max_val, tokens, lexicon)
                valid_ctx[key] = solved
                if key in bp_by_key:
                    bp_by_key[key]["constraints"].append(rule)
            elif t_slot.get("source") in ("WIRE_PAYLOAD", "CONSTANT") and s_slot.get("source") == "LIVE_CONTEXT":
                s_key = s_slot.get("context_key") or s_alias.lower()
                w_val = wire_values.get(t_alias, 1)
                max_val = slot_max(s_slot)
                solved, rule = _solve_step(int(valid_ctx.get(s_key, 0)), w_val, max_val, tokens, lexicon)
                valid_ctx[s_key] = solved
                if s_key in bp_by_key:
                    bp_by_key[s_key]["constraints"].append(f"{t_alias} {rule}")

    # 3. Synthesize a deterministic drift/breach context that fails verification
    drift_ctx = dict(valid_ctx)
    if blueprint:
        for bp in blueprint:
            k = bp["context_key"]
            max_v = bp["max_value"]
            cur_v = int(valid_ctx[k])
            for candidate in ((cur_v ^ 1) & max_v, ((cur_v + 1) ^ max_v) & max_v, 0, max_v):
                if candidate == cur_v:
                    continue
                trial = dict(valid_ctx)
                trial[k] = candidate
                # Verify against a throwaway check if needed; keep first mutated key as baseline
                if drift_ctx == valid_ctx:
                    drift_ctx = trial
                break

    wire_words = _pack_wire_words(slots, wire_values, width_bits or {})
    return valid_ctx, drift_ctx, blueprint, wire_words


def generate_all(out_path: pathlib.Path) -> None:
    lexicon, width_bits = _load_master_specs()
    tpl_dir = ROOT / "master" / "btlc" / "templates"
    canonical_path = ROOT / "master" / "btlc" / "vectors" / "btlc_vectors.json"
    canonical = json.loads(canonical_path.read_text(encoding="utf-8")) if canonical_path.exists() else {}
    canonical_profiles = canonical.get("profile_vectors", {})

    profile_vectors: dict = {}
    for p in sorted(tpl_dir.glob("*.json")):
        stem = p.stem
        profile = json.loads(p.read_text(encoding="utf-8"))
        valid_ctx, drift_ctx, blueprint, wire_words = synthesize_context(profile, lexicon, width_bits)

        # Preserve exact canonical vector bytes if already locked in master/btlc/vectors/btlc_vectors.json
        if stem in canonical_profiles:
            entry = dict(canonical_profiles[stem])
            res = btlc.verify_and_step(entry["token_hex"], profile, entry.get("valid_context", {}))
            drift_res = btlc.verify_and_step(entry["token_hex"], profile, drift_ctx)
            entry["template_file"] = p.name
            entry["drift_context"] = drift_ctx
            entry["drift_expected_valid"] = bool(_field(drift_res, "valid", False))
            entry["developer_blueprint"] = blueprint
            entry["expected_valid"] = bool(_field(res, "valid", entry.get("expected_valid", True)))
            entry["expected_vm_state"] = str(_field(res, "vm_state", entry.get("expected_vm_state", "State.FREE")))
            entry["expected_polyamoric_state"] = str(
                _field(res, "polyamoric_state", entry.get("expected_polyamoric_state", "GREEN_ALL_CLEAR"))
            )
            profile_vectors[stem] = entry
            continue

        token_hex = btlc.issue(profile, wire_words)
        res = btlc.verify_and_step(token_hex, profile, valid_ctx)
        drift_res = btlc.verify_and_step(token_hex, profile, drift_ctx)

        profile_vectors[stem] = {
            "template_file": p.name,
            "token_hex": token_hex,
            "valid_context": valid_ctx,
            "drift_context": drift_ctx,
            "drift_expected_valid": bool(_field(drift_res, "valid", False)),
            "developer_blueprint": blueprint,
            "expected_valid": bool(_field(res, "valid", True)),
            "expected_vm_state": str(_field(res, "vm_state", "State.FREE")),
            "expected_polyamoric_state": str(_field(res, "polyamoric_state", "GREEN_ALL_CLEAR")),
            "next_token_hex": str(_field(res, "next_token_hex", None) or _field(res, "next_token", "")),
        }

    bundle = {
        "description": f"Auto-generated hex vectors, drift contexts and developer blueprints across all {len(profile_vectors)} production profiles.",
        "primitives": canonical.get("primitives", {
            "u32_add_wrap": (0xFFFFFFFF + 2) & 0xFFFFFFFF,
            "sha256_trunc32_alice": sha256_trunc32(b"alice"),
        }),
        "template_count": len(profile_vectors),
        "profile_vectors": profile_vectors,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(bundle, indent=2) + "\n", encoding="utf-8")
    print(f"Auto-generated {len(profile_vectors)} profile vectors -> {out_path}")

if __name__ == "__main__":
    dest = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "_site" / "api" / "vectors" / "btlc_vectors_all.json"
    generate_all(dest)

