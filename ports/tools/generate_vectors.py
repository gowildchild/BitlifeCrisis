#!/usr/bin/env python3
"""100% schema-driven golden vector & developer blueprint generator for all btlc templates.
Zero hardcoded field names, register indices, or template counts.
"""
from __future__ import annotations

import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "master"))

import btlc  # noqa: E402
from btlc.cryptographics import sha256_trunc32  # noqa: E402

WIDTH_MAX = {
    "BOOL": 0x1,
    "NIBBLE": 0xF,
    "BYTE": 0xFF,
    "WORD": 0xFFFF,
    "DOUBLE": 0xFFFFFFFF,
    "QWORD_MERGED": 0xFFFFFFFF,
}


def synthesize_context(profile: dict) -> tuple[dict, dict, list[dict]]:
    """Derive valid_context, drift_context, and developer blueprint purely from profile JSON."""
    rm = profile.get("registers") or profile.get("register_map") or {}
    slots = rm.get("slots", [])
    pipes = profile.get("pipelines") or profile.get("execution_pipelines") or []

    slot_by_alias = {s["alias"]: s for s in slots if "alias" in s}
    valid_ctx: dict = {}
    blueprint: list[dict] = []

    # 1. Inspect every slot declared in the profile (no hardcoded field names)
    for s in slots:
        alias = s.get("alias", "")
        source = s.get("source", "WIRE_PAYLOAD")
        width_name = s.get("datasize", "DOUBLE")
        max_val = WIDTH_MAX.get(width_name, 0xFFFFFFFF)
        key = s.get("context_key") or alias.lower()

        if source == "LIVE_CONTEXT":
            default_val = s.get("default_value") if s.get("default_value") is not None else min(1, max_val)
            valid_ctx[key] = default_val
            blueprint.append({
                "context_key": key,
                "register": f"R{s.get('register_index', 0)}",
                "alias": alias,
                "width": width_name,
                "max_value": max_val,
                "required": True,
                "constraints": [],
            })

    bp_by_key = {b["context_key"]: b for b in blueprint}

    # 2. Walk every pipeline step to satisfy relational & bitwise constraints dynamically
    for pipe in pipes:
        mode = pipe.get("group_mode", "CHAIN_ALL")
        steps = pipe.get("steps", [])
        # For ANY_MATCH pipelines, satisfying the first step is sufficient; for CHAIN_ALL, satisfy all
        target_steps = steps[:1] if mode == "ANY_MATCH" and steps else steps

        for step in target_steps:
            t_alias = step.get("target_alias", "")
            s_alias = step.get("source_alias", "")
            t_slot = slot_by_alias.get(t_alias, {})
            s_slot = slot_by_alias.get(s_alias, {})

            op = step.get("operator") or step.get("Operators") or ""
            cmp_op = step.get("compare") or step.get("Compares") or ""
            shift_op = step.get("shift") or step.get("Shifts") or ""
            eval_op = step.get("evaluation") or step.get("Evaluation") or ""
            imm = step.get("immediate")

            # Resolve right-hand target value from immediate or paired WIRE_PAYLOAD slot default
            rhs = imm if imm is not None else s_slot.get("default_value")

            if t_slot.get("source") == "LIVE_CONTEXT":
                key = t_slot.get("context_key") or t_alias.lower()
                max_val = WIDTH_MAX.get(t_slot.get("datasize", "DOUBLE"), 0xFFFFFFFF)
                cur = int(valid_ctx.get(key, 0))

                if rhs is not None:
                    r_int = int(rhs) & max_val
                    if shift_op == "AND" or op in ("IN", "INCLUDES"):
                        cur = (cur | r_int) & max_val
                        rule = f"bitmask includes 0x{r_int:x}"
                    elif op == "EXCLUDES":
                        cur = cur & (~r_int & max_val)
                        rule = f"bitmask excludes 0x{r_int:x}"
                    elif op in ("BIGGER", "GREATER") or cmp_op == "GREATER" or eval_op in ("HIGHER", "ABOVE"):
                        cur = min(max_val, r_int + 1)
                        rule = f"> {r_int}"
                    elif op in ("LESSER", "LESS") or cmp_op == "LESS" or eval_op in ("LOWER", "BELOW"):
                        cur = max(0, r_int - 1)
                        rule = f"< {r_int}"
                    elif op == "OUT" or cmp_op in ("NOT_EQUAL", "APART", "DIFFERENT"):
                        cur = (r_int ^ 1) & max_val
                        rule = f"!= {r_int}"
                    else:
                        cur = r_int
                        rule = f"== {r_int}"
                elif eval_op == "ZERO":
                    cur = 0
                    rule = "== 0"
                elif eval_op == "NON":
                    cur = max(1, cur)
                    rule = "!= 0"
                else:
                    rule = f"{op or cmp_op or 'MATCH'} {s_alias}".strip()

                valid_ctx[key] = cur
                if key in bp_by_key:
                    bp_by_key[key]["constraints"].append(rule)

    # 3. Synthesize a deterministic drift/breach context by flipping the first LIVE_CONTEXT field
    drift_ctx = dict(valid_ctx)
    if blueprint:
        first = blueprint[0]
        k = first["context_key"]
        max_v = first["max_value"]
        drift_ctx[k] = (int(valid_ctx[k]) ^ max_v) if max_v == 1 else ((int(valid_ctx[k]) + 1) ^ max_v) & max_v

    return valid_ctx, drift_ctx, blueprint


def generate_all(out_path: pathlib.Path) -> None:
    tpl_dir = ROOT / "master" / "btlc" / "templates"
    canonical_path = ROOT / "master" / "btlc" / "vectors" / "btlc_vectors.json"
    canonical = json.loads(canonical_path.read_text(encoding="utf-8")) if canonical_path.exists() else {}
    canonical_profiles = canonical.get("profile_vectors", {})

    profile_vectors: dict = {}
    for p in sorted(tpl_dir.glob("*.json")):
        stem = p.stem
        profile = json.loads(p.read_text(encoding="utf-8"))
        _, drift_ctx, blueprint = synthesize_context(profile)

        # Preserve exact canonical vector bytes if already locked in master/btlc/vectors/btlc_vectors.json
        if stem in canonical_profiles:
            entry = dict(canonical_profiles[stem])
            entry["template_file"] = p.name
            entry["drift_context"] = drift_ctx
            entry["developer_blueprint"] = blueprint
            profile_vectors[stem] = entry
            continue

        valid_ctx, drift_ctx, blueprint = synthesize_context(profile)
        token_hex = btlc.issue(profile, valid_ctx)
        res = btlc.verify_and_step(token_hex, profile, valid_ctx)

        profile_vectors[stem] = {
            "template_file": p.name,
            "token_hex": token_hex,
            "valid_context": valid_ctx,
            "drift_context": drift_ctx,
            "developer_blueprint": blueprint,
            "expected_valid": bool(res.get("valid", True)),
            "expected_vm_state": str(res.get("vm_state", "State.FREE")),
            "expected_polyamoric_state": str(res.get("polyamoric_state", "GREEN_ALL_CLEAR")),
            "next_token_hex": res.get("next_token_hex", ""),
        }

    bundle = {
        "primitives": canonical.get("primitives", {
            "u32_add_wrap": (0xFFFFFFFF + 2) & 0xFFFFFFFF,
            "sha256_trunc32_alice": sha256_trunc32(b"alice"),
        }),
        "template_count": len(profile_vectors),
        "profile_vectors": profile_vectors,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(bundle, indent=2) + "\n", encoding="utf-8")
    print(f"Auto-generated {len(profile_vectors)} moldable profile vectors -> {out_path}")


if __name__ == "__main__":
    dest = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "_site" / "api" / "vectors" / "btlc_vectors_all.json"
    generate_all(dest)

