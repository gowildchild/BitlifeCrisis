"""    Powerful, Economical, Ecological!
       The three words your cloud provider hates most
┌─────┐  ┌─┐ ┌───────┐ ┌─┐      ┌─┐ ┌──────┐ ┌──────┐
└─────┘  └─┘ └───────┘ └─┘      └─┘ └──────┘ └──────┘
┌──────┐ ┌─┐    ┌─┐    ┌─┐      ┌─┐ ┌────┐   ┌───┐   
│ ┌──┐ │ │ │    │ │    │ │      │ │ │ ┌──┘   │ ┌─┘   
│ └──┘ │ │ │    │ │    │ └────┐ │ │ │ │      │ └────┐
└──────┘ └─┘    └─┘    └──────┘ └─┘ └─┘      └──────┘
     ┌──────┐ ┌──────┐ ┌─┐ ┌──────┐ ┌─┐ ┌──────┐  BitlifeCrisis (btlc)
     └──────┘ └──────┘ └─┘ └──────┘ └─┘ └──────┘
     ┌─┐      ┌──────┐ ┌─┐ ┌──────┐ ┌─┐ ┌──────┐  (c)2009-2026 by Gunther Voet
     │ │      │ ┌─┐ ┌┘ │ │ └────┐ │ │ │ └────┐ │  All Rights Reserved
     │ └────┐ │ │ │ │  │ │ ┌────┘ │ │ │ ┌────┘ │  github.com/gowildchild/BitlifeCrisis/
     └──────┘ └─┘ └─┘  └─┘ └──────┘ └─┘ └──────┘

btlc.cli - Zero-dependency Command-Line Interface for BitlifeCrisis (btlc).

Subcommands:
  btlc summary <profile>                         Print structural, register & >BBBBI bytecode summary
  btlc inspect <token> [--profile <profile>]     Unpack & inspect PC1 header, trailer, and registers
  btlc trace <token> <profile> [--context JSON]  Execute token and emit structured step-by-step JSON trace
  btlc debug <token> <profile> [--context JSON]  Stream real-time human-readable execution trace
  btlc gen-manifest [--out PATH] [--ring INT]    Generate deterministic btlc_manifest.json with SHA-256 hashes
  btlc verify-manifest [--manifest PATH]         Verify repo files & ring bitmask against btlc_manifest.json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import (
    debug,
    generate_manifest,
    inspect,
    load_profile,
    summary,
    trace,
    verify_manifest,
)
from .governance import GovernanceValidator, visualmixErrorHandler


def _parse_context(raw_ctx: Optional[str]) -> Dict[str, Any]:
    if not raw_ctx:
        return {}
    p = Path(raw_ctx)
    if p.exists() and p.is_file():
        return json.loads(p.read_text(encoding="utf-8"))
    return json.loads(raw_ctx)


def _cmd_summary(args: argparse.Namespace) -> int:
    res = summary(args.profile, master_secret=args.secret)
    print(json.dumps(res, indent=2))
    return 0

def _cmd_explain(args: argparse.Namespace) -> int:
    """Walk through any JSON profile from start to end purely from its JSON declarations."""
    prof = load_profile(args.profile)
    meta = prof.get("meta", {})
    env = prof.get("envelope", {})
    regs = prof.get("registers", {})
    pipes = prof.get("pipelines", [])
    branches = prof.get("failure_branches", {})
    ratchet = prof.get("ratchet_and_state", {})
    compiled = summary(prof, master_secret=args.secret)

    print("=" * 78)
    print(f"PROFILE : {meta.get('profile_id', args.profile)} — {meta.get('name', '')}")
    print(f"PLANE   : {meta.get('plane', 'UNSPECIFIED')} | VERSION: {meta.get('version', '0.1.0')}")
    if meta.get("description"):
        print(f"PURPOSE : {meta['description']}")
    print("=" * 78)

    # 1. Wire Envelope Geometry
    print("\n[1] WIRE ENVELOPE (PC1 CAPSULE)")
    print(f"  Prefix / Magic : {env.get('prefix', 'PC1')} / {env.get('magic', '0x4152')}")
    print(f"  PolySize Flags : {', '.join(env.get('polysize_flags', [])) or 'NONE'}")
    print(f"  Zones          : {json.dumps(env.get('zones', {}))}")
    print(f"  Trailer Fields : {', '.join(env.get('trailer_fields', [])) or 'NONE'}")
    print(f"  Crypto / Integrity: {env.get('crypto', [])} | {env.get('integrity', [])}")

    # 2. Dynamic Register Bank
    print(f"\n[2] REGISTER BANK ({regs.get('register_count', 0)} x 32-bit registers)")
    for slot in regs.get("slots", []):
        span = f" (span={slot['register_span']})" if slot.get("register_span", 1) > 1 else ""
        mask = f" mask={slot['bit_mask']}>>{slot.get('bit_offset', 0)}" if slot.get("bit_mask") else ""
        src = f"{slot.get('source', 'WIRE_PAYLOAD')}"
        if slot.get("context_key"):
            src += f"[{slot['context_key']}]"
        print(
            f"  R{slot['register_index']:<2} | {slot['alias']:<28} | "
            f"{slot.get('datasize', 'DOUBLE'):<12}{span}{mask} | {src} | pillar={slot.get('pillar', 'META')}"
        )

    # 3. Execution Pipelines & >BBBBI Bytecode
    atom_lookup = {a["step_id"]: a["atom_hex"] for a in compiled.get("bytecode_atoms", [])}
    print(f"\n[3] EXECUTION PIPELINES ({len(pipes)} pipelines)")
    for idx, pipe in enumerate(pipes, 1):
        print(
            f"  Pipeline {idx}: {pipe['pipeline_id']} "
            f"(mode={pipe.get('group_mode', 'CHAIN_ALL')}, "
            f"on_fail={pipe.get('on_fail_branch', 'DEFAULT_DEFLECT')})"
        )
        for step in pipe.get("steps", []):
            sid = step["step_id"]
            atom_hex = atom_lookup.get(sid, "----------------")
            tf = step.get("transform", "NONE")
            rhs = f"immediate={step['immediate']}" if "immediate" in step else step.get("operand_alias", "")
            salt = f" salt={step['salt_alias']}" if step.get("salt_alias") else ""
            lex_str = ", ".join(f"{k}={v}" for k, v in step.get("lexicon", {}).items())
            print(
                f"    -> [{atom_hex}] {sid}: {step['target_alias']} "
                f"({tf}) vs {rhs}{salt} | {{{lex_str}}}"
            )

    # 4. Failure & Fallback Branches
    print(f"\n[4] FAILURE & FALLBACK BRANCHES ({len(branches)} branches)")
    for b_id, b_spec in branches.items():
        fb = f" -> fallback={b_spec['fallback_pipeline']}" if b_spec.get("fallback_pipeline") else ""
        print(
            f"  {b_id:<30} -> action={b_spec.get('action_code')} | "
            f"poly={b_spec.get('polyamoric_state')} | vm={b_spec.get('vm_state')} | "
            f"http={b_spec.get('http_status_hint', '-')}{fb}"
        )

    # 5. Kinetic Ratchet & State Machine
    print("\n[5] KINETIC MOTION: POLYPERPETUAL & POLYAMORIC STATE ENGINE")
    for k, v in ratchet.items():
        print(f"  {k:<28}: {json.dumps(v) if isinstance(v, (dict, list)) else v}")
    print("=" * 78)
    return 0

def _cmd_inspect(args: argparse.Namespace) -> int:
    res = inspect(args.token, profile=args.profile, master_secret=args.secret)
    print(json.dumps(res, indent=2))
    return 0 if res.get("valid_envelope") else 1


def _cmd_trace(args: argparse.Namespace) -> int:
    ctx = _parse_context(args.context)
    res = trace(args.token, args.profile, live_context=ctx, master_secret=args.secret)
    print(json.dumps(res, indent=2))
    return 0 if res.get("verdict", {}).get("valid") else 1


def _cmd_debug(args: argparse.Namespace) -> int:
    ctx = _parse_context(args.context)
    res = debug(args.token, args.profile, live_context=ctx, master_secret=args.secret)
    return 0 if res.get("verdict", {}).get("valid") else 1


def _cmd_gen_manifest(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve() if args.repo_root else None
    manifest = generate_manifest(
        repo_root=repo_root,
        signer_secret=args.secret,
        ring_mask=args.ring,
    )
    out_path = Path(args.out) if args.out else Path("master/btlc_manifest.json")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(
        visualmixErrorHandler.format_notice(
            "notice",
            f"Generated unsigned manifest -> {out_path} ({len(manifest.get('file_hashes', {}))} files hashed). Sign with `btlc sign-manifest`.",
        )
    )
    return 0


def oldcmd_sign_manifest(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve() if args.repo_root else None
    validator = GovernanceValidator(repo_root)
    mpath = Path(args.manifest) if args.manifest else (validator.repo_root / "master" / "btlc_manifest.json")
    updated = validator.sign_manifest(
        manifest_path=mpath,
        signer_role=args.role,
        private_key_path=Path(args.key),
    )
    signed_info = updated.get("master", {}).get("source:core:signed", [0, 0, ""])
    print(
        visualmixErrorHandler.format_notice(
            "notice",
            f"Signed {mpath} as {args.role.upper()} (achieved ring={signed_info[0]}, signers={signed_info[2]}).",
        )
    )
    return 0

def _cmd_sign(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve() if args.repo_root else None
    validator = GovernanceValidator(repo_root)
    mpath = Path(args.manifest) if args.manifest else (validator.repo_root / "master" / "btlc_manifest.json")
    key_dir = Path(args.key_dir) if args.key_dir else None
    audit = validator.interactive_sign_manifest(
        manifest_path=mpath,
        zone=args.zone,
        key_dir=key_dir,
        auto_refresh=not args.no_refresh,
    )
    level = "notice" if audit.valid else "warning"
    details: List[str] = []
    if audit.verified_signers:
        details.append(f"Verified signers : {', '.join(audit.verified_signers)} (ring={audit.ring_supplied})")
    if audit.missing_signers:
        details.append(f"Still missing    : {', '.join(audit.missing_signers)} (requires ring={audit.ring_required})")
    print(
        visualmixErrorHandler.format_notice(
            level,
            audit.messages[0] if audit.messages else "Manifest signing pass complete.",
            exit_code=audit.exit_code or None,
            details=details,
        )
    )
    return audit.exit_code


def _cmd_verify_manifest(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve() if args.repo_root else None
    manifest_path = Path(args.manifest) if args.manifest else None
    audit = verify_manifest(
        manifest_path=manifest_path,
        repo_root=repo_root,
        zone=args.zone,
        supplied_ring_mask=args.ring,
        signer_secret=args.secret,
    )
    if args.json:
        print(
            json.dumps(
                {
                    "valid": audit.valid,
                    "state_mask": audit.state_mask,
                    "exit_code": audit.exit_code,
                    "zone": audit.zone,
                    "ring_required": audit.ring_required,
                    "ring_supplied": audit.ring_supplied,
                    "verified_signers": audit.verified_signers,
                    "missing_signers": audit.missing_signers,
                    "mismatched_files": audit.mismatched_files,
                    "missing_files": audit.missing_files,
                    "untracked_files": audit.untracked_files,
                    "messages": audit.messages,
                },
                indent=2,
            )
        )
    else:
        level = "notice" if audit.valid else "error"
        details: List[str] = []
        if audit.missing_signers:
            details.append(f"Missing signers: {', '.join(audit.missing_signers)}")
        if audit.untracked_files:
            details.append(f"Untracked unsigned files: {', '.join(audit.untracked_files)}")
        if audit.missing_files:
            details.append(f"Missing files: {', '.join(audit.missing_files)}")
        if audit.mismatched_files:
            details.append(f"Modified files: {', '.join(audit.mismatched_files)}")
        print(
            visualmixErrorHandler.format_notice(
                level,
                audit.messages[0] if audit.messages else "Governance audit complete.",
                exit_code=audit.exit_code or None,
                details=details,
            )
        )
    return audit.exit_code


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="btlc",
        description="BitlifeCrisis (btlc) — Zero-Dependency, JSON-Driven BitLife Assembler, Token VM & Governance CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_exp = sub.add_parser("explain", help="Walk through a JSON profile from start to end")
    p_exp.add_argument("profile", help="Template name (e.g. 09_polyamoric_bgp_life) or path to JSON")
    p_exp.add_argument("--secret", default=None, help="Optional AEAD master secret")
    p_exp.set_defaults(func=_cmd_explain)  
  
    p_sum = sub.add_parser("summary", help="Print structural & bytecode summary of a profile")
    p_sum.add_argument("profile", help="Template name (e.g. 01_network_restrictions) or path to JSON")
    p_sum.add_argument("--secret", default=None, help="Optional AEAD master secret for key fingerprint")
    p_sum.set_defaults(func=_cmd_summary)

    p_insp = sub.add_parser("inspect", help="Decode and inspect a PC1 token capsule")
    p_insp.add_argument("token", help="PC1.<hex> token string")
    p_insp.add_argument("--profile", default=None, help="Optional profile to hydrate register aliases")
    p_insp.add_argument("--secret", default=None, help="Optional AEAD master secret")
    p_insp.set_defaults(func=_cmd_inspect)

    p_trace = sub.add_parser("trace", help="Execute a token and output full JSON step trace")
    p_trace.add_argument("token", help="PC1.<hex> token string")
    p_trace.add_argument("profile", help="Template name or path to JSON")
    p_trace.add_argument("--context", default=None, help="JSON string or path to live_context JSON")
    p_trace.add_argument("--secret", default=None, help="Optional AEAD master secret")
    p_trace.set_defaults(func=_cmd_trace)

    p_dbg = sub.add_parser("debug", help="Stream real-time execution steps to stdout")
    p_dbg.add_argument("token", help="PC1.<hex> token string")
    p_dbg.add_argument("profile", help="Template name or path to JSON")
    p_dbg.add_argument("--context", default=None, help="JSON string or path to live_context JSON")
    p_dbg.add_argument("--secret", default=None, help="Optional AEAD master secret")
    p_dbg.set_defaults(func=_cmd_debug)

    p_gen = sub.add_parser("gen-manifest", help="Generate btlc_manifest.json with SHA-256 digests")
    p_gen.add_argument("--out", default="master/btlc_manifest.json", help="Output manifest path")
    p_gen.add_argument("--repo-root", default=None, help="Repository root directory")
    p_gen.add_argument("--ring", type=int, default=246, help="Governance ring bitmask (default: 246)")
    p_gen.add_argument("--secret", default=None, help="Optional HMAC signer secret")
    p_gen.set_defaults(func=_cmd_gen_manifest)

    p_sign = sub.add_parser("sign", help="Refresh manifest, auto-detect ~/.ssh keys, and prompt only for missing keys")
    p_sign.add_argument("--zone", default="master", help="Governance zone (master, core, ports, dist)")
    p_sign.add_argument("--manifest", default=None, help="Path to btlc_manifest.json")
    p_sign.add_argument("--key-dir", default=None, help="Directory to scan for SSH keys (default: ~/.ssh)")
    p_sign.add_argument("--repo-root", default=None, help="Repository root directory")
    p_sign.add_argument("--no-refresh", action="store_true", help="Do not re-hash files before signing")
    p_sign.set_defaults(func=_cmd_sign)
  
    p_ver = sub.add_parser("verify-manifest", help="Verify files & ring clearance against manifest")
    p_ver.add_argument("--manifest", default=None, help="Path to btlc_manifest.json")
    p_ver.add_argument("--repo-root", default=None, help="Repository root directory")
    p_ver.add_argument("--zone", default="master", choices=["master", "ports", "dist"], help="Governance zone")
    p_ver.add_argument("--ring", type=int, default=None, help="Override supplied ring bitmask")
    p_ver.add_argument("--secret", default=None, help="Optional HMAC signer secret")
    p_ver.add_argument("--json", action="store_true", help="Output audit result as JSON")
    p_ver.set_defaults(func=_cmd_verify_manifest)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except Exception as exc:
        print(
            visualmixErrorHandler.format_notice(
                "error", str(exc), exit_code=visualmixErrorHandler.ERR_GENERAL
            ),
            file=sys.stderr,
        )
        return visualmixErrorHandler.ERR_GENERAL


if __name__ == "__main__":
    raise SystemExit(main())
