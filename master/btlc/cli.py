"""
btlc.cli
~~~~~~~~
Zero-dependency Command-Line Interface for BitlifeCrisis (btlc).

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
    summary,
    trace,
    verify_manifest,
)
from .governance import visualmixErrorHandler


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
            f"Generated manifest -> {out_path} ({len(manifest.get('file_hashes', {}))} files hashed, ring={args.ring})",
        )
    )
    return 0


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
                    "mismatched_files": audit.mismatched_files,
                    "missing_files": audit.missing_files,
                    "messages": audit.messages,
                },
                indent=2,
            )
        )
    else:
        level = "notice" if audit.valid else "error"
        details = []
        if audit.missing_files:
            details.append(f"Missing: {', '.join(audit.missing_files)}")
        if audit.mismatched_files:
            details.append(f"Modified: {', '.join(audit.mismatched_files)}")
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
        description="BitlifeCrisis (btlc) — Zero-Dependency BitLife Assembler, Token VM & Governance CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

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
