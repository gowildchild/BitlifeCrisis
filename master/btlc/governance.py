"""
btlc.governance
~~~~~~~~~~~~~~~
Zero-dependency Governance & Manifest Integrity Engine for BitlifeCrisis.

Implements the exact IntFlag bitmasks, ring thresholds (7 / 55 / 246),
directory zone rules (/master, /ports, /dist), and SHA-256 manifest
verification from the Bitlife Governance Manifest specification.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import dataclass, field
from enum import IntFlag
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .cryptographics import hmac_sha256_trunc32, sha256_trunc32, u32


# ---------------------------------------------------------------------------
# 1. Governance IntFlag Bitmasks (1:1 from Bitlife Governance Manifest)
# ---------------------------------------------------------------------------


class bitlifeGovernBuildMasks(IntFlag):
    BUILDER_NONE = 0
    LOCATION_MASTER_ROOT = 1 << 0
    LOCATION_MASTER_BLUEPRINTS = 1 << 1
    LOCATION_MASTER_BUILD_TOOLS = 1 << 2
    LOCATION_MASTER_TESTS = 1 << 3
    LOCATION_PORTS_ROOT = 1 << 4
    LOCATION_PORTS_BUILD_TOOLS = 1 << 5
    LOCATION_PORTS_BUILD_DIST = 1 << 6
    LOCATION_PORTS_BUILD_APPS = 1 << 7
    LOCATION_PORTS_BUILD_PUBLIC = 1 << 8
    LOCATION_PORTS_LANGUAGES = 1 << 9
    LOCATION_PORTS_INSTALL = 1 << 10
    LOCATION_PORTS_TESTS = 1 << 11
    LOCATION_DIST_ROOT = 1 << 12
    LOCATION_DIST_BUILD_TOOLS = 1 << 13
    LOCATION_DIST_TOOLS = 1 << 14
    LOCATION_DIST_CORE = 1 << 15
    LOCATION_DIST_TEMPLATES = 1 << 16
    LOCATION_DIST_ADDONS = 1 << 17
    LOCATION_DIST_STRUCTS = 1 << 18
    LOCATION_DIST_TESTS = 1 << 19


class bitlifeGovernBuildPerm(IntFlag):
    PERM_NONE = 0
    PERM_CREATE = 1 << 0
    PERM_READ = 1 << 1
    PERM_UPDATE = 1 << 2
    PERM_DELETE = 1 << 3
    PERM_REBUILD = 1 << 4
    PERM_IMMUTABLE = 1 << 5
    PERM_RING_0 = 1 << 6
    PERM_RING_1 = 1 << 7
    PERM_RING_2 = 1 << 8
    CRUD_MONITORING = 1 << 9
    CRUD_HASHING = 1 << 10
    CRUD_SIGNING = 1 << 11
    CRUD_MANIFEST = 1 << 12


class bitlifeGovernBuilder(IntFlag):
    BUILD_NONE = 1 << 0
    BUILD_TOOLS_MASTER = 1 << 1
    BUILD_TOOLS_PORTS = 1 << 2
    BUILD_TOOLS_DIST = 1 << 3
    BUILD_TOOLS_PUBLIC = 1 << 4
    BUILD_TOOLS_TESTS = 1 << 5
    BUILD_DATA_STRUCTURES = 1 << 6
    BUILD_DATA_MERGED = 1 << 7
    BUILD_DATA_SEPARATED = 1 << 8
    BUILD_DATA_VARIABLES = 1 << 9
    BUILD_PORTS_LANGUAGES = 1 << 10
    BUILD_PORTS_ADDONS = 1 << 11
    BUILD_PORTS_PUBLIC = 1 << 12
    BUILD_DIST = 1 << 13
    BUILD_RELEASE = 1 << 14


class bitlifeGovernStates(IntFlag):
    STATE_NONE = 1 << 0
    STATE_IS_POLICY = 1 << 1
    STATE_IS_CHECK = 1 << 2
    STATE_OK_VERIFY = 1 << 3
    STATE_OK_VALIDATED = 1 << 4
    STATE_OK_MANIFEST = 1 << 5
    STATE_OK_INTEGRITY = 1 << 6
    STATE_OK_TEST = 1 << 7
    STATE_BUILD_TOOLS = 1 << 8
    STATE_BUILD_DATA = 1 << 9
    STATE_BUILD_PORTS = 1 << 10
    STATE_BUILD_DIST = 1 << 11
    STATE_BUILD_RELEASE = 1 << 12
    STATE_BUILD_MANIFEST = 1 << 13
    STATE_NOK_POSTPONED = 1 << 14
    STATE_NOK_AUTHORIZED = 1 << 15
    STATE_NOK_FAILURE = 1 << 16
    STATE_NOK_ERROR = 1 << 17
    STATE_BUSY = 1 << 18
    STATE_SUCCESS = 1 << 19


class bitlifeGovernSigning(IntFlag):
    SIGN_MAGIC_STRING = 1
    SIGN_SHA256_HASH = 2
    SIGN_WITH_VERIFIED = 4
    SIGN_TIME = 8
    SIGN_PVT_PLATFORM = 16
    SIGN_PVT_DEVELOPER = 32
    SIGN_PVT_PERSONAL = 64
    SIGN_CHAIN = 128
    SIGN_REQ_PLATFORM = 256
    SIGN_REQ_DEVELOPER = 512
    SIGN_REQ_PERSONAL = 1024
    SIGN_MIN_BIT0 = 2048
    SIGN_MIN_BIT1 = 4096
    SIGN_MIN_FULFILLED = 8192


class bitlifeGovernRing(IntFlag):
    RING_RELEASE = 7
    RING_DIST = 7
    RING_PORT = 55
    RING_TOOLS = 55
    RING_BUILD_TOOLS = 55
    RING_MASTER = 246
    RING_DISTRIBUTE = 246


class bitlifeGovernPort(IntFlag):
    PORT_NONE = 0
    PORT_AGNOSTIC = 1 << 1
    PORT_LEGACY = 1 << 2
    PORT_DATA = 1 << 3
    PORT_LOWLEVEL = 1 << 4
    PORT_HOST = 1 << 5
    PORT_BUILD = 1 << 6
    PORT_MIN_CLK_CYCL = 1 << 7
    PORT_PUBLIC = 1 << 8
    OUTPUT_COMPRESSED = 1 << 9
    OUTPUT_OPTIMIZED = 1 << 10
    OUTPUT_NORMAL = 1 << 11
    OUTPUT_CODE = 1 << 12
    OUTPUT_INDENTED = 1 << 13
    OUTPUT_HUMAN = 1 << 14
    OUTPUT_RESERVED = 1 << 15


class bitlifeGovernPortFormats(IntFlag):
    TO_DATA_NONE = 0
    TO_DATA_JSON = 1 << 1
    TO_DATA_XML = 1 << 2
    TO_DATA_CSV = 1 << 3
    TO_DATA_MD = 1 << 4
    TO_DATA_TXT = 1 << 5
    TO_DATA_YAML = 1 << 6
    TO_DATA_HTML_JS = 1 << 7
    TO_DATA_PDF = 1 << 8


class bitlifeGovernForPortLowLevel(IntFlag):
    PORT_MACH_NONE = 0
    PORT_MACH_ASM = 1 << 1
    PORT_MACH_TOKEN = 1 << 2
    PORT_MACH_SUBLEQ = 1 << 3
    PORT_MACH_EBPF = 1 << 4
    PORT_MACH_FORTH = 1 << 5
    PORT_MACH_BERRY = 1 << 6
    PORT_MACH_LUA = 1 << 7
    PORT_MACH_MICRO_JS = 1 << 8


class bitlifeGovernForPortHost(IntFlag):
    PORT_HOST_NONE = 0
    PORT_SHELL_BASH = 1 << 1
    PORT_SHELL_PS = 1 << 2
    PORT_SHELL_TS = 1 << 3
    PORT_HOST_PYTHON = 1 << 4
    PORT_HOST_PERL = 1 << 5
    PORT_HOST_PHP = 1 << 6
    PORT_NATIVE_C99 = 1 << 7
    PORT_NATIVE_CPP = 1 << 8
    PORT_NATIVE_RUST = 1 << 9


class bitlifeGovernForBuildTarget(IntFlag):
    BUILD_VM_PYTHON = 1 << 0
    BUILD_VM_CPP = 1 << 1
    BUILD_VM_RUST = 1 << 2
    BUILD_VM_TYPESCRIPT = 1 << 3
    BUILD_VM_ESPHOME = 1 << 4
    BUILD_VM_BASH = 1 << 5
    BUILD_VM_POWERSHELL = 1 << 6
    BUILD_VM_PERL = 1 << 7
    BUILD_VM_PHP = 1 << 8


class engineBuildFlow(IntFlag):
    BUILD_NONE = 0
    BUILD_CHECK = 1
    BUILD_STRUCT = 2
    BUILD_CORE = 4
    BUILD_TEMPLATES = 8
    BUILD_ADDONS = 16
    BUILD_APPS = 32
    BUILD_TOOLS = 64
    BUILD_TESTS = 128
    BUILD_PORTS = 256
    BUILD_DIST = 512
    BUILD_LIBRARY = 1024
    BUILD_FIRMWARE = 2048
    BUILD_PACKAGE = 4096


class visualmixErrorHandler:
    """Exit codes & GitHub-aware diagnostic formatter from VisualMIX / BitlifeGovernance."""

    ERR_GENERAL = 1
    ERR_ARGPARSE = 2
    ERR_MISSING_CORE = 4
    ERR_MISSING_LOCAL = 8
    ERR_MISSING_CONFIG = 16
    ERR_MISSING_FILE = 32
    ERR_MISSING_MANIFEST = 33
    ERR_MISSING_SIGN = 62
    ERR_MISSING_KEY = 63
    ERR_KEY = 64
    ERR_KEY_DRIFTING = 65
    ERR_KEY_VALUE = 66
    ERR_KEY_FORMAT = 67
    ERR_MISSING_EXECUTE = 126
    ERR_MISSING_EXE = 127
    ERR_UNKNOWN = 254
    ERR_OUT_OF_RANGE = 255

    ERR_MAP = {
        "error": ("\033[1;31m[!] ERROR", "::error", True),
        "warning": ("\033[1;33m[?] Warning", "::warning", True),
        "notice": ("\033[1;36m[+] Notice", "::notice", True),
        "debug": ("\033[1;35m[-] Debug", "::debug", True),
        "info": ("\033[0;37m[ ] Info", "  Info", True),
        "local": ("\033[0;37m[ ] Local", "", False),
    }

    @classmethod
    def format_notice(
        cls,
        level: str,
        message: str,
        exit_code: Optional[int] = None,
        details: Optional[List[str]] = None,
    ) -> str:
        repo_github = bool(os.environ.get("GITHUB_ACTIONS"))
        notice_style, notice_github, notice_github_allowed = cls.ERR_MAP.get(
            level, cls.ERR_MAP["info"]
        )
        lines: List[str] = []
        if repo_github:
            if not notice_github_allowed:
                return ""
            indent = " " * (len(level) + 2)
            meta = "" if (level in ("info", "debug") or not exit_code) else f" file=governance.py::[Exit Code {exit_code}]"
            lines.append(f"{notice_github}{meta}::{message}")
            for line in details or []:
                lines.append(f"{indent}{line}")
        else:
            indent = " " * 10
            valid_err = {
                v: k
                for k, v in vars(cls).items()
                if k.startswith("ERR_") and isinstance(v, int)
            }
            if exit_code in valid_err:
                full_err = f"{notice_style}_{valid_err[exit_code]} ({exit_code})"
            elif exit_code is not None:
                full_err = f"{notice_style}_{exit_code}"
            else:
                full_err = notice_style
            lines.append(f"  {full_err}: {message}\033[0m")
            for line in details or []:
                lines.append(f"{indent}{line}")
        return "\n".join(lines)
# ---------------------------------------------------------------------------
# 2. Ring Thresholds, Public Key Registry & Manifest Governance Validator
# ---------------------------------------------------------------------------


DEFAULT_PUBLIC_KEYS: Dict[str, Tuple[str, str]] = {
    "PVT_PERSONAL": (
        "Personal",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKn1/r+k9+T5OJyoIjcrkj0DBmLq//x0/sffNMJNWofK existenz-dev-gv@xsrv.net",
    ),
    "PVT_DEVELOPER": (
        "Developer",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGHTQAOnKU4zaM03kASAKmrsps4ROCx8xMQZ4m12Yo8U existenz-dev-gwc@xsrv.net",
    ),
    "PVT_PLATFORM": (
        "Platform",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ4tfhIlXUXCKvFE/HOwkVFTEIjWknHayefpjqTVAwSs existenz@xsrv.net",
    ),
}

ZONE_RING_REQUIREMENTS: Dict[str, int] = {
    "master": int(bitlifeGovernRing.RING_MASTER),        # 246 -> requires Personal + Developer + Platform
    "ports": int(bitlifeGovernRing.RING_PORT),           # 55  -> requires Personal + Developer
    "dist": int(bitlifeGovernRing.RING_RELEASE),         # 7   -> automated / platform release ring
}


@dataclass
class GovernanceAuditResult:
    valid: bool
    state_mask: int
    exit_code: int
    ring_required: int
    ring_supplied: int
    zone: str
    section_hashes: Dict[str, str] = field(default_factory=dict)
    mismatched_files: List[str] = field(default_factory=list)
    missing_files: List[str] = field(default_factory=list)
    messages: List[str] = field(default_factory=list)


def sha256_file(filepath: Path) -> str:
    h = hashlib.sha256()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_canonical_json(obj: Any) -> str:
    canonical = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


class GovernanceValidator:
    """
    Validates directory zone permissions, ring bitmasks (7 / 55 / 246),
    and file SHA-256 hashes against btlc_manifest.json.
    """

    def __init__(self, repo_root: Optional[Path] = None) -> None:
        if repo_root is None:
            # Resolve /master parent or repo root dynamically
            here = Path(__file__).resolve().parent
            self.repo_root = here.parent.parent if here.parent.name == "master" else here.parent
        else:
            self.repo_root = Path(repo_root).resolve()

    def compute_ring_mask(
        self,
        signed_personal: bool = False,
        signed_developer: bool = False,
        signed_platform: bool = False,
        has_magic: bool = True,
        has_sha256: bool = True,
        has_verified: bool = True,
        has_timestamp: bool = True,
    ) -> int:
        mask = 0
        if has_magic:
            mask |= int(bitlifeGovernSigning.SIGN_MAGIC_STRING)
        if has_sha256:
            mask |= int(bitlifeGovernSigning.SIGN_SHA256_HASH)
        if has_verified:
            mask |= int(bitlifeGovernSigning.SIGN_WITH_VERIFIED)
        if has_timestamp:
            mask |= int(bitlifeGovernSigning.SIGN_TIME)
        if signed_platform:
            mask |= int(bitlifeGovernSigning.SIGN_PVT_PLATFORM)
        if signed_developer:
            mask |= int(bitlifeGovernSigning.SIGN_PVT_DEVELOPER)
        if signed_personal:
            mask |= int(bitlifeGovernSigning.SIGN_PVT_PERSONAL)
        if signed_personal and signed_developer and signed_platform:
            mask |= int(bitlifeGovernSigning.SIGN_CHAIN)
        return mask

    def verify_ring_clearance(self, zone: str, supplied_ring_mask: int) -> Tuple[bool, int]:
        required = ZONE_RING_REQUIREMENTS.get(zone.lower(), int(bitlifeGovernRing.RING_MASTER))
        # Check key signer bits (Platform=16, Developer=32, Personal=64)
        req_key_bits = required & (
            int(bitlifeGovernSigning.SIGN_PVT_PLATFORM)
            | int(bitlifeGovernSigning.SIGN_PVT_DEVELOPER)
            | int(bitlifeGovernSigning.SIGN_PVT_PERSONAL)
        )
        ok = (supplied_ring_mask & req_key_bits) == req_key_bits
        return ok, required

    def sign_section_digest(self, section_digest_hex: str, signer_secret: str) -> str:
        sig_u32 = hmac_sha256_trunc32(signer_secret, section_digest_hex)
        full_hmac = hashlib.sha256(
            f"{signer_secret}:{section_digest_hex}:{sig_u32:08x}".encode("utf-8")
        ).hexdigest()
        return full_hmac

    def generate_manifest(
        self,
        signer_secret: Optional[str] = None,
        ring_mask: int = int(bitlifeGovernRing.RING_MASTER),
    ) -> Dict[str, Any]:
        """Scan /master files & templates and generate a deterministic btlc_manifest.json structure."""
        now_ts = int(time.time())
        master_dir = self.repo_root / "master"
        btlc_dir = master_dir / "btlc"
        templates_dir = btlc_dir / "templates"

        root_files = sorted(
            f.name for f in master_dir.glob("*") if f.is_file() and f.name != "btlc_manifest.json"
        )
        core_files = sorted(f.name for f in btlc_dir.glob("*.py") if f.is_file())
        template_files = sorted(f.name for f in templates_dir.glob("*.json") if f.is_file())

        file_hashes: Dict[str, str] = {}
        for rel_base, names in (
            ("master", root_files),
            ("master/btlc", core_files),
            ("master/btlc/templates", template_files),
        ):
            for fname in names:
                fpath = self.repo_root / rel_base / fname
                if fpath.exists():
                    file_hashes[f"{rel_base}/{fname}"] = sha256_file(fpath)

        master_root_digest = sha256_canonical_json(
            {k: v for k, v in file_hashes.items() if k.startswith("master/") and k.count("/") == 1}
        )
        master_core_digest = sha256_canonical_json(
            {k: v for k, v in file_hashes.items() if k.startswith("master/btlc/")}
        )

        master_sig = (
            self.sign_section_digest(master_core_digest, signer_secret)
            if signer_secret
            else sha256_canonical_json({"ring": ring_mask, "digest": master_core_digest})
        )

        master_bitmask = int(
            bitlifeGovernBuildMasks.LOCATION_MASTER_ROOT
            | bitlifeGovernBuildMasks.LOCATION_MASTER_BLUEPRINTS
            | bitlifeGovernBuildMasks.LOCATION_MASTER_BUILD_TOOLS
            | bitlifeGovernBuildMasks.LOCATION_MASTER_TESTS
        )

        return {
            "$schema": "https://json-schema.org",
            "meta": {
                "project": "BitlifeCrisis",
                "prefix": "btlc",
                "name": "GovernanceManifest",
                "version": "0.1.0",
                "generated_at": now_ts,
            },
            "master": {
                "source:root:folder": "/master",
                "source:root:bitmask": hex(master_bitmask),
                "source:root:files": root_files,
                "source:root:hash": ["OK", now_ts, master_root_digest],
                "source:core:root": "/master/btlc",
                "source:core:folders": ["templates/"],
                "source:core:files": core_files,
                "source:core:templates": template_files,
                "source:core:bitmask": hex(
                    int(
                        bitlifeGovernBuildPerm.PERM_READ
                        | bitlifeGovernBuildPerm.PERM_IMMUTABLE
                        | bitlifeGovernBuildPerm.CRUD_HASHING
                        | bitlifeGovernBuildPerm.CRUD_SIGNING
                        | bitlifeGovernBuildPerm.CRUD_MANIFEST
                    )
                ),
                "source:core:hash": ["OK", now_ts, master_core_digest],
                "source:core:signed": [ring_mask, now_ts, master_sig],
            },
            "ports": {
                "target:root:folders": ["/ports"],
                "target:root:bitmask": hex(int(bitlifeGovernBuildMasks.LOCATION_PORTS_ROOT)),
                "target:build:folders": [
                    "/ports/build/tools",
                    "/ports/build/dist",
                    "/ports/build/apps",
                    "/ports/build/api",
                ],
                "target:build:bitmask": hex(
                    int(
                        bitlifeGovernBuildMasks.LOCATION_PORTS_BUILD_TOOLS
                        | bitlifeGovernBuildMasks.LOCATION_PORTS_BUILD_DIST
                        | bitlifeGovernBuildMasks.LOCATION_PORTS_BUILD_APPS
                        | bitlifeGovernBuildMasks.LOCATION_PORTS_BUILD_PUBLIC
                    )
                ),
                "target:lang:folders": [
                    "/ports/lang/berry",
                    "/ports/lang/ebpf",
                    "/ports/lang/forth",
                    "/ports/lang/lua",
                    "/ports/lang/rust",
                    "/ports/lang/subleq",
                    "/ports/lang/perl",
                    "/ports/lang/js",
                    "/ports/lang/python",
                    "/ports/lang/shell",
                ],
                "target:lang:bitmask": hex(int(bitlifeGovernBuildMasks.LOCATION_PORTS_LANGUAGES)),
            },
            "dist": {
                "target:root:folders": ["/dist"],
                "target:root:bitmask": hex(int(bitlifeGovernBuildMasks.LOCATION_DIST_ROOT)),
                "target:core:folders": [
                    "/dist/btlc",
                    "/dist/templates",
                    "/dist/add-ons",
                    "/dist/structures",
                    "/dist/tests",
                ],
                "target:core:bitmask": hex(
                    int(
                        bitlifeGovernBuildMasks.LOCATION_DIST_CORE
                        | bitlifeGovernBuildMasks.LOCATION_DIST_TEMPLATES
                        | bitlifeGovernBuildMasks.LOCATION_DIST_ADDONS
                        | bitlifeGovernBuildMasks.LOCATION_DIST_STRUCTS
                        | bitlifeGovernBuildMasks.LOCATION_DIST_TESTS
                    )
                ),
            },
            "publicKeys": {k: list(v) for k, v in DEFAULT_PUBLIC_KEYS.items()},
            "file_hashes": file_hashes,
            "manifest": {
                "master": [master_core_digest, master_sig, now_ts],
            },
        }

    def verify_manifest(
        self,
        manifest_path: Optional[Path] = None,
        zone: str = "master",
        supplied_ring_mask: Optional[int] = None,
        signer_secret: Optional[str] = None,
    ) -> GovernanceAuditResult:
        mpath = (
            Path(manifest_path)
            if manifest_path
            else (self.repo_root / "master" / "btlc_manifest.json")
        )
        if not mpath.exists():
            return GovernanceAuditResult(
                valid=False,
                state_mask=int(bitlifeGovernStates.STATE_NOK_FAILURE),
                exit_code=visualmixErrorHandler.ERR_MISSING_MANIFEST,
                ring_required=ZONE_RING_REQUIREMENTS.get(zone, 246),
                ring_supplied=0,
                zone=zone,
                messages=[f"Manifest not found at {mpath}"],
            )

        with open(mpath, "r", encoding="utf-8") as f:
            manifest = json.load(f)

        signed_entry = manifest.get("master", {}).get("source:core:signed", [0, 0, ""])
        effective_ring = (
            supplied_ring_mask
            if supplied_ring_mask is not None
            else int(signed_entry[0])
        )
        ring_ok, req_ring = self.verify_ring_clearance(zone, effective_ring)

        mismatched: List[str] = []
        missing: List[str] = []
        for rel_path, expected_sha in manifest.get("file_hashes", {}).items():
            fpath = self.repo_root / rel_path
            if not fpath.exists():
                missing.append(rel_path)
            else:
                actual_sha = sha256_file(fpath)
                if actual_sha != expected_sha:
                    mismatched.append(rel_path)

        sig_ok = True
        manifest_tuple = manifest.get("manifest", {}).get("master", ["", "", 0])
        if signer_secret and len(manifest_tuple) >= 2:
            expected_sig = self.sign_section_digest(manifest_tuple[0], signer_secret)
            sig_ok = expected_sig == manifest_tuple[1]

        if not ring_ok:
            return GovernanceAuditResult(
                valid=False,
                state_mask=int(bitlifeGovernStates.STATE_NOK_AUTHORIZED),
                exit_code=visualmixErrorHandler.ERR_MISSING_SIGN,
                ring_required=req_ring,
                ring_supplied=effective_ring,
                zone=zone,
                mismatched_files=mismatched,
                missing_files=missing,
                messages=[
                    f"Insufficient ring bitmask ({effective_ring}) for zone '{zone}' (requires {req_ring})."
                ],
            )

        if missing or mismatched or not sig_ok:
            return GovernanceAuditResult(
                valid=False,
                state_mask=int(bitlifeGovernStates.STATE_NOK_FAILURE),
                exit_code=(
                    visualmixErrorHandler.ERR_KEY_DRIFTING
                    if mismatched
                    else visualmixErrorHandler.ERR_MISSING_FILE
                ),
                ring_required=req_ring,
                ring_supplied=effective_ring,
                zone=zone,
                mismatched_files=mismatched,
                missing_files=missing,
                messages=[
                    f"Integrity drift detected: {len(mismatched)} modified, {len(missing)} missing, sig_ok={sig_ok}."
                ],
            )

        ok_state = int(
            bitlifeGovernStates.STATE_OK_VERIFY
            | bitlifeGovernStates.STATE_OK_VALIDATED
            | bitlifeGovernStates.STATE_OK_MANIFEST
            | bitlifeGovernStates.STATE_OK_INTEGRITY
            | bitlifeGovernStates.STATE_SUCCESS
        )
        return GovernanceAuditResult(
            valid=True,
            state_mask=ok_state,
            exit_code=0,
            ring_required=req_ring,
            ring_supplied=effective_ring,
            zone=zone,
            section_hashes={"master": manifest_tuple[0]},
            messages=["Manifest & SHA-256 integrity verified."],
        )
