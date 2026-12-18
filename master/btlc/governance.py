"""  One tidy minicomputer serving a million humans  
            . . . without breaking a sweat
▄▄▄▄▄▄▄  ▄▄▄ ▄▄▄▄▄▄▄▄▄ ▄▄▄    ▄▄▄ ▄▄▄▄▄▄▄ ▄▄▄▄▄▄▄
█▄▄▄▄▄█  ███ █▄▄▄▄▄▄▄█ ███    ███ █▄▄▄▄▄█ █▄▄▄▄▄█
▄▄▄▄▄▄▄▄ ███    ▄▄▄    ███    ███ ▄▄▄▄▄▄  ▄▄▄▄▄▄ 
██▄▄▄▄██ ███    ███    ███    ███ ██▄▄▄█  ██▄▄▄█ 
███  ███ ███    ███    ███    ███ ███     ███    
██▀▀▀▀██ ███    ███    ██▀▀▀█ ███ ███     ██▀▀▀▀█
▀▀▀▀▀▀▀▀ ▀▀▀    ▀▀▀    ▀▀▀▀▀▀ ▀▀▀ ▀▀▀     ▀▀▀▀▀▀▀
     ▄▄▄▄▄▄▄▄ ▄▄▄▄▄▄▄▄ ▄▄▄ ▄▄▄▄▄▄▄ ▄▄▄ ▄▄▄▄▄▄▄
     █▄▄▄▄▄▄█ █▄▄▄▄▄▄█ ███ █▄▄▄▄▄█ ███ █▄▄▄▄▄█  Bitlife Crisis (btlc)
     ▄▄▄      ▄▄▄▄▄▄▄▄ ███ ▄▄▄▄▄▄▄ ███ ▄▄▄▄▄▄▄  (c)2009-2026 by Gunther Voet
     ███      ██▄▄▄█▄█ ███ █▄▄▄▄██ ███ █▄▄▄▄██  All Rights Reserved
     ███      ███ ███  ███     ███ ███     ███
     ██▀▀▀▀▀█ ███ ██▀█ ███ █▀▀▀▀██ ███ █▀▀▀▀██  github.com/gowildchild/BitlifeCrisis/

governance - Zero-dependency Governance & Manifest Integrity Engine for BitlifeCrisis.

Loads all zone scan rules, build masks, signer bitweights, public keys, and
verified-user policies dynamically from `master/btlc_config_manifest.json`.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import tempfile
import time
import urllib.request
from dataclasses import dataclass, field
from enum import IntFlag
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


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
            meta = (
                ""
                if (level in ("info", "debug") or not exit_code)
                else f" file=governance.py::[Exit Code {exit_code}]"
            )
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


def _load_governance_policy(repo_root: Optional[Path] = None) -> Dict[str, Any]:
    """Load governance policy and zones from `master/btlc_config_manifest.json` (fallback `btlc_config.json`)."""
    here = Path(__file__).resolve().parent
    root = (
        Path(repo_root).resolve()
        if repo_root
        else (here.parent.parent if here.parent.name == "master" else here.parent)
    )
    candidates = [
        root / "master" / "btlc_config_manifest.json",
        here.parent / "btlc_config_manifest.json",
        here / "btlc_config_manifest.json",
        root / "btlc_config_manifest.json",
        root / "master" / "btlc_config.json",
        here.parent / "btlc_config.json",
        here / "btlc_config.json",
    ]
    for cfg_path in candidates:
        if cfg_path.exists():
            try:
                data = json.loads(cfg_path.read_text(encoding="utf-8"))
                if "governance" in data:
                    policy = dict(data["governance"])
                    if isinstance(data.get("parameters"), dict):
                        for k, v in data["parameters"].items():
                            policy.setdefault(k, v)
                    for top_key in ("zones", "publicKeys", "meta"):
                        if top_key in data and top_key not in policy:
                            policy[top_key] = data[top_key]
                    return policy
            except (OSError, json.JSONDecodeError):
                continue
    raise FileNotFoundError(
        "btlc_config_manifest.json with 'governance' policy not found in master/."
    )



def _resolve_intflag(flag_cls: type[IntFlag], spec: Any) -> int:
    """Resolve an IntFlag bitmask from a list of flag names, pipe-delimited string, hex/int."""
    if spec is None:
        return 0
    if isinstance(spec, int):
        return spec
    if isinstance(spec, str):
        s = spec.strip()
        if s.startswith("0x") or s.isdigit():
            return int(s, 0)
        tokens = [t.strip() for t in s.split("|") if t.strip()]
    elif isinstance(spec, (list, tuple)):
        tokens = [str(t).strip() for t in spec if str(t).strip()]
    else:
        raise ValueError(f"Unsupported bitmask spec for {flag_cls.__name__}: {spec!r}")

    mask = 0
    for name in tokens:
        if name.startswith("0x") or name.isdigit():
            mask |= int(name, 0)
        elif hasattr(flag_cls, name):
            mask |= int(getattr(flag_cls, name))
        else:
            raise ValueError(f"Unknown flag '{name}' for {flag_cls.__name__}.")
    return mask


@dataclass
class GovernanceAuditResult:
    valid: bool
    state_mask: int
    exit_code: int
    ring_required: int
    ring_supplied: int
    zone: str
    build_mask: int = 0
    build_perm_mask: int = 0
    verified_signers: List[str] = field(default_factory=list)
    missing_signers: List[str] = field(default_factory=list)
    section_hashes: Dict[str, str] = field(default_factory=dict)
    mismatched_files: List[str] = field(default_factory=list)
    mismatched_details: List[str] = field(default_factory=list)
    missing_files: List[str] = field(default_factory=list)
    untracked_files: List[str] = field(default_factory=list)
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
    Config-driven Governance & Manifest Integrity Engine:
      - Reads all zone scan rules, build_masks, build_perm, signer bitweights,
        storage keys, and verified_users from `master/btlc_config_manifest.json`.
      - Emits per-line `(M= <manifest_hash> - C= <current_hash>)` diffs.
      - Verifies OpenSSH Ed25519 signatures or zone-scoped GitHub verified users.
    """

    def __init__(self, repo_root: Optional[Path] = None) -> None:
        if repo_root is None:
            here = Path(__file__).resolve().parent
            self.repo_root = (
                here.parent.parent if here.parent.name == "master" else here.parent
            )
        else:
            self.repo_root = Path(repo_root).resolve()

        self.gov_cfg = _load_governance_policy(self.repo_root)
        self.default_manifest_rel: str = str(
            self.gov_cfg.get("manifest_path", "master/btlc_manifest.json")
        )
        self.ssh_namespace: str = str(
            self.gov_cfg.get("ssh_sign_namespace", "btlc-governance-manifest")
        )
        self.base_signing_mask: int = int(
            self.gov_cfg.get(
                "base_signing_mask",
                int(
                    bitlifeGovernSigning.SIGN_MAGIC_STRING
                    | bitlifeGovernSigning.SIGN_SHA256_HASH
                    | bitlifeGovernSigning.SIGN_WITH_VERIFIED
                    | bitlifeGovernSigning.SIGN_TIME
                ),
            )
        )
        self.chain_bonus_mask: int = int(
            self.gov_cfg.get("chain_bonus_mask", int(bitlifeGovernSigning.SIGN_CHAIN))
        )
        self.signer_bits: Dict[str, int] = {
            str(k).upper(): int(v)
            for k, v in self.gov_cfg.get("signer_bits", {}).items()
        }
        self.public_keys: Dict[str, List[str]] = {
            str(k).upper(): list(v)
            for k, v in self.gov_cfg.get("publicKeys", {}).items()
        }
        self.zones_cfg: Dict[str, Dict[str, Any]] = {
            str(k).lower(): dict(v)
            for k, v in self.gov_cfg.get("zones", {}).items()
        }

    def _resolve_manifest_path(self, manifest_path: Optional[Path]) -> Path:
        if manifest_path is not None:
            return Path(manifest_path)
        return self.repo_root / self.default_manifest_rel

    def _resolve_zones(self, zone: Optional[str]) -> List[str]:
        if not zone or str(zone).lower() == "all":
            return list(self.zones_cfg.keys())
        zkey = str(zone).lower()
        self._zone_spec(zkey)
        return [zkey]

    def _zone_spec(self, zone: str) -> Dict[str, Any]:
        zkey = zone.lower()
        if zkey not in self.zones_cfg:
            raise KeyError(
                f"Zone '{zone}' is not defined in btlc_config_manifest.json "
                f"(available: {list(self.zones_cfg)})."
            )
        return self.zones_cfg[zkey]

    def _zone_requirements(self, zone: str) -> Tuple[int, List[str]]:
        zspec = self._zone_spec(zone)
        return int(zspec.get("ring_required", 0)), [
            str(r).upper() for r in zspec.get("required_signers", [])
        ]

    def _zone_build_masks(self, zone: str) -> Tuple[int, int]:
        """Resolve configured `build_masks` (bitlifeGovernBuildMasks) and `build_perm` for `zone`."""
        zspec = self._zone_spec(zone)
        b_mask = _resolve_intflag(bitlifeGovernBuildMasks, zspec.get("build_masks"))
        p_mask = _resolve_intflag(bitlifeGovernBuildPerm, zspec.get("build_perm"))
        return b_mask, p_mask

    def _scan_zone_files(self, zone: str) -> Tuple[Dict[str, List[str]], Dict[str, str]]:
        """Execute all `scan` rules defined for `zone` in `btlc_config_manifest.json`."""
        zspec = self._zone_spec(zone)
        scan_rules: List[Dict[str, Any]] = zspec.get("scan", [])
        grouped: Dict[str, List[str]] = {}
        file_hashes: Dict[str, str] = {}

        for rule in scan_rules:
            rel_dir = str(rule.get("dir", "")).strip("/")
            target_dir = self.repo_root / rel_dir if rel_dir else self.repo_root
            pattern = str(rule.get("glob", "*"))
            recursive = bool(rule.get("recursive", False))
            exclude_names = set(rule.get("exclude", []))
            exclude_dirs = set(rule.get("exclude_dirs", []))
            exclude_exts = set(rule.get("exclude_ext", []))

            grouped.setdefault(rel_dir or ".", [])
            if not target_dir.is_dir():
                continue

            iterator = target_dir.rglob(pattern) if recursive else target_dir.glob(pattern)
            for fpath in sorted(iterator):
                if not fpath.is_file():
                    continue
                if fpath.name in exclude_names:
                    continue
                if exclude_dirs and any(part in exclude_dirs for part in fpath.parts):
                    continue
                if exclude_exts and fpath.suffix in exclude_exts:
                    continue

                rel_path = fpath.relative_to(self.repo_root).as_posix()
                grouped[rel_dir or "."].append(fpath.name)
                file_hashes[rel_path] = sha256_file(fpath)

        return grouped, file_hashes

    def _compute_role_mask(self, verified_roles: List[str]) -> int:
        mask = self.base_signing_mask
        for role in verified_roles:
            mask |= self.signer_bits.get(role.upper(), 0)
        if self.signer_bits and len(verified_roles) >= len(self.signer_bits):
            mask |= self.chain_bonus_mask
        return mask

    def _verify_zone_github_user(self, zone: str, allowed_users: List[str]) -> bool:
        """
        Verify whether the latest change in `zone` scan paths was committed/uploaded
        by a GitHub-verified user (CI REST API verification or local git signature).
        """
        if not allowed_users:
            return False

        zspec = self._zone_spec(zone)
        scan_dirs = [
            str(r.get("dir", "")).strip("/")
            for r in zspec.get("scan", [])
            if str(r.get("dir", "")).strip("/")
        ]

        if os.environ.get("GITHUB_ACTIONS") == "true":
            repo = os.environ.get("GITHUB_REPOSITORY", "")
            sha = os.environ.get("GITHUB_SHA", "")
            token = os.environ.get("GITHUB_TOKEN", "")
            actor = os.environ.get("GITHUB_ACTOR", "")
            if repo and sha and token and actor in allowed_users:
                req = urllib.request.Request(
                    f"https://api.github.com/repos/{repo}/commits/{sha}",
                    headers={
                        "Authorization": f"Bearer {token}",
                        "Accept": "application/vnd.github+json",
                        "User-Agent": "btlc-governance",
                    },
                )
                try:
                    with urllib.request.urlopen(req, timeout=8) as resp:
                        data = json.loads(resp.read().decode("utf-8"))
                    verified = bool(
                        data.get("commit", {}).get("verification", {}).get("verified")
                    )
                    author_login = (data.get("author") or {}).get("login", "")
                    committer_login = (data.get("committer") or {}).get("login", "")
                    if verified and (
                        author_login in allowed_users or committer_login in allowed_users
                    ):
                        return True
                except Exception:
                    return False

        git_cmd = ["git", "log", "-1", "--format=%G?"]
        if scan_dirs:
            git_cmd.extend(["--", *scan_dirs])
        proc = subprocess.run(
            git_cmd,
            cwd=str(self.repo_root),
            capture_output=True,
            text=True,
            check=False,
        )
        return proc.returncode == 0 and proc.stdout.strip() == "G"

    def find_matching_local_key(
        self, pubkey_line: str, search_dir: Optional[Path] = None
    ) -> Optional[Path]:
        parts = pubkey_line.strip().split()
        if len(parts) < 2:
            return None
        target_blob = f"{parts[0]} {parts[1]}"
        ssh_dir = Path(search_dir).expanduser() if search_dir else Path.home() / ".ssh"
        if not ssh_dir.is_dir():
            return None

        for pub_file in sorted(ssh_dir.glob("*.pub")):
            try:
                content = pub_file.read_text(encoding="utf-8").strip().split()
                if len(content) >= 2 and f"{content[0]} {content[1]}" == target_blob:
                    priv_candidate = pub_file.with_suffix("")
                    if priv_candidate.is_file():
                        return priv_candidate
            except OSError:
                continue
        return None
    def agent_has_key(self, pubkey_line: str) -> bool:
        if not os.environ.get("SSH_AUTH_SOCK"):
            return False
        parts = pubkey_line.strip().split()
        if len(parts) < 2:
            return False
        target_blob = f"{parts[0]} {parts[1]}"
        proc = subprocess.run(["ssh-add", "-L"], capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            return False
        for line in proc.stdout.splitlines():
            lparts = line.strip().split()
            if len(lparts) >= 2 and f"{lparts[0]} {lparts[1]}" == target_blob:
                return True
        return False

    def sign_digest_with_ssh_key(
        self,
        digest_hex: str,
        private_key_path: Optional[Path] = None,
        pubkey_line: Optional[str] = None,
    ) -> str:
        with tempfile.TemporaryDirectory() as tmpdir:
            payload_file = Path(tmpdir) / "digest.txt"
            sig_file = Path(tmpdir) / "digest.txt.sig"
            payload_file.write_text(digest_hex + "\n", encoding="utf-8")

            if pubkey_line:
                key_file = Path(tmpdir) / "agent_signer.pub"
                key_file.write_text(pubkey_line.strip() + "\n", encoding="utf-8")
            elif private_key_path is not None:
                key_file = Path(private_key_path).expanduser().resolve()
                if not key_file.exists():
                    raise FileNotFoundError(f"Private key not found: {key_file}")
            else:
                raise ValueError("Either private_key_path or pubkey_line must be provided.")

            proc = subprocess.run(
                [
                    "ssh-keygen",
                    "-Y",
                    "sign",
                    "-f",
                    str(key_file),
                    "-n",
                    self.ssh_namespace,
                    str(payload_file),
                ],
                capture_output=True,
                text=True,
                check=False,
            )

            if proc.returncode != 0 or not sig_file.exists():
                raise RuntimeError(f"ssh-keygen signing failed: {proc.stderr.strip()}")
            return sig_file.read_text(encoding="utf-8").strip()

    def verify_digest_with_ssh_key(
        self,
        digest_hex: str,
        armored_sig: str,
        signer_role: str,
        public_keys: Dict[str, List[str]],
    ) -> bool:
        if not armored_sig or "BEGIN SSH SIGNATURE" not in armored_sig:
            return False
        key_entry = public_keys.get(signer_role)
        if not key_entry or len(key_entry) < 2:
            return False
        pubkey_line = key_entry[1].strip()
        parts = pubkey_line.split()
        principal = parts[2] if len(parts) >= 3 else signer_role
        with tempfile.TemporaryDirectory() as tmpdir:
            allowed_signers = Path(tmpdir) / "allowed_signers"
            payload_file = Path(tmpdir) / "digest.txt"
            sig_file = Path(tmpdir) / "digest.txt.sig"
            allowed_signers.write_text(f"{principal} {pubkey_line}\n", encoding="utf-8")
            payload_file.write_text(digest_hex + "\n", encoding="utf-8")
            sig_file.write_text(armored_sig.strip() + "\n", encoding="utf-8")
            proc = subprocess.run(
                [
                    "ssh-keygen",
                    "-Y",
                    "verify",
                    "-f",
                    str(allowed_signers),
                    "-I",
                    principal,
                    "-n",
                    self.ssh_namespace,
                    "-s",
                    str(sig_file),
                ],
                input=digest_hex + "\n",
                capture_output=True,
                text=True,
                check=False,
            )
            return proc.returncode == 0

    def generate_manifest(
        self,
        signer_secret: Optional[str] = None,
        ring_mask: int = 0,
        zones: Optional[List[str]] = None,
        existing_manifest: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Generate or refresh configured zones in `btlc_manifest.json` including `build_masks`."""
        from . import __version__

        now_ts = int(time.time())
        target_zones = [z.lower() for z in (zones or list(self.zones_cfg.keys()))]
        base: Dict[str, Any] = dict(existing_manifest or {})

        manifest_doc: Dict[str, Any] = {
            "$schema": "https://json-schema.org",
            "file": {
                "repo": "https://github.com/gowildchild/BitlifeCrisis",
                "path": "/tree/main/master/",
                "filename": "btlc_manifest.json",
                "raw": "https://raw.githubusercontent.com/gowildchild/BitlifeCrisis/refs/heads/main/master/btlc_manifest.json",
                "governance": "https://github.com/gowildchild/BitlifeCrisis/tree/main/master/btlc_manifest.json",
                "attestation": "https://github.com/gowildchild/BitlifeCrisis/tree/main/master/btlc_manifest_integrity.json" 
            },
            "meta": {
                "project": "BitlifeCrisis",
                "prefix": "btlc",
                "category": "integrity",
                "id": "btlc_manifest",
                "name": "GovernanceManifest",
                "title": "BitlifeCrisis multi-zone file manifest",
                "info": "Contains SHA-256 file hashes, build masks and Ed25519 signatures per zone",
                "version": __version__,
                "generated_at": now_ts,
            },
            "integrity": {
              "attestation": {
                "envelope": "future_placeholder",
                "payload":  "future_placeholder",
                "sha256":   "future_placeholder",
                "bundle":   "future_placeholder"
              }
            },
            "publicKeys": {k: list(v) for k, v in self.public_keys.items()},
            "manifest": dict(base.get("manifest", {})),
        }

        for zname, zspec in self.zones_cfg.items():
            h_key = str(zspec.get("hashes_key", f"{zname}_file_hashes"))
            s_key = str(zspec.get("signatures_key", f"{zname}PrivateSigned"))
            if h_key in base:
                manifest_doc[h_key] = dict(base[h_key])
            if s_key in base:
                manifest_doc[s_key] = dict(base[s_key])
            if zname in base and isinstance(base[zname], dict):
                manifest_doc[zname] = dict(base[zname])

        for zname in target_zones:
            zspec = self._zone_spec(zname)
            h_key = str(zspec.get("hashes_key", f"{zname}_file_hashes"))
            s_key = str(zspec.get("signatures_key", f"{zname}PrivateSigned"))
            b_mask, p_mask = self._zone_build_masks(zname)

            grouped, zone_hashes = self._scan_zone_files(zname)
            zone_digest = sha256_canonical_json(zone_hashes)

            manifest_doc[h_key] = zone_hashes
            manifest_doc.setdefault(s_key, {})
            manifest_doc[zname] = {
                "folders": grouped,
                "build_mask": hex(b_mask),
                "build_perm_mask": hex(p_mask),
                "hash": ["OK", now_ts, zone_digest],
                "signed": [0, now_ts, "UNSIGNED"],
            }
            manifest_doc["manifest"][zname] = [zone_digest, "UNSIGNED", now_ts]

        return manifest_doc

    def sign_manifest(
        self,
        manifest_path: Path,
        signer_role: str,
        private_key_path: Optional[Path] = None,
        use_agent: bool = False,
        zone: str = "master",
    ) -> Dict[str, Any]:
        role = signer_role.upper()
        if role not in self.public_keys:
            raise ValueError(
                f"Unknown signer role '{role}'. Expected one of {list(self.public_keys)}."
            )

        zname = zone.lower()
        zspec = self._zone_spec(zname)
        s_key = str(zspec.get("signatures_key", f"{zname}PrivateSigned"))

        mpath = Path(manifest_path)
        manifest = json.loads(mpath.read_text(encoding="utf-8"))
        digest_hex = manifest["manifest"][zname][0]
        pub_keys = manifest.get("publicKeys", self.public_keys)
        pubkey_line = pub_keys[role][1] if use_agent else None

        armored_sig = self.sign_digest_with_ssh_key(
            digest_hex,
            private_key_path=private_key_path,
            pubkey_line=pubkey_line,
        )

        now_ts = int(time.time())
        manifest.setdefault(s_key, {})[role] = {
            "signed_at": now_ts,
            "digest": digest_hex,
            "ssh_signature": armored_sig,
        }

        verified_roles: List[str] = []
        for r_name in self.signer_bits:
            entry = manifest[s_key].get(r_name, {})
            if entry.get("digest") == digest_hex and self.verify_digest_with_ssh_key(
                digest_hex, entry.get("ssh_signature", ""), r_name, pub_keys
            ):
                verified_roles.append(r_name)

        achieved_mask = self._compute_role_mask(verified_roles)
        if isinstance(manifest.get(zname), dict):
            manifest[zname]["signed"] = [
                achieved_mask,
                now_ts,
                ",".join(verified_roles),
            ]
        manifest["manifest"][zname] = [
            digest_hex,
            ",".join(verified_roles),
            now_ts,
        ]
        mpath.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        return manifest

    def interactive_sign_manifest(
        self,
        manifest_path: Optional[Path] = None,
        zone: Optional[str] = None,
        key_dir: Optional[Path] = None,
        auto_refresh: bool = True,
    ) -> GovernanceAuditResult:
        target_zones = self._resolve_zones(zone)
        mpath = self._resolve_manifest_path(manifest_path)
        mpath.parent.mkdir(parents=True, exist_ok=True)

        if auto_refresh or not mpath.exists():
            existing = (
                json.loads(mpath.read_text(encoding="utf-8")) if mpath.exists() else None
            )
            fresh = self.generate_manifest(zones=target_zones, existing_manifest=existing)
            mpath.write_text(json.dumps(fresh, indent=2) + "\n", encoding="utf-8")

        audit = self.verify_manifest(manifest_path=mpath, zone=zone)
        if audit.valid:
            return audit

        manifest = json.loads(mpath.read_text(encoding="utf-8"))
        pub_keys = manifest.get("publicKeys", self.public_keys)

        zones_by_role: Dict[str, List[str]] = {}
        for zname in target_zones:
            z_audit = self._verify_single_zone(mpath, zname)
            for role in z_audit.missing_signers:
                zones_by_role.setdefault(role, []).append(zname)

        for role, role_zones in zones_by_role.items():
            label, pubkey_line = pub_keys.get(role, [role, ""])
            principal = pubkey_line.split()[2] if len(pubkey_line.split()) >= 3 else role
            z_label = ", ".join(role_zones)

            discovered = self.find_matching_local_key(pubkey_line, search_dir=key_dir)
            if discovered is not None:
                print(f"[+] Auto-discovered key for {label} ({principal}) [{z_label}] -> {discovered}")
                for zname in role_zones:
                    self.sign_manifest(
                        mpath, signer_role=role, private_key_path=discovered, zone=zname
                    )
                continue

            while True:
                raw_in = input(
                    f"[?] Key required for {label} ({principal}) [{role} -> {z_label}] — enter private key path (or 'skip'): "
                ).strip()
                if not raw_in or raw_in.lower() == "skip":
                    break
                key_candidate = Path(raw_in).expanduser()
                try:
                    for zname in role_zones:
                        self.sign_manifest(
                            mpath,
                            signer_role=role,
                            private_key_path=key_candidate,
                            zone=zname,
                        )
                    check = self._verify_single_zone(mpath, role_zones[0])
                    if role in check.verified_signers:
                        print(f"[+] Verified & recorded signature for {label} ({principal}) across [{z_label}].")
                        break
                    print(f"[!] Key {key_candidate} did not match {label} ({principal}). Try again.")
                except Exception as exc:
                    print(f"[!] Signing error: {exc}. Try again.")

        return self.verify_manifest(manifest_path=mpath, zone=zone)

    def _verify_single_zone(
        self,
        mpath: Path,
        zname: str,
        supplied_ring_mask: Optional[int] = None,
        signer_secret: Optional[str] = None,
    ) -> GovernanceAuditResult:
        zspec = self._zone_spec(zname)
        req_ring, req_roles = self._zone_requirements(zname)
        expected_build_mask, expected_perm_mask = self._zone_build_masks(zname)
        h_key = str(zspec.get("hashes_key", f"{zname}_file_hashes"))
        s_key = str(zspec.get("signatures_key", f"{zname}PrivateSigned"))

        if not mpath.exists():
            return GovernanceAuditResult(
                valid=False,
                state_mask=int(bitlifeGovernStates.STATE_NOK_FAILURE),
                exit_code=visualmixErrorHandler.ERR_MISSING_MANIFEST,
                ring_required=req_ring,
                ring_supplied=0,
                zone=zname,
                build_mask=expected_build_mask,
                build_perm_mask=expected_perm_mask,
                missing_signers=req_roles,
                messages=[f"Manifest not found at {mpath}"],
            )

        manifest = json.loads(mpath.read_text(encoding="utf-8"))
        recorded_hashes: Dict[str, str] = manifest.get(h_key, {})

        # 1. Verify configured bitlifeGovernBuildMasks attached to zone in manifest
        zone_meta = manifest.get(zname, {})
        if isinstance(zone_meta, dict) and "build_mask" in zone_meta and expected_build_mask:
            recorded_bmask = int(str(zone_meta["build_mask"]), 0)
            if (recorded_bmask & expected_build_mask) != expected_build_mask:
                return GovernanceAuditResult(
                    valid=False,
                    state_mask=int(bitlifeGovernStates.STATE_NOK_FAILURE),
                    exit_code=visualmixErrorHandler.ERR_KEY_VALUE,
                    ring_required=req_ring,
                    ring_supplied=0,
                    zone=zname,
                    build_mask=recorded_bmask,
                    build_perm_mask=expected_perm_mask,
                    messages=[
                        f"Zone '{zname}' build_mask mismatch: got {hex(recorded_bmask)}, "
                        f"expected {hex(expected_build_mask)}."
                    ],
                )

        # 2. Scan live files for zname using rules from btlc_config_manifest.json
        _, live_hashes = self._scan_zone_files(zname)
        mismatched = sorted(
            p
            for p, exp in recorded_hashes.items()
            if p in live_hashes and live_hashes[p] != exp
        )
        missing = sorted(p for p in recorded_hashes if p not in live_hashes)
        untracked = sorted(p for p in live_hashes if p not in recorded_hashes)
        mismatched_details: List[str] = [
            f"{p} (M={recorded_hashes[p]} - C={live_hashes[p]})" for p in mismatched
        ]
        mismatched_details.extend(
            f"{p} (M={recorded_hashes[p]} - C=N/A)" for p in missing
        )
        mismatched_details.extend(
            f"{p} (M=N/A - C={live_hashes[p]})" for p in untracked
        )
        if mismatched or missing or untracked:
            return GovernanceAuditResult(
                valid=False,
                state_mask=int(bitlifeGovernStates.STATE_NOK_FAILURE),
                exit_code=visualmixErrorHandler.ERR_KEY_DRIFTING,
                ring_required=req_ring,
                ring_supplied=0,
                zone=zname,
                build_mask=expected_build_mask,
                build_perm_mask=expected_perm_mask,
                mismatched_files=mismatched,
                mismatched_details=mismatched_details,
                missing_files=missing,
                untracked_files=untracked,
                messages=[
                    f"File integrity violation in '{zname}': {len(mismatched)} modified, "
                    f"{len(missing)} missing, {len(untracked)} untracked unsigned files."
                ],
            )

        # 3. Verify canonical root digest for zname
        overall_digest = sha256_canonical_json(live_hashes)
        manifest_digest = manifest.get("manifest", {}).get(zname, [""])[0]
        if overall_digest != manifest_digest:
            return GovernanceAuditResult(
                valid=False,
                state_mask=int(bitlifeGovernStates.STATE_NOK_FAILURE),
                exit_code=visualmixErrorHandler.ERR_KEY_DRIFTING,
                ring_required=req_ring,
                ring_supplied=0,
                zone=zname,
                build_mask=expected_build_mask,
                build_perm_mask=expected_perm_mask,
                messages=[f"Manifest '{zname}' root digest does not match live file hashes."],
            )

        # 4. Verify cryptographic Ed25519 signatures for `zname`
        pub_keys = manifest.get("publicKeys", self.public_keys)
        priv_signed = manifest.get(s_key, {})

        verified_signers: List[str] = []
        for role_name in self.signer_bits:
            sig_obj = priv_signed.get(role_name, {})
            if (
                sig_obj.get("digest") == overall_digest
                and self.verify_digest_with_ssh_key(
                    overall_digest,
                    sig_obj.get("ssh_signature", ""),
                    role_name,
                    pub_keys,
                )
            ):
                verified_signers.append(role_name)

        missing_signers = [r for r in req_roles if r not in verified_signers]

        # 5. Config-driven verified-user fallback (e.g., `ports.verified_users`)
        allowed_users = [str(u) for u in zspec.get("verified_users", [])]
        if (
            allowed_users
            and "PVT_DEVELOPER" in missing_signers
            and self._verify_zone_github_user(zname, allowed_users)
        ):
            missing_signers.remove("PVT_DEVELOPER")
            verified_signers.append("PVT_DEVELOPER")

        achieved_mask = self._compute_role_mask(verified_signers)

        if missing_signers or achieved_mask < req_ring:
            return GovernanceAuditResult(
                valid=False,
                state_mask=int(bitlifeGovernStates.STATE_NOK_AUTHORIZED),
                exit_code=visualmixErrorHandler.ERR_MISSING_SIGN,
                ring_required=req_ring,
                ring_supplied=achieved_mask,
                zone=zname,
                build_mask=expected_build_mask,
                build_perm_mask=expected_perm_mask,
                verified_signers=verified_signers,
                missing_signers=missing_signers,
                messages=[
                    f"Missing required signature(s) for zone '{zname}': "
                    f"{', '.join(missing_signers) or 'RING_INSUFFICIENT'} "
                    f"(verified={verified_signers or 'NONE'}, ring={achieved_mask}/{req_ring})."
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
            ring_supplied=achieved_mask,
            zone=zname,
            build_mask=expected_build_mask,
            build_perm_mask=expected_perm_mask,
            verified_signers=verified_signers,
            section_hashes={zname: overall_digest},
            messages=[
                f"Manifest '{zname}' & signatures verified ({', '.join(verified_signers)}, "
                f"ring={achieved_mask}, build_mask={hex(expected_build_mask)})."
            ],
        )

    def verify_manifest(
        self,
        manifest_path: Optional[Path] = None,
        zone: Optional[str] = None,
        supplied_ring_mask: Optional[int] = None,
        signer_secret: Optional[str] = None,
    ) -> GovernanceAuditResult:
        target_zones = self._resolve_zones(zone)
        mpath = self._resolve_manifest_path(manifest_path)

        if len(target_zones) == 1:
            return self._verify_single_zone(
                mpath,
                target_zones[0],
                supplied_ring_mask=supplied_ring_mask,
                signer_secret=signer_secret,
            )

        results = [
            self._verify_single_zone(
                mpath,
                z,
                supplied_ring_mask=supplied_ring_mask,
                signer_secret=signer_secret,
            )
            for z in target_zones
        ]
        all_valid = all(r.valid for r in results)
        all_verified = list(dict.fromkeys(s for r in results for s in r.verified_signers))
        all_missing = list(dict.fromkeys(s for r in results for s in r.missing_signers))
        all_mismatched = [f for r in results for f in r.mismatched_files]
        all_details = [d for r in results for d in r.mismatched_details]
        all_missing_files = [f for r in results for f in r.missing_files]
        all_untracked = [f for r in results for f in r.untracked_files]
        all_messages = [m for r in results for m in r.messages]
        combined_hashes = {k: v for r in results for k, v in r.section_hashes.items()}

        first_fail = next((r for r in results if not r.valid), None)
        summary = (
            f"All zones verified ({', '.join(target_zones)})."
            if all_valid
            else first_fail.messages[0]
        )

        return GovernanceAuditResult(
            valid=all_valid,
            state_mask=first_fail.state_mask if first_fail else results[0].state_mask,
            exit_code=first_fail.exit_code if first_fail else 0,
            ring_required=max((r.ring_required for r in results), default=0),
            ring_supplied=min((r.ring_supplied for r in results), default=0),
            zone=",".join(target_zones),
            build_mask=0,
            build_perm_mask=0,
            verified_signers=all_verified,
            missing_signers=all_missing,
            mismatched_files=all_mismatched,
            mismatched_details=all_details,
            missing_files=all_missing_files,
            untracked_files=all_untracked,
            section_hashes=combined_hashes,
            messages=[summary, *all_messages],
        )


def generate_manifest(
    repo_root: Optional[Path] = None,
    signer_secret: Optional[str] = None,
    ring_mask: int = 0,
    zones: Optional[List[str]] = None,
) -> Dict[str, Any]:
    return GovernanceValidator(repo_root).generate_manifest(
        signer_secret=signer_secret, ring_mask=ring_mask, zones=zones
    )

def verify_manifest(
    manifest_path: Optional[Path] = None,
    repo_root: Optional[Path] = None,
    zone: Optional[str] = None,
    supplied_ring_mask: Optional[int] = None,
    signer_secret: Optional[str] = None,
) -> GovernanceAuditResult:
    return GovernanceValidator(repo_root).verify_manifest(
        manifest_path=manifest_path,
        zone=zone,
        supplied_ring_mask=supplied_ring_mask,
        signer_secret=signer_secret,
    )
