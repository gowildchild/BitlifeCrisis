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

Implements the exact IntFlag bitmasks, ring thresholds (7 / 55 / 246),
directory zone rules (/master, /ports, /dist), and SHA-256 manifest
verification from the Bitlife Governance Manifest specification.
"""

from __future__ import annotations

import hashlib
import subprocess
import tempfile
import json
import os
import time
from dataclasses import dataclass, field
from enum import IntFlag
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .cryptographics import hmac_sha256_trunc32, sha256_trunc32, u32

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

def _load_governance_policy(repo_root: Optional[Path] = None) -> Dict[str, Any]:
    """Load governance publicKeys, zones, and namespace from btlc_config.json."""
    here = Path(__file__).resolve().parent
    root = Path(repo_root).resolve() if repo_root else (
        here.parent.parent if here.parent.name == "master" else here.parent
    )
    candidates = [
        here / "btlc_config.json",
        root / "master" / "btlc_config.json",
        root / "btlc_config.json",
    ]
    for cfg_path in candidates:
        if cfg_path.exists():
            try:
                data = json.loads(cfg_path.read_text(encoding="utf-8"))
                if "governance" in data:
                    return data["governance"]
            except (OSError, json.JSONDecodeError):
                continue
    raise FileNotFoundError(
        "btlc_config.json with 'governance' policy not found in master/ or master/btlc/."
    )


@dataclass
class GovernanceAuditResult:
    valid: bool
    state_mask: int
    exit_code: int
    ring_required: int
    ring_supplied: int
    zone: str
    verified_signers: List[str] = field(default_factory=list)
    missing_signers: List[str] = field(default_factory=list)
    section_hashes: Dict[str, str] = field(default_factory=dict)
    mismatched_files: List[str] = field(default_factory=list)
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
    Enforces Bitlife Governance Manifest rules:
      1. Zero-tolerance detection of modified, missing, OR newly added unsigned files.
      2. Real OpenSSH Ed25519 signature verification (`ssh-keygen -Y verify`) against
         PVT_PERSONAL, PVT_DEVELOPER, and PVT_PLATFORM public keys.
      3. Zone ring clearance enforcement (master=246, core/ports=55, dist=7).
    """

    def __init__(self, repo_root: Optional[Path] = None) -> None:
        if repo_root is None:
            here = Path(__file__).resolve().parent
            self.repo_root = here.parent.parent if here.parent.name == "master" else here.parent
        else:
            self.repo_root = Path(repo_root).resolve()
        self.gov_cfg = _load_governance_policy(self.repo_root)
        self.ssh_namespace: str = str(
            self.gov_cfg.get("ssh_sign_namespace", "btlc-governance-manifest")
        )
        self.public_keys: Dict[str, List[str]] = {
            k: list(v) for k, v in self.gov_cfg.get("publicKeys", {}).items()
        }
        self.zones_cfg: Dict[str, Dict[str, Any]] = dict(self.gov_cfg.get("zones", {}))

    def _zone_requirements(self, zone: str) -> Tuple[int, List[str]]:
        zspec = self.zones_cfg.get(zone.lower()) or self.zones_cfg.get("master", {})
        return int(zspec.get("ring_required", 246)), list(zspec.get("required_signers", []))

    def find_matching_local_key(
        self, pubkey_line: str, search_dir: Optional[Path] = None
    ) -> Optional[Path]:
        """Scan ~/.ssh/*.pub (or custom key dir) to auto-detect the private key matching `pubkey_line`."""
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

    def interactive_sign_manifest(
        self,
        manifest_path: Optional[Path] = None,
        zone: str = "master",
        key_dir: Optional[Path] = None,
        auto_refresh: bool = True,
    ) -> GovernanceAuditResult:
        """
        1. Refreshes manifest file hashes automatically if missing or stale.
        2. Auto-discovers matching private keys in ~/.ssh (or `key_dir`) and signs immediately.
        3. Prompts one-by-one only for any still-missing required signer keys until satisfied.
        """
        mpath = (
            Path(manifest_path)
            if manifest_path
            else (self.repo_root / "master" / "btlc_manifest.json")
        )
        mpath.parent.mkdir(parents=True, exist_ok=True)

        if auto_refresh or not mpath.exists():
            existing_sigs: Dict[str, Any] = {}
            if mpath.exists():
                try:
                    existing_sigs = json.loads(
                        mpath.read_text(encoding="utf-8")
                    ).get("privateSigned", {})
                except (OSError, json.JSONDecodeError):
                    existing_sigs = {}
            fresh = self.generate_manifest()
            fresh["privateSigned"] = existing_sigs
            mpath.write_text(json.dumps(fresh, indent=2) + "\n", encoding="utf-8")

        audit = self.verify_manifest(manifest_path=mpath, zone=zone)
        if audit.valid:
            return audit

        manifest = json.loads(mpath.read_text(encoding="utf-8"))
        pub_keys = manifest.get("publicKeys", self.public_keys)

        for role in list(audit.missing_signers):
            label, pubkey_line = pub_keys.get(role, [role, ""])
            principal = pubkey_line.split()[2] if len(pubkey_line.split()) >= 3 else role

            discovered = self.find_matching_local_key(pubkey_line, search_dir=key_dir)
            if discovered is not None:
                print(f"[+] Auto-discovered key for {label} ({principal}) -> {discovered}")
                self.sign_manifest(mpath, signer_role=role, private_key_path=discovered)
                continue

            while True:
                raw_in = input(
                    f"[?] Key required for {label} ({principal}) [{role}] — enter private key path (or 'skip'): "
                ).strip()
                if not raw_in or raw_in.lower() == "skip":
                    break
                key_candidate = Path(raw_in).expanduser()
                try:
                    self.sign_manifest(mpath, signer_role=role, private_key_path=key_candidate)
                    check = self.verify_manifest(manifest_path=mpath, zone=zone)
                    if role in check.verified_signers:
                        print(f"[+] Verified & recorded signature for {label} ({principal}).")
                        break
                    print(f"[!] Key {key_candidate} did not match {label} ({principal}). Try again.")
                except Exception as exc:
                    print(f"[!] Signing error: {exc}. Try again.")

        return self.verify_manifest(manifest_path=mpath, zone=zone)

    def _scan_master_files(self) -> Tuple[List[str], List[str], List[str], Dict[str, str]]:
        master_dir = self.repo_root / "master"
        btlc_dir = master_dir / "btlc"
        templates_dir = btlc_dir / "templates"

        root_files = sorted(
            f.name for f in master_dir.glob("*")
            if f.is_file() and f.name != "btlc_manifest.json"
        )
        core_files = sorted(f.name for f in btlc_dir.glob("*.py") if f.is_file())
        template_files = sorted(f.name for f in templates_dir.glob("*.json") if f.is_file())
        addons_dir = btlc_dir / "addons"
        addon_files = sorted(f.name for f in addons_dir.glob("*.py") if f.is_file()) if addons_dir.is_dir() else []
        # Include ("master/btlc/addons", addon_files) in the file_hashes loop

        file_hashes: Dict[str, str] = {}
        for rel_base, names in (
            ("master", root_files),
            ("master/btlc", core_files),
            ("master/btlc/addons", addon_files),                    
            ("master/btlc/templates", template_files),
        ):
            for fname in names:
                fpath = self.repo_root / rel_base / fname
                if fpath.exists():
                    file_hashes[f"{rel_base}/{fname}"] = sha256_file(fpath)

        return root_files, core_files, template_files, file_hashes

    def agent_has_key(self, pubkey_line: str) -> bool:
        """Check whether `SSH_AUTH_SOCK` (e.g., SecureCRT / Windows ssh-agent) holds the key."""
        if not os.environ.get("SSH_AUTH_SOCK"):
            return False
        parts = pubkey_line.strip().split()
        if len(parts) < 2:
            return False
        target_blob = f"{parts[0]} {parts[1]}"
        proc = subprocess.run(
            ["ssh-add", "-L"],
            capture_output=True,
            text=True,
            check=False,
        )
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
        """
        Sign a canonical SHA-256 digest using `ssh-keygen -Y sign`.
        Supports both local private key files AND forwarded SSH agents (`SSH_AUTH_SOCK` / SecureCRT).
        """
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
        """Verify an OpenSSH Ed25519 signature against the authorized public key for `signer_role`."""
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
    ) -> Dict[str, Any]:
        """
        Scan /master files & templates and generate an UNSIGNED draft btlc_manifest.json.
        Must be signed via `sign_manifest()` with the required Ed25519 private keys before
        `verify_manifest()` will pass!
        """
        from . import __version__        
        now_ts = int(time.time())
        root_files, core_files, template_files, file_hashes = self._scan_master_files()

        master_root_digest = sha256_canonical_json(
            {k: v for k, v in file_hashes.items() if k.startswith("master/") and k.count("/") == 1}
        )
        master_core_digest = sha256_canonical_json(
            {k: v for k, v in file_hashes.items() if k.startswith("master/btlc/")}
        )
        overall_master_digest = sha256_canonical_json(file_hashes)

        master_bitmask = int(
            bitlifeGovernBuildMasks.LOCATION_MASTER_ROOT
            | bitlifeGovernBuildMasks.LOCATION_MASTER_BLUEPRINTS
            | bitlifeGovernBuildMasks.LOCATION_MASTER_BUILD_TOOLS
            | bitlifeGovernBuildMasks.LOCATION_MASTER_TESTS
        )

        return {
            "$schema": "https://json-schema.org",
            "file": {
               "repo": "https://github.com/gowildchild/BitlifeCrisis",
               "path": "/tree/main/master/btlc",
               "filename": "btlc_manifest.json",
               "raw": "https://raw.githubusercontent.com/gowildchild/BitlifeCrisis/refs/heads/main/master/btlc_manifest.json"
            },                      
            "meta": {
                "project": "BitlifeCrisis",
                "prefix": "btlc",
                "name": "GovernanceManifest",
                "purpose": "BitlifeCrisis file manifest",
                "description": "Contains all hashes for the core BitlifeCrisis files",
                "version": __version__,
                "generated_at": now_ts,
            },
            "master": {
                "source:root:folder": "/master",
                "source:root:bitmask": hex(master_bitmask),
                "source:root:files": root_files,
                "source:root:hash": ["OK", now_ts, master_root_digest],
                "source:core:root": "/master/btlc",
                "source:core:folders": ["addons/", "templates/"],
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
                "source:core:signed": [0, now_ts, "UNSIGNED"],
            },
            "publicKeys": {k: list(v) for k, v in self.public_keys.items()},
            "file_hashes": file_hashes,
            "privateSigned": {},
            "manifest": {
                "master": [overall_master_digest, "UNSIGNED", now_ts],
            },
        }

    def sign_manifest(
        self,
        manifest_path: Path,
        signer_role: str,
        private_key_path: Optional[Path] = None,
        use_agent: bool = False,
    ) -> Dict[str, Any]:
        """
        Cryptographically sign the current manifest digest with an Ed25519 key
        (`PVT_PERSONAL`, `PVT_DEVELOPER`, or `PVT_PLATFORM`) via local file or SSH agent
        and update the verified ring mask.
        """
        role = signer_role.upper()
        if role not in self.public_keys:
            raise ValueError(
                f"Unknown signer role '{role}'. Expected one of {list(self.public_keys)}."
            )

        mpath = Path(manifest_path)
        manifest = json.loads(mpath.read_text(encoding="utf-8"))
        digest_hex = manifest["manifest"]["master"][0]
        pub_keys = manifest.get("publicKeys", self.public_keys)
        pubkey_line = pub_keys[role][1] if use_agent else None
        armored_sig = self.sign_digest_with_ssh_key(
            digest_hex,
            private_key_path=private_key_path,
            pubkey_line=pubkey_line,
        )

        now_ts = int(time.time())
        manifest.setdefault("privateSigned", {})[role] = {
            "signed_at": now_ts,
            "digest": digest_hex,
            "ssh_signature": armored_sig,
        }

        achieved_mask = int(
            bitlifeGovernSigning.SIGN_MAGIC_STRING
            | bitlifeGovernSigning.SIGN_SHA256_HASH
            | bitlifeGovernSigning.SIGN_WITH_VERIFIED
            | bitlifeGovernSigning.SIGN_TIME
        )
        role_bit = {
            "PVT_PLATFORM": int(bitlifeGovernSigning.SIGN_PVT_PLATFORM),
            "PVT_DEVELOPER": int(bitlifeGovernSigning.SIGN_PVT_DEVELOPER),
            "PVT_PERSONAL": int(bitlifeGovernSigning.SIGN_PVT_PERSONAL),
        }
        verified_roles: List[str] = []
        for r_name, r_bit in role_bit.items():
            entry = manifest["privateSigned"].get(r_name, {})
            if self.verify_digest_with_ssh_key(
                digest_hex, entry.get("ssh_signature", ""), r_name, pub_keys
            ):
                achieved_mask |= r_bit
                verified_roles.append(r_name)

        if len(verified_roles) == 3:
            achieved_mask |= int(bitlifeGovernSigning.SIGN_CHAIN)

        manifest["master"]["source:core:signed"] = [
            achieved_mask,
            now_ts,
            ",".join(verified_roles),
        ]
        manifest["manifest"]["master"] = [
            digest_hex,
            ",".join(verified_roles),
            now_ts,
        ]
        mpath.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        return manifest

                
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
        req_ring, req_roles = self._zone_requirements(zone)

        if not mpath.exists():
            return GovernanceAuditResult(
                valid=False,
                state_mask=int(bitlifeGovernStates.STATE_NOK_FAILURE),
                exit_code=visualmixErrorHandler.ERR_MISSING_MANIFEST,
                ring_required=req_ring,
                ring_supplied=0,
                zone=zone,
                missing_signers=req_roles,
                messages=[f"Manifest not found at {mpath}"],
            )

        manifest = json.loads(mpath.read_text(encoding="utf-8"))
        recorded_hashes: Dict[str, str] = manifest.get("file_hashes", {})

        # 1. Scan live disk to catch modified, missing, AND newly added unsigned files
        _, _, _, live_hashes = self._scan_master_files()
        mismatched = sorted(
            p
            for p, exp in recorded_hashes.items()
            if p in live_hashes and live_hashes[p] != exp
        )
        missing = sorted(p for p in recorded_hashes if p not in live_hashes)
        untracked = sorted(p for p in live_hashes if p not in recorded_hashes)

        if mismatched or missing or untracked:
            return GovernanceAuditResult(
                valid=False,
                state_mask=int(bitlifeGovernStates.STATE_NOK_FAILURE),
                exit_code=visualmixErrorHandler.ERR_KEY_DRIFTING,
                ring_required=req_ring,
                ring_supplied=0,
                zone=zone,
                mismatched_files=mismatched,
                missing_files=missing,
                untracked_files=untracked,
                messages=[
                    f"File integrity violation: {len(mismatched)} modified, "
                    f"{len(missing)} missing, {len(untracked)} untracked unsigned files."
                ],
            )

        # 2. Verify root digest matches live file hashes
        overall_digest = sha256_canonical_json(live_hashes)
        manifest_digest = manifest.get("manifest", {}).get("master", [""])[0]
        if overall_digest != manifest_digest:
            return GovernanceAuditResult(
                valid=False,
                state_mask=int(bitlifeGovernStates.STATE_NOK_FAILURE),
                exit_code=visualmixErrorHandler.ERR_KEY_DRIFTING,
                ring_required=req_ring,
                ring_supplied=0,
                zone=zone,
                messages=["Manifest root digest does not match live file hashes."],
            )

        # 3. Verify cryptographic Ed25519 signatures against authorized publicKeys
        pub_keys = manifest.get("publicKeys", self.public_keys)
        priv_signed = manifest.get("privateSigned", {})
        role_bit = {
            "PVT_PLATFORM": int(bitlifeGovernSigning.SIGN_PVT_PLATFORM),
            "PVT_DEVELOPER": int(bitlifeGovernSigning.SIGN_PVT_DEVELOPER),
            "PVT_PERSONAL": int(bitlifeGovernSigning.SIGN_PVT_PERSONAL),
        }

        verified_signers: List[str] = []
        achieved_mask = int(
            bitlifeGovernSigning.SIGN_MAGIC_STRING
            | bitlifeGovernSigning.SIGN_SHA256_HASH
            | bitlifeGovernSigning.SIGN_WITH_VERIFIED
            | bitlifeGovernSigning.SIGN_TIME
        )
        for role_name, bit_val in role_bit.items():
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
                achieved_mask |= bit_val

        if len(verified_signers) == 3:
            achieved_mask |= int(bitlifeGovernSigning.SIGN_CHAIN)

        missing_signers = [r for r in req_roles if r not in verified_signers]
        if missing_signers:
            return GovernanceAuditResult(
                valid=False,
                state_mask=int(bitlifeGovernStates.STATE_NOK_AUTHORIZED),
                exit_code=visualmixErrorHandler.ERR_MISSING_SIGN,
                ring_required=req_ring,
                ring_supplied=achieved_mask,
                zone=zone,
                verified_signers=verified_signers,
                missing_signers=missing_signers,
                messages=[
                    f"Missing required Ed25519 signature(s) for zone '{zone}': "
                    f"{', '.join(missing_signers)} (verified={verified_signers or 'NONE'})."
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
            zone=zone,
            verified_signers=verified_signers,
            section_hashes={"master": overall_digest},
            messages=[
                f"Manifest & Ed25519 signatures verified ({', '.join(verified_signers)}, ring={achieved_mask})."
            ],
        )
