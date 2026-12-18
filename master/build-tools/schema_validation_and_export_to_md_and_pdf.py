#!/usr/bin/env python3
"""
BitlifeCrisis (btlc) Schema Validator & Reference Exporter
Zero-dependency Python 3 tool that:
  1. Validates all master/*.json lexicons and master/btlc/templates/*.json profiles
     against unified meta rules, shortcuts, optimizer patterns, and bitmask invariants.
  2. Exports a complete language reference to docs/REFERENCE.md.
  3. Exports a standalone, valid PDF document to docs/REFERENCE.pdf (pure stdlib).

Author: Gunther Voet
License: PolyForm-Noncommercial-1.0.0
"""

from __future__ import annotations

import datetime as _dt
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parents[2]
MASTER_DIR = ROOT_DIR / "master"
TEMPLATES_DIR = MASTER_DIR / "btlc" / "templates"
DOCS_DIR = ROOT_DIR / "docs"

REQUIRED_META_KEYS = (
    "project", "prefix", "category", "id", "version",
    "title", "name", "info", "author", "license",
)
FORBIDDEN_META_KEYS = ("description", "summary")
EXCLUDED_MASTER_FILES = {
    "btlc_profile.schema.json",
    "btlc_manifest.json",
    "btlc_manifest_integrity.json",
}
HEX_RE = re.compile(r"^0x[0-9a-fA-F]+$")

META_DEFAULTS = {
    "project": "BitlifeCrisis",
}

UNICODE_TO_ASCII = {
    "\u2014": "--",   # em-dash —
    "\u2013": "-",    # en-dash –
    "\u2022": "*",    # bullet •
    "\u2192": "->",   # right arrow →
    "\u2190": "<-",   # left arrow ←
    "\u2018": "'",    # left single quote ‘
    "\u2019": "'",    # right single quote ’
    "\u201c": '"',    # left double quote “
    "\u201d": '"',    # right double quote ”
    "\u2026": "...",  # ellipsis …
    "\u00a0": " ",    # non-breaking space
}

class ValidationReport:
    def __init__(self) -> None:
        self.errors: list[str] = []
        self.warnings: list[str] = []
        self.checked_files: int = 0

    def error(self, file_label: str, msg: str) -> None:
        self.errors.append(f"[ERROR] {file_label}: {msg}")

    def warn(self, file_label: str, msg: str) -> None:
        self.warnings.append(f"[WARN]  {file_label}: {msg}")


def load_json(path: Path, report: ValidationReport) -> dict[str, Any] | None:
    report.checked_files += 1
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            report.error(path.name, "Root JSON element must be an object.")
            return None
        return data
    except Exception as exc:
        report.error(path.name, f"Invalid JSON syntax -> {exc}")
        return None


def validate_meta(label: str, data: dict[str, Any], report: ValidationReport) -> None:
    meta = data.get("meta")
    if not isinstance(meta, dict):
        report.error(label, "Missing or invalid 'meta' object.")
        return

    for k, v in META_DEFAULTS.items():
        meta.setdefault(k, v)

  
    for key in REQUIRED_META_KEYS:
        if key not in meta or not str(meta[key]).strip():
            report.error(label, f"meta.{key} is missing or empty.")

    for old_key in FORBIDDEN_META_KEYS:
        if old_key in meta:
            report.warn(label, f"Legacy meta.{old_key} present; unify into meta.info.")


def validate_bitmasks(label: str, section_name: str, table: Any, report: ValidationReport) -> None:
    if not isinstance(table, dict):
        return
    for flag_name, entry in table.items():
        if not isinstance(entry, dict):
            continue
        bit = entry.get("bit")
        msk = entry.get("msk") or entry.get("mask")
        if isinstance(bit, int) and isinstance(msk, str) and HEX_RE.match(msk):
            parsed = int(msk, 16)
            expected = 0 if bit < 0 else (1 << bit)
            if parsed != expected:
                report.error(
                    label,
                    f"{section_name}.{flag_name}: bit={bit} expects {hex(expected)}, found {msk}.",
                )
        elif isinstance(msk, str) and not HEX_RE.match(msk):
            report.error(label, f"{section_name}.{flag_name}: invalid hex mask '{msk}'.")


def validate_lexicon(lexicon: dict[str, Any], report: ValidationReport) -> None:
    core = lexicon.get("core_lexicon")
    if not isinstance(core, dict):
        report.error("btlc_lexicon.json", "Missing required 'core_lexicon' section.")
        return

    for group_name, classes in core.items():
        if not isinstance(classes, dict):
            report.error("btlc_lexicon.json", f"core_lexicon.{group_name} must be an object.")
            continue
        for class_name, flags in classes.items():
            if not isinstance(flags, dict):
                report.error("btlc_lexicon.json", f"{group_name}.{class_name} must be an object.")
                continue
            seen_values: dict[int, str] = {}
            for flag_name, val in flags.items():
                if not isinstance(val, int) or val < 0:
                    report.error("btlc_lexicon.json", f"{class_name}.{flag_name}: invalid integer value {val!r}.")
                    continue
                if val != 0 and (val & (val - 1)) != 0:
                    report.error(
                        "btlc_lexicon.json",
                        f"{class_name}.{flag_name}: value {val} is not a power of 2.",
                    )
                if val in seen_values:
                    report.error(
                        "btlc_lexicon.json",
                        f"{class_name}.{flag_name}: duplicate bitmask value {val} (already used by {seen_values[val]}).",
                    )
                seen_values[val] = flag_name


def validate_shortcuts(shortcuts: dict[str, Any], report: ValidationReport) -> set[str]:
    known_ops: set[str] = set()
    validate_bitmasks("btlc_shortcuts.json", "storage_perms", shortcuts.get("storage_perms"), report)

    for group_key in (
        "field_types", "section_aliases", "math_ops",
        "alu_ops", "flow_ops", "storage_perms", "custom_fields",
    ):
        section = shortcuts.get(group_key)
        if not isinstance(section, dict):
            report.error("btlc_shortcuts.json", f"Missing required section '{group_key}'.")
            continue
        for token, spec in section.items():
            known_ops.add(token)
            if isinstance(spec, dict) and "inf" not in spec:
                report.warn("btlc_shortcuts.json", f"{group_key}.{token} is missing 'inf' description.")
    return known_ops


def validate_optimizer(optimizer: dict[str, Any], known_ops: set[str], report: ValidationReport) -> None:
    expected_lengths = {"twins": 2, "triplets": 3, "quadra": 4, "cinqo": 5}
    for tier, req_len in expected_lengths.items():
        section = optimizer.get(tier)
        if not isinstance(section, dict):
            report.warn("btlc_optimizer.json", f"Optional fusion tier '{tier}' not found.")
            continue
        for macro_name, spec in section.items():
            if not isinstance(spec, dict):
                report.error("btlc_optimizer.json", f"{tier}.{macro_name} must be an object.")
                continue
            pattern = spec.get("pattern")
            if not isinstance(pattern, list) or len(pattern) != req_len:
                report.error(
                    "btlc_optimizer.json",
                    f"{tier}.{macro_name}: expected pattern of length {req_len}, got {pattern}.",
                )
                continue
            for op in pattern:
                if known_ops and op not in known_ops:
                    report.error(
                        "btlc_optimizer.json",
                        f"{tier}.{macro_name}: pattern step '{op}' is not defined in btlc_shortcuts.json.",
                    )

def validate_nested_bitmasks(fname: str, doc: dict[str, Any], report: ValidationReport) -> None:
    bmasks = doc.get("bitmasks", {})
    for cls_name, spec in bmasks.items():
        flags = spec.get("flags", {}) if isinstance(spec, dict) else {}
        for k, v in flags.items():
            if not isinstance(v, int) or v < 0 or (v != 0 and (v & (v - 1)) != 0):
                report.error(fname, f"bitmasks.{cls_name}.{k}: invalid power-of-2 value {v!r}")
          

def validate_all() -> tuple[ValidationReport, dict[str, dict[str, Any]], list[tuple[str, dict[str, Any]]]]:
    report = ValidationReport()
    core_files: dict[str, dict[str, Any]] = {}
    templates: list[tuple[str, dict[str, Any]]] = []

    for json_path in sorted(MASTER_DIR.glob("btlc_*.json")):
        if json_path.name in EXCLUDED_MASTER_FILES:
            continue
        loaded = load_json(json_path, report)
        if loaded is not None:
            core_files[json_path.name] = loaded
            validate_meta(json_path.name, loaded, report)
            for sec_name, sec_val in loaded.items():
                if sec_name not in ("$schema", "file", "meta", "integrity"):
                    validate_bitmasks(json_path.name, sec_name, sec_val, report)

    if "btlc_lexicon.json" in core_files:
        validate_lexicon(core_files["btlc_lexicon.json"], report)

    for nested_fname in ("btlc_perpetual.json", "btlc_polycrisis.json"):
        if nested_fname in core_files:
            validate_nested_bitmasks(nested_fname, core_files[nested_fname], report)

    known_ops: set[str] = set()
    if "btlc_shortcuts.json" in core_files:
        known_ops = validate_shortcuts(core_files["btlc_shortcuts.json"], report)

    if "btlc_optimizer.json" in core_files:
        validate_optimizer(core_files["btlc_optimizer.json"], known_ops, report)

#    if TEMPLATES_DIR.exists():
#        for tpl_path in sorted(TEMPLATES_DIR.glob("*.json")):
#            loaded = load_json(tpl_path, report)
#            if loaded is not None:
#                templates.append((tpl_path.name, loaded))
#                validate_meta(tpl_path.name, loaded, report)

    return report, core_files, templates


def render_markdown(
    report: ValidationReport,
    core_files: dict[str, dict[str, Any]],
    templates: list[tuple[str, dict[str, Any]]],
) -> str:
    now = _dt.datetime.now().strftime("%Y-%m-%d %H:%M")
    status = "PASS (0 errors)" if not report.errors else f"FAIL ({len(report.errors)} errors)"
    lines: list[str] = [
        "# BitlifeCrisis (`btlc`) Language & Lexicon Reference",
        "",
        f"- **Generated:** {now}",
        f"- **Files Audited:** {report.checked_files}",
        f"- **Validation Status:** {status}",
        "- **License:** PolyForm Noncommercial License 1.0.0 — Copyright (c) 2009–2026 Gunther Voet",
        "",
        "---",
        "",
        "## 1. Core Lexicon & Governance Modules",
        "",
        "| File | Category | ID | Version | Title |",
        "| :--- | :--- | :--- | :--- | :--- |",
    ]

    for fname, data in core_files.items():
        m = data.get("meta", {})
        lines.append(
            f"| `{fname}` | `{m.get('category', '-')}` | `{m.get('id', '-')}` | `{m.get('version', '-')}` | {m.get('title', '-')} |"
        )

    lexicon = core_files.get("btlc_lexicon.json")
    if lexicon:
        lines.extend(["", "---", "", "## 2. Universal Bitstream Lexicon & Register ABI (`btlc_lexicon.json`)", ""])

        reg_abi = lexicon.get("register_abi", {})
        sub_slices = reg_abi.get("sub_slices", {})
        if sub_slices:
            lines.extend([
                "### Register Sub-Slices (`register_abi.sub_slices`)",

                "",
                "| Slice | Width (Bits) | Mask | Max Slices per 32-Bit Reg |",
                "| :--- | :--- | :--- | :--- |",
            ])
            for sname, sspec in sub_slices.items():
                lines.append(
                    f"| `{sname}` | `{sspec.get('bits', '-')}` | `{sspec.get('mask', '-')}` | `{sspec.get('max_slices', '-')}` |"
                )
            lines.append("")

        reg_roles = reg_abi.get("standard_register_roles", {})
        if reg_roles:
            lines.extend([
                "### Standard Register Roles (`R0`–`R15`)",
                "",
                "| Register | Standard Role |",
                "| :--- | :--- |",
            ])
            for rname, rrole in reg_roles.items():
                lines.append(f"| `{rname}` | `{rrole}` |")
            lines.append("")

        core_lex = lexicon.get("core_lexicon", {})
        group_titles = {
            "alu_logic_8bit": "ALU & Logic Flags (8-Bit)",
            "lifecycle_permissions_8bit": "Lifecycle & Permissions Flags (8-Bit)",
            "spatio_temporal_policy_16bit": "Spatio-Temporal & Policy Flags (16-Bit)",
            "datatypes_metadata_16bit": "Datatypes & Metadata Flags (16-Bit)",
            "networking_telemetry_32bit": "Networking & Telemetry Flags (32-Bit)",
        }
        for group_key, classes in core_lex.items():
            if not isinstance(classes, dict):
                continue
            lines.extend([f"### {group_titles.get(group_key, group_key)}", ""])
            for class_name, flags in classes.items():
                if not isinstance(flags, dict):
                    continue
                flag_pairs = ", ".join(f"`{k}={v}` (`{hex(v)}`)" for k, v in flags.items())
                lines.append(f"- **`{class_name}`**: {flag_pairs}")
            lines.append("")

        addons = lexicon.get("modular_addons", {})
        addon_entries = {k: v for k, v in addons.items() if isinstance(v, dict)}
        if addon_entries:
            lines.extend([
                "### Modular Reality-Verification Addons (`modular_addons`)",
                "",
                "| Addon Key | ID | Name | Bound Registers | Required Lexicon |",
                "| :--- | :--- | :--- | :--- | :--- |",
            ])
            for akey, aspec in addon_entries.items():
                regs = ", ".join(f"`{v}`" for v in aspec.get("bound_registers", {}).values()) or "-"
                req_lex = ", ".join(f"`{x}`" for x in aspec.get("required_lexicon", [])) or "-"
                lines.append(
                    f"| `{akey}` | `{aspec.get('addon_id', '-')}` | {aspec.get('name', '-')} | {regs} | {req_lex} |"
                )
            lines.append("")

    shortcuts = core_files.get("btlc_shortcuts.json")
    if shortcuts:
        lines.extend(["", "---", "", "## 3. Typed Shortcuts, Opcodes & Permissions (`btlc_shortcuts.json`)", ""])
        for section_key, heading in (
            ("field_types", "### Typed Field & I/O Keys"),
            ("section_aliases", "### Structural Section Aliases"),
            ("math_ops", "### Arithmetic & Counter Operations (`math_ops`)"),
            ("alu_ops", "### Memory, Shift, Bitwise & Compare Operations (`alu_ops`)"),
            ("flow_ops", "### Control, Routing, Verdict & Signal Operations (`flow_ops`)"),
            ("storage_perms", "### Storage & Mutation Permissions (`storage_perms`)"),
            ("custom_fields", "### User-Definable Custom Slots (`BC0`–`BC9`)"),
        ):
            section = shortcuts.get(section_key, {})
            if not section:
                continue
            lines.extend([heading, "", "| Shortcut | Canonical / Target | Group | Details (`inf`) |", "| :--- | :--- | :--- | :--- |"])
            for k, v in section.items():
                canon = v.get("target") or v.get("canonical") or f"slot {v.get('slot', '-')}"
                if "msk" in v:
                    canon = f"{canon} (`{v['msk']}`)"
                elif "val" in v:
                    canon = f"{canon} (`val={v['val']}`)"
                lines.append(f"| `{k}` | `{canon}` | `{v.get('grp', '-')}` | {v.get('inf', '-')} |")
            lines.append("")

    optimizer = core_files.get("btlc_optimizer.json")
    if optimizer:
        lines.extend(["---", "", "## 4. Single-Cycle Instruction Fusion (`btlc_optimizer.json`)", ""])
        for tier in ("twins", "triplets", "quadra", "cinqo"):
            entries = optimizer.get(tier, {})
            if not entries:
                continue
            lines.extend([
                f"### `{tier}` ({len(entries)} macros)",
                "",
                "| Macro | Pattern | Expression | Description |",
                "| :--- | :--- | :--- | :--- |",
            ])
            for name, spec in entries.items():
                pat = " -> ".join(spec.get("pattern", []))
                expr = spec.get("expr", "-")
                lines.append(f"| `{name}` | `{pat}` | `{expr}` | {spec.get('inf', '-')} |")
            lines.append("")

    traffic = core_files.get("btlc_traffic.json")
    if traffic:
        lines.extend(["---", "", "## 5. Network Security & Traffic Flags (`btlc_traffic.json`)", ""])
        for sec in ("traffic_action", "traffic_trust", "traffic_extra", "traffic_type", "traffic_tags"):
            entries = traffic.get(sec, {})
            if not entries:
                continue
            lines.extend([
                f"### `{sec}`",
                "",
                "| Flag | Bit | Mask | Group | Description |",
                "| :--- | :--- | :--- | :--- | :--- |",
            ])
            for flag, spec in entries.items():
                msk = spec.get("msk") or spec.get("mask") or "-"
                lines.append(
                    f"| `{flag}` | `{spec.get('bit', '-')}` | `{msk}` | `{spec.get('grp', '-')}` | {spec.get('inf', '-')} |"
                )
            lines.append("")

    perpetual = core_files.get("btlc_perpetual.json")
    if perpetual:
        lines.extend(["---", "", "## 6. Perpetual Motion & PolyAmoric Engine (`btlc_perpetual.json`)", ""])
        for cls_name, spec in perpetual.get("bitmasks", {}).items():
            pairs = ", ".join(f"`{k}={v}` (`{hex(v)}`)" for k, v in spec.get("flags", {}).items())
            lines.append(f"- **`{cls_name}`** ({spec.get('width_bits', '-')}b): {pairs}")
        lines.append("")

    polycrisis = core_files.get("btlc_polycrisis.json")
    if polycrisis:
        lines.extend(["---", "", "## 7. PolyCrisis Handshake Protocol (`btlc_polycrisis.json`)", ""])
        for cls_name, spec in polycrisis.get("bitmasks", {}).items():
            pairs = ", ".join(f"`{k}={v}` (`{hex(v)}`)" for k, v in spec.get("flags", {}).items())
            lines.append(f"- **`{cls_name}`** ({spec.get('width_bits', '-')}b): {pairs}")
        lines.append("")

    security = core_files.get("btlc_security.json")
    if security:
        lines.extend(["---", "", "## 8. Input Governance & Secrecy (`btlc_security.json`)", ""])
        for sec in ("feature_secrecy", "feature_special", "feature_storage", "feature_input"):
            pairs = ", ".join(f"`{k}` (`{v.get('mask', '-')}`)" for k, v in security.get(sec, {}).items())
            lines.append(f"- **`{sec}`**: {pairs}")
        lines.append("")
  
    cfg = core_files.get("btlc_config.json")
    if cfg:
        lines.extend(["---", "", "## 9. Runtime Protection Modes & Cycle Weights (`btlc_config.json`)", ""])
        for mode, mspec in cfg.get("protection_modes", {}).items():
            lines.append(f"- **`{mode}`** (ring `{mspec.get('ring_level', '-')}`): {mspec.get('description', '-')}")
        weights = ", ".join(f"`{k}={v}`" for k, v in cfg.get("cycle_weights", {}).items())
        lines.extend([f"- **Cycle Weights**: {weights}", ""])

#    if templates:
#        lines.extend([
#            "---",
#            "",
#            "## 10. Production Profile Templates (`master/btlc/templates/`)",
#            "",
#            "| Template | ID | Category | Version | Title |",
#            "| :--- | :--- | :--- | :--- | :--- |",
#        ])
#        for tname, tdata in templates:
#            m = tdata.get("meta", {})
#            lines.append(
#                f"| `{tname}` | `{m.get('id', '-')}` | `{m.get('category', '-')}` | `{m.get('version', '-')}` | {m.get('title', '-')} |"
#            )
        lines.append("")

    return "\n".join(lines) + "\n"


#def _pdf_escape(text: str) -> str:
#    ascii_text = text.encode("latin-1", errors="replace").decode("latin-1")
#    return ascii_text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")

def _pdf_escape(text: str) -> str:
    for src, dst in UNICODE_TO_ASCII.items():
        text = text.replace(src, dst)
    ascii_text = text.encode("latin-1", errors="replace").decode("latin-1")
    return ascii_text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _wrap_text(text: str, max_chars: int) -> list[str]:
    if len(text) <= max_chars:
        return [text]
    words = text.split(" ")
    wrapped: list[str] = []
    cur = ""
    for w in words:
        if len(cur) + len(w) + 1 <= max_chars:
            cur = f"{cur} {w}".strip()
        else:
            if cur:
                wrapped.append(cur)
            while len(w) > max_chars:
                wrapped.append(w[:max_chars])
                w = w[max_chars:]
            cur = w
    if cur:
        wrapped.append(cur)
    return wrapped or [""]


def export_simple_pdf(markdown_text: str, pdf_path: Path, version: str = "0.1.41") -> None:
    """
    Zero-dependency PDF 1.4 renderer with real aligned table columns,
    shaded table headers, horizontal section rules, and clean typography.
    """
    # Each render op: (kind, payload)
    # kind: "h1" | "h2" | "h3" | "hr" | "blank" | "bullet" | "table_header" | "table_row"
    ops: list[tuple[str, Any]] = []
    table_buf: list[list[str]] = []

    def flush_table() -> None:
        nonlocal table_buf
        if not table_buf:
            return
        # Filter out Markdown alignment rows like | :--- | :--- |
        rows = [
            r for r in table_buf
            if not all(set(cell.strip()) <= {":", "-", " "} for cell in r)
        ]
        if rows:
            ops.append(("table_header", rows[0]))
            for r in rows[1:]:
                ops.append(("table_row", r))
            ops.append(("blank", None))
        table_buf = []

    for raw_line in markdown_text.splitlines():
        line = raw_line.strip()
        if line.startswith("|") and line.endswith("|"):
            cells = [c.strip().replace("`", "").replace("**", "") for c in line[1:-1].split("|")]
            table_buf.append(cells)
            continue
        flush_table()

        if not line:
            ops.append(("blank", None))
        elif line == "---":
            ops.append(("hr", None))
        elif line.startswith("# "):
            ops.append(("h1", line[2:].replace("`", "")))
        elif line.startswith("## "):
            ops.append(("h2", line[3:].replace("`", "")))
        elif line.startswith("### "):
            ops.append(("h3", line[4:].replace("`", "")))
        elif line.startswith("- "):
            ops.append(("bullet", line[2:].replace("`", "").replace("**", "")))
        else:
            ops.append(("text", line.replace("`", "").replace("**", "")))
    flush_table()

    # Page geometry (A4: 595 x 842 pt)
    margin_x = 40
    usable_w = 515
    top_y = 785
    bottom_y = 48

    pages: list[list[str]] = []
    cmds: list[str] = []
    y = top_y

    def new_page() -> None:
        nonlocal cmds, y
        if cmds:
            pages.append(cmds)
        cmds = []
        y = top_y

    def ensure_space(needed: float) -> None:
        if y - needed < bottom_y:
            new_page()

    def col_layout(num_cols: int) -> list[tuple[float, float]]:
        if num_cols <= 1:
            return [(margin_x, usable_w)]
        if num_cols == 2:
            weights = [0.28, 0.72]
        elif num_cols == 3:
            weights = [0.22, 0.28, 0.50]
        elif num_cols == 4:
            weights = [0.20, 0.25, 0.15, 0.40]
        else:
            weights = [0.18, 0.14, 0.18, 0.16, 0.34][:num_cols]
            if len(weights) < num_cols:
                weights = [1.0 / num_cols] * num_cols
        cols: list[tuple[float, float]] = []
        cx = float(margin_x)
        for w in weights:
            cw = usable_w * w
            cols.append((cx, cw))
            cx += cw
        return cols

    for kind, payload in ops:
        if kind == "blank":
            y -= 6
        elif kind == "hr":
            ensure_space(12)
            cmds.append(f"0.75 G 0.6 w {margin_x} {y} m {margin_x + usable_w} {y} l S 0 G")
            y -= 10
        elif kind == "h1":
            ensure_space(28)
            cmds.append(f"0.12 0.16 0.24 rg {margin_x} {y - 4} {usable_w} 23 re f") # was 22
            cmds.append(f"1 1 1 rg BT /F2 13 Tf {margin_x + 8} {y + 3} Td ({_pdf_escape(payload)}) Tj ET 0 g")
            y -= 28
        elif kind == "h2":
            ensure_space(22)
            cmds.append(f"0.92 0.94 0.97 rg {margin_x} {y - 3} {usable_w} 18 re f") # was 17
            cmds.append(f"0.10 0.15 0.25 rg BT /F2 10.5 Tf {margin_x + 6} {y + 2} Td ({_pdf_escape(payload)}) Tj ET 0 g")
            y -= 21
        elif kind == "h3":
            ensure_space(16)
            cmds.append(f"0.15 0.25 0.45 rg BT /F2 9.5 Tf {margin_x} {y} Td ({_pdf_escape(payload)}) Tj ET 0 g")
            y -= 14
        elif kind in ("bullet", "text"):
#            prefix = "• " if kind == "bullet" else ""
            prefix = "- " if kind == "bullet" else ""
            wrapped = _wrap_text(prefix + payload, 96)
            ensure_space(len(wrapped) * 11 + 3)
            for idx, wline in enumerate(wrapped):
                indent = margin_x + (8 if idx > 0 and kind == "bullet" else 0)
#                cmds.append(f"BT /F1 8.5 Tf {indent} {y} Td ({_pdf_escape(wline)}) Tj ET")
                cmds.append(f"BT /F1 10 Tf {indent} {y} Td ({_pdf_escape(wline)}) Tj ET")
                y -= 11
            y -= 2
        elif kind in ("table_header", "table_row"):
            cells: list[str] = payload
            cols = col_layout(len(cells))
            wrapped_cols: list[list[str]] = []
            max_lines = 1
            for c_idx, cell_text in enumerate(cells):
                _, cw = cols[c_idx]
                max_chars = max(8, int((cw - 8) / 4.8))
                lines_c = _wrap_text(cell_text, max_chars)
                wrapped_cols.append(lines_c)
                max_lines = max(max_lines, len(lines_c))

            row_h = max_lines * 10 + 5
            ensure_space(row_h + 2)

            if kind == "table_header":
                cmds.append(f"0.88 0.91 0.95 rg {margin_x} {y - row_h + 4} {usable_w} {row_h} re f 0 g")
                font_id = "/F2"
            else:
                cmds.append(f"0.85 G 0.4 w {margin_x} {y - row_h + 4} m {margin_x + usable_w} {y - row_h + 4} l S 0 G")
                font_id = "/F1"

            for c_idx, lines_c in enumerate(wrapped_cols):
                cx, _ = cols[c_idx]
                cell_font = "/F3" if (kind == "table_row" and c_idx == 0) else font_id
                for l_idx, txt in enumerate(lines_c):
                    ty = y - 6 - (l_idx * 10)
                    cmds.append(f"BT {cell_font} 8 Tf {cx + 4:.1f} {ty:.1f} Td ({_pdf_escape(txt)}) Tj ET")
            y -= row_h

    if cmds:
        pages.append(cmds)

    objects: list[bytes] = []

    def add_obj(body: str | bytes) -> int:
        raw = body.encode("latin-1") if isinstance(body, str) else body
        objects.append(raw)
        return len(objects)

    catalog_id = add_obj("<< /Type /Catalog /Pages 2 0 R >>")
    pages_id = add_obj("<< /Type /Pages /Kids [] /Count 0 >>")
    font_reg_id = add_obj("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    font_bold_id = add_obj("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>")
    font_mono_id = add_obj("<< /Type /Font /Subtype /Type1 /BaseFont /Courier-Bold >>")
  

    gen_date = _dt.datetime.now().strftime("%Y-%m-%d")
    cover_cmds = [
        # Deep slate background band across upper-middle of cover page
        "0.12 0.16 0.24 rg 0 430 595 230 re f",
        # Subtle accent bar
        "0.00 0.72 0.58 rg 60 430 475 4 re f",
        # Main Project Title
        f"1 1 1 rg BT /F2 28 Tf 60 585 Td ({_pdf_escape('Bitlife Crisis (btlc)')}) Tj ET",
        # Subtitle
        f"0.82 0.87 0.95 rg BT /F1 14 Tf 60 555 Td ({_pdf_escape('Sub-milliwatt Language, Bitstream Lexicon & Protocol Reference')}) Tj ET",
        # Version badge
        f"0.00 0.90 0.72 rg BT /F3 12 Tf 60 515 Td ({_pdf_escape(f'Version {version}')}) Tj ET",
        # Author & License footer block on cover
        f"0.15 0.20 0.28 rg BT /F2 13 Tf 60 360 Td ({_pdf_escape('Author: Gunther Voet')}) Tj ET",
        f"0.35 0.40 0.48 rg BT /F1 10 Tf 60 338 Td ({_pdf_escape(f'Generated: {gen_date}  |  License: PolyForm-Noncommercial-1.0.0')}) Tj ET 0 g",
    ]

    all_pages = [cover_cmds] + pages
    page_ids: list[int] = []
    for p_idx, page_lines in enumerate(all_pages, start=1):
        if p_idx == 1:
            stream_cmds = page_lines
        else:
            header_footer = [
                f"0.5 G BT /F1 7.5 Tf {margin_x} 815 Td (BitlifeCrisis Language & Lexicon Reference - v{version}) Tj ET",
                f"BT /F1 7.5 Tf 485 815 Td (Page {p_idx - 1} of {len(all_pages) - 1}) Tj ET 0 G",
                f"0.8 G 0.5 w {margin_x} 810 m {margin_x + usable_w} 810 l S 0 G",
            ]
            stream_cmds = header_footer + page_lines

        stream_bytes = "\n".join(stream_cmds).encode("latin-1")
        content_id = add_obj(
            f"<< /Length {len(stream_bytes)} >>\nstream\n".encode("latin-1") + stream_bytes + b"\nendstream"
        )
        page_id = add_obj(
            f"<< /Type /Page /Parent {pages_id} 0 R /MediaBox [0 0 595 842] "
            f"/Resources << /Font << /F1 {font_reg_id} 0 R /F2 {font_bold_id} 0 R /F3 {font_mono_id} 0 R >> >> "
            f"/Contents {content_id} 0 R >>"
        )
        page_ids.append(page_id)


  





  
    page_ids: list[int] = []
    for p_idx, page_cmds in enumerate(pages, start=1):
        header_footer = [
            f"0.5 G BT /F1 7.5 Tf {margin_x} 815 Td (BitlifeCrisis Language & Lexicon Reference) Tj ET",
            f"BT /F1 7.5 Tf 485 815 Td (Page {p_idx} of {len(pages)}) Tj ET 0 G",
            f"0.8 G 0.5 w {margin_x} 810 m {margin_x + usable_w} 810 l S 0 G",
        ]
        stream_bytes = "\n".join(header_footer + page_cmds).encode("latin-1")
        content_id = add_obj(
            f"<< /Length {len(stream_bytes)} >>\nstream\n".encode("latin-1") + stream_bytes + b"\nendstream"
        )
        page_id = add_obj(
            f"<< /Type /Page /Parent {pages_id} 0 R /MediaBox [0 0 595 842] "
            f"/Resources << /Font << /F1 {font_reg_id} 0 R /F2 {font_bold_id} 0 R /F3 {font_mono_id} 0 R >> >> "
            f"/Contents {content_id} 0 R >>"
        )
        page_ids.append(page_id)

    kids_str = " ".join(f"{pid} 0 R" for pid in page_ids)
    objects[pages_id - 1] = f"<< /Type /Pages /Kids [{kids_str}] /Count {len(page_ids)} >>".encode("latin-1")

    pdf_out = bytearray(b"%PDF-1.4\n")
    offsets: list[int] = []
    for idx, obj_bytes in enumerate(objects, start=1):
        offsets.append(len(pdf_out))
        pdf_out.extend(f"{idx} 0 obj\n".encode("latin-1"))
        pdf_out.extend(obj_bytes)
        pdf_out.extend(b"\nendobj\n")

    xref_offset = len(pdf_out)
    pdf_out.extend(f"xref\n0 {len(objects) + 1}\n".encode("latin-1"))
    pdf_out.extend(b"0000000000 65535 f \n")
    for off in offsets:
        pdf_out.extend(f"{off:010d} 00000 n \n".encode("latin-1"))

    pdf_out.extend(
        f"trailer\n<< /Size {len(objects) + 1} /Root {catalog_id} 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n".encode(
            "latin-1"
        )
    )
    pdf_path.write_bytes(pdf_out)



def main() -> int:
    report, core_files, templates = validate_all()

    for w in report.warnings:
        print(w)
    for e in report.errors:
        print(e)

    DOCS_DIR.mkdir(parents=True, exist_ok=True)
    md_content = render_markdown(report, core_files, templates)

    md_path = DOCS_DIR / "REFERENCE.md"
    pdf_path = DOCS_DIR / "REFERENCE.pdf"
    md_path.write_text(md_content, encoding="utf-8")
    export_simple_pdf(md_content, pdf_path)

    print(f"Audited {report.checked_files} JSON files -> {len(report.errors)} error(s), {len(report.warnings)} warning(s).")
    print(f"Exported Markdown: {md_path}")
    print(f"Exported PDF:      {pdf_path}")
    return 1 if report.errors else 0


if __name__ == "__main__":
    sys.exit(main())

