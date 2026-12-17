#!/usr/bin/env python3
"""  Universal, Stateless, Sub-Milliwatt Bitstream Context Library
 ┏┓ ╻╺┳╸╻  ╻┏━╸┏━╸   ╭─╴╭─╮╷╭─╮╷╭─╮   (c)2009-2026 by Gunther Voet
 ┣┻┓┃ ┃ ┃  ┃┣╸ ┣╸    │  ├┬╯│╰─╮│╰─╮            All Rights Reserved
 ┗━┛╹ ╹ ┗━╸╹╹  ┗━╸   ╰─╴╵╰╴╵╰─╯╵╰─╯         bitlifecrisis.xsrv.net

Zero-dependency site builder for BitlifeCrisis (btlc):
- /            -> Richly rendered root README.md landing page
- /docs/       -> Auto-generated interactive documentation portal
- /api/        -> Machine-readable static JSON endpoints (catalog, templates, spec, vectors)
- /visualizer/ -> Visualizer JS driven
- /sitemap.xml -> Google & Bing XML sitemap
"""
from __future__ import annotations

import datetime
import html
import json
import pathlib
import sys
import re

ROOT = pathlib.Path(__file__).resolve().parents[2]
MASTER = ROOT / "master"
BTLC_DIR = MASTER / "btlc"
SITE_URL = "https://bitlifecrisis.xsrv.net"


def load_json(path: pathlib.Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}

def inline_md(text: str) -> str:
    s = html.escape(text)
    s = re.sub(r"`([^`]+)`", r"<code>\1</code>", s)
    s = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", s)
    s = re.sub(r"\*([^*]+)\*", r"<em>\1</em>", s)
    s = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", r'<a href="\2">\1</a>', s)
    return s

ASCII_CHARS = set("█▄▀░▒▓│├└─┬┴┼╔╗╚╝═║")

def is_ascii_art_or_tree(line: str) -> bool:
    """Detect unfenced ASCII banners or box-drawing directory trees."""
    if any(ch in line for ch in ASCII_CHARS):
        return True
    if line.startswith(("BitlifeCrisis/", "master/", "ports/")) and ("──" in line or "#" in line):
        return True
    return False

def render_markdown(md: str) -> str:
    """Zero-dependency Markdown-to-HTML renderer with auto-pre detection for ASCII art & trees."""
    lines = md.splitlines()
    out: list[str] = []
    in_code = False
    code_buf: list[str] = []
    in_ul = False
    in_ascii = False
    ascii_buf: list[str] = []

    def close_ul() -> None:
        nonlocal in_ul
        if in_ul:
            out.append("</ul>")
            in_ul = False

    def close_ascii() -> None:
        nonlocal in_ascii, ascii_buf
        if in_ascii:
            while ascii_buf and not ascii_buf[-1].strip():
                ascii_buf.pop()
            if ascii_buf:
                out.append(f'<pre class="ascii-block"><code>{html.escape(chr(10).join(ascii_buf))}</code></pre>')
            in_ascii = False
            ascii_buf = []

    for line in lines:
        if line.strip().startswith("```"):
            close_ul()
            close_ascii()
            if not in_code:
                in_code = True
                code_buf = []
            else:
                in_code = False
                out.append(f"<pre><code>{html.escape(chr(10).join(code_buf))}</code></pre>")
            continue
        if in_code:
            code_buf.append(line)
            continue

        if is_ascii_art_or_tree(line) or (in_ascii and line.strip() == ""):
            close_ul()
            in_ascii = True
            ascii_buf.append(line)
            continue
        close_ascii()

        stripped = line.strip()
        if not stripped:
            close_ul()
            continue
        if stripped in ("---", "***", "___"):
            close_ul()
            out.append("<hr>")
            continue
        if stripped.startswith("#"):
            close_ul()
            level = min(6, len(stripped) - len(stripped.lstrip("#")))
            title_txt = stripped[level:].strip()
            out.append(f"<h{level}>{inline_md(title_txt)}</h{level}>")
            continue
        if stripped.startswith(("* ", "- ")):
            if not in_ul:
                out.append("<ul>")
                in_ul = True
            out.append(f"<li>{inline_md(stripped[2:])}</li>")
            continue
        close_ul()
        out.append(f"<p>{inline_md(stripped)}</p>")

    close_ul()
    close_ascii()
    return "\n".join(out)

def seo_head(title: str, desc: str, canonical_path: str, og_image_url: str, json_ld: str = "") -> str:
    full_url = f"{SITE_URL}{canonical_path}"
    ld_block = f'<script type="application/ld+json">\n{json_ld}\n  </script>' if json_ld else ""
    return f"""  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>{html.escape(title)}</title>
  <meta name="description" content="{html.escape(desc)}">
  <meta name="keywords" content="BitlifeCrisis, btlc, BitLife Assembler, PolyAmoric, PolyPerpetual, PolyCrisis, PC1, bitstream VM, sub-milliwatt, eBPF, Berry, Forth, Subleq">
  <meta name="author" content="Gunther Voet">
  <meta name="robots" content="index, follow, max-snippet:-1, max-image-preview:large">
  <meta name="theme-color" content="#0d1117">
  <link rel="canonical" href="{html.escape(full_url)}">

  <!-- OpenGraph / Facebook / LinkedIn -->
  <meta property="og:type" content="website">
  <meta property="og:site_name" content="BitlifeCrisis (btlc)">
  <meta property="og:locale" content="en_US">
  <meta property="og:url" content="{html.escape(full_url)}">
  <meta property="og:title" content="{html.escape(title)}">
  <meta property="og:description" content="{html.escape(desc)}">
  <meta property="og:image" content="{html.escape(og_image_url)}">
  <meta property="og:image:width" content="1200">
  <meta property="og:image:height" content="630">
  <meta property="og:image:alt" content="BitlifeCrisis (btlc) Sub-Milliwatt Bitstream Context &amp; Polyamoric Token VM">

  <!-- Twitter / X Cards -->
  <meta name="twitter:card" content="summary_large_image">
  <meta name="twitter:url" content="{html.escape(full_url)}">
  <meta name="twitter:title" content="{html.escape(title)}">
  <meta name="twitter:description" content="{html.escape(desc)}">
  <meta name="twitter:image" content="{html.escape(og_image_url)}">
  <meta name="twitter:image:alt" content="BitlifeCrisis (btlc) Sub-Milliwatt Bitstream Context &amp; Polyamoric Token VM">
  {ld_block}"""


def nav_bar(active: str, version: str) -> str:
    def cls(tab: str) -> str:
        return 'class="nav-link active"' if active == tab else 'class="nav-link"'

    return f"""<nav class="topnav">
    <div class="brand"><strong>BitlifeCrisis</strong> <code>btlc v{html.escape(version)}</code></div>
    <div class="nav-links">
      <a {cls("home")} href="/">Overview (README)</a>
      <a {cls("docs")} href="/docs/">Documentation</a>
      <a {cls("viz")} href="/visualizer/">Live Visualizer</a>
      <a {cls("api")} href="/api/">JSON API</a>
      <a class="nav-link" href="https://github.com/gowildchild/BitlifeCrisis" target="_blank" rel="noopener">GitHub</a>
    </div>
  </nav>"""

def build_all(out_dir: pathlib.Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    css_src = ROOT / "ports" / "public" / "btlc.css"
    if css_src.exists():
        (out_dir / "btlc.css").write_text(css_src.read_text(encoding="utf-8"), encoding="utf-8")

    docs_dir = out_dir / "docs"
    api_dir = out_dir / "api"
    docs_dir.mkdir(parents=True, exist_ok=True)
    (api_dir / "templates").mkdir(parents=True, exist_ok=True)
    (api_dir / "spec").mkdir(parents=True, exist_ok=True)
    (api_dir / "vectors").mkdir(parents=True, exist_ok=True)

    cfg = load_json(MASTER / "btlc_config.json") or load_json(BTLC_DIR / "btlc_config.json")
    manifest = load_json(MASTER / "btlc_manifest.json")
    lexicon = load_json(MASTER / "btlc_lexicon.json")
    poly = load_json(MASTER / "btlc_polycrisis.json")

    meta_cfg = cfg.get("meta", {})
    version = meta_cfg.get("version") or manifest.get("meta", {}).get("version", "0.1.22")
    author = meta_cfg.get("author", "Gunther Voet")
    repo_url = meta_cfg.get("repository", "https://github.com/gowildchild/BitlifeCrisis")

    root_readme = ROOT / "README.md" if (ROOT / "README.md").exists() else MASTER / "README.md"
    readme_text = root_readme.read_text(encoding="utf-8") if root_readme.exists() else "# BitlifeCrisis (btlc)\n"

    # Collect templates and populate /api/ JSON endpoints
    catalog_items = []
    tpl_cards = []
    for p in sorted((BTLC_DIR / "templates").glob("*.json")):
        raw_txt = p.read_text(encoding="utf-8")
        (api_dir / "templates" / p.name).write_text(raw_txt, encoding="utf-8")

        d = json.loads(raw_txt)
        m = d.get("meta", {})
        proto = d.get("protocol", {})
        rm = d.get("register_map", {})
        slots = rm.get("slots", [])
        pipes = d.get("execution_pipelines", [])
        branches = d.get("failure_branches", {})
        ratchet = d.get("ratchet_and_state", {})

        catalog_items.append({
            "file": p.name,
            "api_url": f"{SITE_URL}/api/templates/{p.name}",
            "id": m.get("id", p.stem),
            "name": m.get("name", p.stem),
            "title": m.get("title", m.get("name", p.stem)),
            "plane": proto.get("plane", "PLANE_INTERNAL"),
            "domain": proto.get("domain", "general"),
            "description": m.get("description", ""),
            "register_count": rm.get("register_count", 4),
            "pipeline_count": len(pipes),
        })

        has_pillars = any(bool(s.get("pillar")) for s in slots)
        pillar_th = "<th>Pillar</th>" if has_pillars else ""
        slot_rows = "".join(
            f"<tr><td><code>R{s.get('register_index', 0)}</code></td>"
            f"<td><code>{html.escape(str(s.get('alias', '')))}</code></td>"
            f"<td>{html.escape(str(s.get('datasize', 'DOUBLE')))}</td>"
            f"<td>{html.escape(str(s.get('source', 'WIRE_PAYLOAD')))}</td>"
            + (f"<td>{html.escape(str(s.get('pillar') or '—'))}</td>" if has_pillars else "")
            + "</tr>"
            for s in slots
        )
        
        pipe_items = "".join(
            f"<li><strong>{html.escape(str(pl.get('pipeline_id', '')))}</strong> "
            f"({html.escape(str(pl.get('group_mode', 'CHAIN_ALL')))} &rarr; "
            f"fail: <code>{html.escape(str(pl.get('on_fail_branch', 'DEFAULT_DEFLECT')))}</code>, "
            f"{len(pl.get('steps', []))} steps)</li>"
            for pl in pipes
        )
        tpl_cards.append(
            f"""<details class="card" data-search="{html.escape((p.name + ' ' + str(m.get('title','')) + ' ' + str(proto.get('domain',''))).lower())}">
              <summary>
                <span class="badge">{html.escape(proto.get('plane', 'PLANE_INTERNAL'))}</span>
                <strong>{html.escape(p.name)}</strong> &mdash; {html.escape(str(m.get('title', m.get('name', p.stem))))}
                <span class="meta-pill">{rm.get('register_count', 4)} regs &middot; {len(pipes)} pipelines &middot; scale={ratchet.get('counter_scale', '-')}</span>
              </summary>
              <p class="desc">{html.escape(str(m.get('description', '')))}</p>
              <div class="grid-2">
                <div>
                  <h4>Register Map</h4>
                  <table><thead><tr><th>Reg</th><th>Alias</th><th>Width</th><th>Source</th>{pillar_th}</tr></thead>
                  <tbody>{slot_rows}</tbody></table>
                </div>
                <div>
                  <h4>Execution Pipelines &amp; Branches</h4>
                  <ul>{pipe_items}</ul>
                  <p class="branches">Failure branches: <code>{html.escape(', '.join(branches.keys()) or 'DEFAULT_DEFLECT')}</code></p>
                </div>
              </div>
            </details>"""
        )

    # Copy specs & vectors into /api/
    for spec_name in ("btlc_lexicon.json", "btlc_polycrisis.json", "btlc_perpetual.json", "btlc_profile.schema.json"):
        sp = MASTER / spec_name
        if sp.exists():
            (api_dir / "spec" / spec_name).write_text(sp.read_text(encoding="utf-8"), encoding="utf-8")
    for vp in sorted((BTLC_DIR / "vectors").glob("*.json")):
        (api_dir / "vectors" / vp.name).write_text(vp.read_text(encoding="utf-8"), encoding="utf-8")
    (api_dir / "catalog.json").write_text(
        json.dumps({"version": version, "templates": catalog_items}, indent=2) + "\n",
        encoding="utf-8",
    )

    bitmask_sections = []
    for group_name, group_spec in poly.get("bitmasks", {}).items():
        flags = group_spec.get("flags", {})
        rows = "".join(
            f"<tr><td><code>{html.escape(k)}</code></td><td><code>{v}</code></td><td><code>0x{int(v):04x}</code></td></tr>"
            for k, v in flags.items()
        )
        bitmask_sections.append(
            f"<div class='mini-card'><h4>{html.escape(group_name)} ({group_spec.get('width_bits', 16)}-bit)</h4>"
            f"<table><thead><tr><th>Flag</th><th>Dec</th><th>Hex</th></tr></thead><tbody>{rows}</tbody></table></div>"
        )

    lex_count = 31
    ring_info = manifest.get("manifest", {}).get("master", ["", "PVT_PLATFORM,PVT_DEVELOPER,PVT_PERSONAL", ""])[1]

    # Generate og-preview.svg
    og_svg_path = out_dir / "og-preview.svg"
    if not (out_dir / "og-preview.png").exists():
        og_svg_path.write_text(
            f"""<svg xmlns="http://w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630">
  <defs>
    <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#0d1117"/>
      <stop offset="100%" stop-color="#161b22"/>
    </linearGradient>
  </defs>
  <rect width="1200" height="630" fill="url(#bg)"/>
  <rect x="48" y="48" width="1104" height="534" rx="20" fill="none" stroke="#30363d" stroke-width="2"/>
  <rect x="88" y="96" width="230" height="38" rx="8" fill="#198754"/>
  <text x="203" y="121" fill="#ffffff" font-family="system-ui,sans-serif" font-size="18" font-weight="700" text-anchor="middle">btlc v{html.escape(version)} · ABI Ready</text>
  <text x="88" y="210" fill="#e6edf3" font-family="system-ui,sans-serif" font-size="56" font-weight="800">BitlifeCrisis (btlc)</text>
  <text x="88" y="272" fill="#58a6ff" font-family="system-ui,sans-serif" font-size="28" font-weight="600">Sub-Milliwatt Bitstream Context &amp; Polyamoric Token VM</text>
  <text x="88" y="340" fill="#8b949e" font-family="system-ui,sans-serif" font-size="22">Zero-dependency JSON-driven BitLife Assembler, PC1 Binary Envelopes &amp; Stateless Counters</text>
  <text x="88" y="495" fill="#00FFAA" font-family="ui-monospace,monospace" font-size="22">{len(tpl_cards)} JSON Profiles · {lex_count} Lexicon Classes · Python / JS / Berry / Lua / Forth / eBPF / Subleq</text>
  <text x="88" y="535" fill="#8b949e" font-family="ui-monospace,monospace" font-size="19">{SITE_URL}</text>
</svg>
""",
            encoding="utf-8",
        )


    og_image_url = f"{SITE_URL}/{'og-preview.png' if (out_dir / 'og-preview.png').exists() else 'og-preview.svg'}"
    base_desc = (
        f"BitlifeCrisis (btlc) v{version}: Sub-milliwatt stateless bitstream context engine, "
        f"{len(tpl_cards)} JSON profiles, {lex_count}-class orthogonal IntFlag lexicon, and PC1 binary wire protocol."
    )
    json_ld = json.dumps({
        "@context": "https://schema.org",
        "@type": "SoftwareSourceCode",
        "name": "BitlifeCrisis (btlc)",
        "version": version,
        "description": base_desc,
        "url": f"{SITE_URL}/",
        "codeRepository": repo_url,
        "programmingLanguage": ["Python", "JavaScript", "Berry", "Lua", "Forth", "C"],
        "author": {"@type": "Person", "name": author},
        "license": "https://polyformproject.org/licenses/noncommercial/1.0.0",
    }, indent=2)

    # 1. Root /index.html -> Fully formatted README.md
    root_html = f"""<!doctype html>
<html lang="en">
<head>
{seo_head(f"BitlifeCrisis (btlc) v{version} — Sub-Milliwatt Bitstream Context & Token VM", base_desc, "/", og_image_url, json_ld)}
  <link rel="stylesheet" href="/btlc.css">
</head>
<body>
  {nav_bar("home", version)}
  <article class="article">
{render_markdown(readme_text)}
  </article>
</body>
</html>
"""
    (out_dir / "index.html").write_text(root_html, encoding="utf-8")

    # Generate /api/openapi.json + Interactive Authentik/SoundCloud-style API Console at /api/index.html
    # 2. /api/openapi.json + Interactive Authentik/SoundCloud-style API Explorer at /api/index.html
    def json_summary(path: pathlib.Path, fallback: str = "") -> str:
        if not path.exists():
            return fallback
        data = load_json(path)
        meta = data.get("meta") if isinstance(data.get("meta"), dict) else {}
        return str(
            meta.get("description")
            or data.get("description")
            or meta.get("title")
            or data.get("title")
            or fallback
        )

    spec_files = [
        ("Spec", "/api/spec/btlc_lexicon.json", MASTER / "btlc_lexicon.json"),
        ("Spec", "/api/spec/btlc_polycrisis.json", MASTER / "btlc_polycrisis.json"),
        ("Spec", "/api/spec/btlc_perpetual.json", MASTER / "btlc_perpetual.json"),
        ("Spec", "/api/spec/btlc_profile.schema.json", MASTER / "btlc_profile.schema.json"),
    ]
    seen_vectors = {
        vp.name: vp
        for folder in (BTLC_DIR / "vectors", api_dir / "vectors")
        if folder.exists()
        for vp in sorted(folder.glob("*.json"))
    }
    vector_files = [
        ("Vectors", f"/api/vectors/{name}", path)
        for name, path in sorted(seen_vectors.items())
    ]

    openapi_paths = {
        "/api/v1/verify": {
            "post": {
                "summary": "Verify & Ratchet Step a PC1 Capsule (Client-Side btlc.js ABI Simulation)",
                "tags": ["Simulation"],
            }
        },
        "/api/catalog.json": {
            "get": {
                "summary": f"Master index of {len(tpl_cards)} production profiles (btlc v{version})",
                "tags": ["Catalog"],
            }
        },
        "/api/openapi.json": {
            "get": {
                "summary": "OpenAPI 3.1 machine-readable specification",
                "tags": ["OpenAPI"],
            }
        },
    }
    for tag, route, fpath in spec_files + vector_files:
        if fpath.exists():
            openapi_paths[route] = {
                "get": {"summary": json_summary(fpath, fpath.name), "tags": [tag]}
            }
    for item in catalog_items:
        openapi_paths[f"/api/templates/{item['file']}"] = {
            "get": {
                "summary": item["title"],
                "description": item["description"],
                "tags": ["Templates"],
            }
        }

    openapi_spec = {
        "openapi": "3.1.0",
        "info": {
            "title": "BitlifeCrisis (btlc) REST/JSON & Client-Side Verification API",
            "version": version,
            "description": base_desc,
            "contact": {"name": author, "url": repo_url},
        },
        "servers": [{"url": SITE_URL, "description": "GitHub Pages CDN + Client-Side btlc.js ABI Engine"}],
        "paths": openapi_paths,
    }
    (api_dir / "openapi.json").write_text(json.dumps(openapi_spec, indent=2) + "\n", encoding="utf-8")

    endpoints = [
        ("Catalog", "/api/catalog.json", f"Master index of {len(tpl_cards)} production profiles (btlc v{version})"),
        *[
            (tag, route, json_summary(fpath, fpath.name))
            for tag, route, fpath in vector_files + spec_files
            if fpath.exists()
        ],
        ("OpenAPI", "/api/openapi.json", "OpenAPI 3.1 machine-readable specification"),
    ] + [
        ("Templates", f"/api/templates/{item['file']}", item["description"] or f"{item['title']} ({item['plane']})")
        for item in catalog_items
    ]

    endpoint_rows = []
    for idx, (tag, path, summary) in enumerate(endpoints):
        endpoint_rows.append(
            f"""<details class="card" id="ep-{idx}" data-path="{html.escape(path)}">
              <summary style="display:flex;align-items:center;gap:.65rem;flex-wrap:wrap;">
                <span class="badge" style="background:#1f6feb;color:#fff;font-family:monospace;">GET</span>
                <code style="font-size:.95rem;">{html.escape(path)}</code>
                <span class="meta-pill">{html.escape(tag)}</span>
                <span style="color:var(--muted);font-size:.9rem;">{html.escape(summary)}</span>
              </summary>
              <div style="margin-top:.85rem;display:flex;gap:.5rem;flex-wrap:wrap;align-items:center;">
                <button class="tab active" type="button" onclick="runRequest({idx}, '{html.escape(path)}')">&#9654; Try it out</button>
                <button class="tab" type="button" onclick="copyCurl('{html.escape(path)}', this)">Copy cURL</button>
                <a class="tab" href="{html.escape(path)}" target="_blank" rel="noopener" style="text-decoration:none;">Open Raw JSON &#8599;</a>
                <span id="meta-{idx}" style="font-family:monospace;font-size:.82rem;color:var(--muted);margin-left:auto;"></span>
              </div>
              <pre id="curl-{idx}" style="margin:.65rem 0 0;font-size:.8rem;opacity:.85;"><code>curl -s "{SITE_URL}{html.escape(path)}"</code></pre>
              <div id="out-wrap-{idx}" style="display:none;margin-top:.65rem;">
                <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:.35rem;">
                  <strong style="font-size:.82rem;color:var(--muted);">RESPONSE BODY</strong>
                  <button class="tab" type="button" onclick="copyBody({idx}, this)">Copy JSON</button>
                </div>
                <pre id="out-{idx}" style="max-height:420px;overflow:auto;margin:0;font-size:.82rem;"><code></code></pre>
              </div>
            </details>"""
        )

    api_html = f"""<!doctype html>
<html lang="en">
<head>
{seo_head(f"API Explorer | BitlifeCrisis (btlc) v{version}", base_desc, "/api/", og_image_url)}
  <link rel="stylesheet" href="/btlc.css">
</head>
<body>
  {nav_bar("api", version)}
  <div style="display:flex;justify-content:space-between;align-items:baseline;flex-wrap:wrap;gap:.5rem;margin-bottom:1rem;">
    <div>
      <h1 style="margin:0;">Interactive JSON API &amp; Capsule Verification Console</h1>
      <p style="color:var(--muted);margin:.25rem 0 0;">
        Base URL: <code>{SITE_URL}</code> &middot; {len(endpoints)} static endpoints + live <code>btlc.js</code> VM evaluator &middot;
        <a href="/api/openapi.json">OpenAPI 3.1 Spec</a>
      </p>
    </div>
    <input type="search" style="max-width:320px;" placeholder="Filter endpoints (e.g. templates, bgp, vectors)..."
           oninput="filterEndpoints(this.value)">
  </div>

  <!-- Interactive POST /api/v1/verify Client-Side Simulation Card -->
  <details class="card" open style="border-color:#238636;margin-bottom:1.25rem;">
    <summary style="display:flex;align-items:center;gap:.65rem;flex-wrap:wrap;">
      <span class="badge" style="background:#238636;color:#fff;font-family:monospace;">POST</span>
      <code style="font-size:.95rem;">/api/v1/verify</code>
      <span class="meta-pill">Live btlc.js ABI Simulation</span>
      <span style="color:var(--muted);font-size:.9rem;">Verify &amp; ratchet-step any current or future PC1 capsule in-browser</span>
    </summary>

    <div style="margin-top:1rem;display:grid;gap:.75rem;">
      <div style="display:flex;gap:.5rem;flex-wrap:wrap;align-items:center;">
        <label for="sim-template" style="font-size:.82rem;color:var(--muted);">Profile:</label>
        <select id="sim-template" style="flex:1;min-width:240px;padding:.45rem .6rem;border-radius:6px;background:var(--bg);color:var(--fg);border:1px solid var(--border);"></select>
        <button class="tab" type="button" id="sim-load-valid">Load Valid Vector</button>
        <button class="tab" type="button" id="sim-load-drift">Load Drift Vector</button>
        <button class="tab" type="button" id="sim-issue-fresh">Issue Fresh PC1</button>
      </div>

      <div>
        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:.25rem;">
          <label for="sim-token" style="font-size:.8rem;color:var(--muted);"><code>token_hex</code> (PC1 Binary Wire Envelope)</label>
          <button class="tab" type="button" id="sim-use-next" style="display:none;font-size:.75rem;">&#8635; Load Returned <code>next_token</code></button>
        </div>
        <textarea id="sim-token" rows="2" style="width:100%;font-family:monospace;font-size:.82rem;background:var(--bg);color:var(--fg);border:1px solid var(--border);border-radius:6px;padding:.5rem;" placeholder="PC1.4152..."></textarea>
      </div>

      <div>
        <label for="sim-context" style="font-size:.8rem;color:var(--muted);display:block;margin-bottom:.25rem;"><code>live_context</code> (JSON Environmental &amp; Telemetry Inputs)</label>
        <textarea id="sim-context" rows="4" style="width:100%;font-family:monospace;font-size:.82rem;background:var(--bg);color:var(--fg);border:1px solid var(--border);border-radius:6px;padding:.5rem;">{{}}</textarea>
      </div>

      <div style="display:flex;gap:.5rem;flex-wrap:wrap;align-items:center;">
        <button class="tab active" type="button" id="sim-run" style="background:#238636;border-color:#238636;color:#fff;">&#9654; Execute Verify &amp; Ratchet Step</button>
        <button class="tab" type="button" id="sim-copy-req">Copy JSON Payload</button>
        <button class="tab" type="button" id="sim-copy-res" style="display:none;">Copy Response</button>
        <span id="sim-status" style="font-family:monospace;font-size:.84rem;margin-left:auto;"></span>
      </div>

      <div id="sim-out-wrap" style="display:none;">
        <div style="font-size:.8rem;color:var(--muted);margin-bottom:.25rem;"><strong>SIMULATED API RESPONSE (<code>PolyPerpetual.step</code>)</strong></div>
        <pre id="sim-out" style="max-height:440px;overflow:auto;margin:0;font-size:.82rem;"><code></code></pre>
      </div>
    </div>
  </details>

  <div id="endpoint-list">
    {''.join(endpoint_rows)}
  </div>

  <script>
    const responseCache = {{}};
    async function runRequest(idx, path) {{
      const metaEl = document.getElementById('meta-' + idx);
      const wrapEl = document.getElementById('out-wrap-' + idx);
      const codeEl = document.querySelector('#out-' + idx + ' code');
      metaEl.textContent = 'Fetching...';
      wrapEl.style.display = 'block';
      const t0 = performance.now();
      try {{
        const res = await fetch(path);
        const ms = Math.round(performance.now() - t0);
        const text = await res.text();
        let formatted = text;
        try {{ formatted = JSON.stringify(JSON.parse(text), null, 2); }} catch (_) {{}}
        responseCache[idx] = formatted;
        metaEl.textContent = `HTTP ${{res.status}} ${{res.statusText}} · ${{ms}} ms · ${{(text.length / 1024).toFixed(1)}} KB`;
        metaEl.style.color = res.ok ? '#3fb950' : '#f85149';
        codeEl.textContent = formatted;
      }} catch (err) {{
        metaEl.textContent = 'Network Error';
        metaEl.style.color = '#f85149';
        codeEl.textContent = String(err);
      }}
    }}
    function copyCurl(path, btn) {{
      navigator.clipboard.writeText(`curl -s "{SITE_URL}${{path}}"`);
      const orig = btn.textContent;
      btn.textContent = 'Copied!';
      setTimeout(() => btn.textContent = orig, 1200);
    }}
    function copyBody(idx, btn) {{
      if (!responseCache[idx]) return;
      navigator.clipboard.writeText(responseCache[idx]);
      const orig = btn.textContent;
      btn.textContent = 'Copied!';
      setTimeout(() => btn.textContent = orig, 1200);
    }}
    function filterEndpoints(q) {{
      const needle = q.trim().toLowerCase();
      document.querySelectorAll('#endpoint-list .card').forEach(card => {{
        card.style.display = !needle || card.textContent.toLowerCase().includes(needle) ? '' : 'none';
      }});
    }}
  </script>

  <script type="module">
    import {{ PolyCrisisEnvelope, PolyPerpetual }} from "/visualizer/js/btlc.js";

    const selEl = document.getElementById("sim-template");
    const tokEl = document.getElementById("sim-token");
    const ctxEl = document.getElementById("sim-context");
    const statusEl = document.getElementById("sim-status");
    const outWrap = document.getElementById("sim-out-wrap");
    const outCode = document.querySelector("#sim-out code");
    const nextBtn = document.getElementById("sim-use-next");
    const copyResBtn = document.getElementById("sim-copy-res");

    const profileCache = new Map();
    let vectorsMap = {{}};
    let lastNextToken = null;
    let lastResponseJson = "";

    function getSlots(profile) {{
      return profile?.registers?.slots || profile?.register_map?.slots || [];
    }}

    async function loadProfile(file) {{
      if (!profileCache.has(file)) {{
        const res = await fetch(`/api/templates/${{file}}`);
        profileCache.set(file, await res.json());
      }}
      return profileCache.get(file);
    }}

    function issueFreshFor(profile) {{
      const slots = getSlots(profile);
      const wireCount = new Set(
        slots
          .filter((s) => s.source === "WIRE_PAYLOAD")
          .map((s) => s.register || `R${{s.register_index ?? 0}}`)
      ).size || 2;
      const words = new Array(wireCount).fill(0);
      const scale = profile.ratchet_and_state?.counter_scale || 65536;
      return PolyCrisisEnvelope.pack(profile, words, {{
        NONCE_32: 1,
        MONOTONIC_COUNTER: (1 << 16) | ((scale - 2) & 0xffff),
        ROLLING_SALT_32: 0x13579bdf,
      }});
    }}

    async function populatePreset(mode = "valid") {{
      const file = selEl.value;
      if (!file) return;
      const profile = await loadProfile(file);
      const stem = file.replace(/\\.json$/i, "");
      const vec = vectorsMap[stem] || vectorsMap[profile.meta?.id];
      nextBtn.style.display = "none";

      if (mode === "drift" && vec?.drift_context) {{
        tokEl.value = vec.token_hex;
        ctxEl.value = JSON.stringify(vec.drift_context, null, 2);
      }} else if (mode === "valid" && vec) {{
        tokEl.value = vec.token_hex;
        ctxEl.value = JSON.stringify(vec.valid_context || {{}}, null, 2);
      }} else {{
        tokEl.value = issueFreshFor(profile);
        ctxEl.value = JSON.stringify({{}}, null, 2);
      }}
    }}

    async function runSimulation() {{
      const file = selEl.value;
      if (!file) return;
      const profile = await loadProfile(file);
      let liveContext = {{}};
      try {{
        liveContext = JSON.parse(ctxEl.value || "{{}}");
      }} catch (e) {{
        statusEl.textContent = "Invalid Context JSON";
        statusEl.style.color = "#f85149";
        return;
      }}

      const t0 = performance.now();
      const res = PolyPerpetual.step(tokEl.value.trim(), profile, liveContext);
      const us = Math.round((performance.now() - t0) * 1000);

      const payload = {{
        template: file,
        valid: res.valid,
        vm_state: res.vm_state,
        polyamoric_state: res.polyamoric_state,
        action_code: res.action_code,
        triggered_branch: res.triggered_branch || null,
        next_token: res.next_token || null,
        registers: res.registers,
        aliases: res.aliases,
        trace: res.trace,
      }};

      lastResponseJson = JSON.stringify(payload, null, 2);
      outWrap.style.display = "block";
      outCode.textContent = lastResponseJson;
      copyResBtn.style.display = "inline-block";

      statusEl.textContent = `${{res.valid ? "200 FREE" : "403 DEFLECT"}} · ${{res.polyamoric_state}} (${{res.vm_state}}) · ${{us}} µs`;
      statusEl.style.color = res.valid ? "#3fb950" : (res.polyamoric_state === "ORANGE_DRIFT_WARN" ? "#fd7e14" : "#f85149");

      if (res.next_token) {{
        lastNextToken = res.next_token;
        nextBtn.style.display = "inline-block";
      }} else {{
        lastNextToken = null;
        nextBtn.style.display = "none";
      }}
    }}

    document.getElementById("sim-load-valid").onclick = () => populatePreset("valid").then(runSimulation);
    document.getElementById("sim-load-drift").onclick = () => populatePreset("drift").then(runSimulation);
    document.getElementById("sim-issue-fresh").onclick = () => populatePreset("fresh");
    document.getElementById("sim-run").onclick = runSimulation;
    nextBtn.onclick = () => {{
      if (lastNextToken) {{
        tokEl.value = lastNextToken;
        runSimulation();
      }}
    }};
    document.getElementById("sim-copy-req").onclick = (e) => {{
      const req = JSON.stringify({{ template: selEl.value, token_hex: tokEl.value.trim(), live_context: JSON.parse(ctxEl.value || "{{}}") }}, null, 2);
      navigator.clipboard.writeText(req);
      const orig = e.target.textContent;
      e.target.textContent = "Copied!";
      setTimeout(() => e.target.textContent = orig, 1200);
    }};
    copyResBtn.onclick = (e) => {{
      if (!lastResponseJson) return;
      navigator.clipboard.writeText(lastResponseJson);
      const orig = e.target.textContent;
      e.target.textContent = "Copied!";
      setTimeout(() => e.target.textContent = orig, 1200);
    }};
    selEl.onchange = () => populatePreset("valid").then(runSimulation);

    (async () => {{
      const [catRes, vecAllRes] = await Promise.all([
        fetch("/api/catalog.json"),
        fetch("/api/vectors/btlc_vectors_all.json").catch(() => null),
      ]);
      const catalog = await catRes.json();
      if (vecAllRes && vecAllRes.ok) {{
        const vecData = await vecAllRes.json();
        vectorsMap = vecData.profile_vectors || {{}};
      }} else {{
        const fallback = await fetch("/api/vectors/btlc_vectors.json").catch(() => null);
        if (fallback && fallback.ok) {{
          const fbData = await fallback.json();
          vectorsMap = fbData.profile_vectors || {{}};
        }}
      }}

      for (const item of catalog.templates || []) {{
        const opt = document.createElement("option");
        opt.value = item.file;
        opt.textContent = `${{item.file}} — ${{item.title || item.name}}`;
        selEl.appendChild(opt);
      }}
      if (selEl.options.length > 0) {{
        await populatePreset("valid");
        await runSimulation();
      }}
    }})();
  </script>
</body>
</html>
"""
    (api_dir / "index.html").write_text(api_html, encoding="utf-8")

    # 3. /docs/index.html -> Auto-generated searchable documentation portal
    docs_title = f"Documentation | BitlifeCrisis (btlc) v{version} (Auto-Generated)"
    docs_html = f"""<!doctype html>
<html lang="en">
<head>
{seo_head(docs_title, base_desc, "/docs/", og_image_url)}
  <link rel="stylesheet" href="/btlc.css">
</head>
<body>
  {nav_bar("docs", version)}
  <p style="color:var(--muted);margin-bottom:1rem;">
    Auto-generated reference: <strong>{len(tpl_cards)} JSON Templates</strong> &middot;
    <strong>{lex_count} Lexicon Classes</strong> &middot; Signers: <code>{html.escape(str(ring_info))}</code>
  </p>

  <div class="tabs">
    <button class="tab active" onclick="showTab('templates', this)">Templates ({len(tpl_cards)})</button>
    <button class="tab" onclick="showTab('wire', this)">PolyCrisis Wire Bitmasks</button>
    <button class="tab" onclick="showTab('api', this)">Static REST/JSON API Endpoints</button>
  </div>

  <div id="tab-templates" class="section active">
    <input type="search" placeholder="Filter templates by name, domain, or plane..." oninput="filterCards(this.value)">
    {''.join(tpl_cards)}
  </div>

  <div id="tab-wire" class="section">
    <div class="grid-3">{''.join(bitmask_sections)}</div>
  </div>

  <div id="tab-api" class="section">
    <div class="mini-card">
      <h3>Machine-Readable JSON Endpoints (<a href="/api/"><code>/api/</code> Interactive Explorer</a>)</h3>
      <ul>
        <li><a href="/api/"><code>/api/</code></a> &mdash; Interactive REST/JSON API &amp; Capsule Verification Console</li>
        {''.join(f'<li><a href="{html.escape(p)}"><code>{html.escape(p)}</code></a> &mdash; {html.escape(s)}</li>' for tag, p, s in endpoints if tag != "Templates")}
      </ul>
    </div>
  </div>

  <script>
    function showTab(id, btn) {{
      document.querySelectorAll('.section').forEach(el => el.classList.remove('active'));
      document.querySelectorAll('.tab').forEach(el => el.classList.remove('active'));
      document.getElementById('tab-' + id).classList.add('active');
      btn.classList.add('active');
    }}
    function filterCards(q) {{
      const needle = q.trim().toLowerCase();
      document.querySelectorAll('#tab-templates .card').forEach(c => {{
        c.style.display = !needle || c.dataset.search.includes(needle) ? '' : 'none';
      }});
    }}
  </script>
</body>
</html>
"""
    (docs_dir / "index.html").write_text(docs_html, encoding="utf-8")
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:schemaLocation="http://www.sitemaps.org/schemas/sitemap/0.9 http://www.sitemaps.org/schemas/sitemap/0.9/sitemap.xsd">

    # 4. sitemap.xml & robots.txt for Google & Bing
    today = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
    sitemap_xml = f"""<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"
        xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
        xsi:schemaLocation="http://www.sitemaps.org/schemas/sitemap/0.9
        http://www.sitemaps.org/schemas/sitemap/0.9/sitemap.xsd">
  <url>
    <loc>{SITE_URL}/</loc>
    <lastmod>{today}</lastmod>
    <changefreq>weekly</changefreq>
    <priority>1.0</priority>
  </url>
  <url>
    <loc>{SITE_URL}/docs/</loc>
    <lastmod>{today}</lastmod>
    <changefreq>weekly</changefreq>
    <priority>0.9</priority>
  </url>
  <url>
    <loc>{SITE_URL}/visualizer/</loc>
    <lastmod>{today}</lastmod>
    <changefreq>weekly</changefreq>
    <priority>0.9</priority>
  </url>
  <url>
    <loc>{SITE_URL}/api/</loc>
    <lastmod>{today}</lastmod>
    <changefreq>weekly</changefreq>
    <priority>0.8</priority>
  </url>
  <url>
    <loc>{SITE_URL}/api/openapi.json</loc>
    <lastmod>{today}</lastmod>
    <changefreq>weekly</changefreq>
    <priority>0.7</priority>
  </url>
</urlset>
"""
    (out_dir / "sitemap.xml").write_text(sitemap_xml, encoding="utf-8")
    (out_dir / "robots.txt").write_text(f"User-agent: *\nAllow: /\n\nSitemap: /sitemap.xml\n", encoding="utf-8")


if __name__ == "__main__":
    target = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "_site"
    build_all(target)
        
