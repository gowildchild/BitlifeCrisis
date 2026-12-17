#!/usr/bin/env python3
"""Zero-dependency static documentation generator for BitlifeCrisis (btlc)."""
from __future__ import annotations

import datetime
import html
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
MASTER = ROOT / "master"
BTLC_DIR = MASTER / "btlc"
SITE_URL = "https://bitlifecrisis.xsrv.net"


def load_json(path: pathlib.Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
def build_seo_assets(out_dir: pathlib.Path, version: str, tpl_count: int, lex_count: int) -> None:
    today = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")

    # 1. Generate og-preview.svg if no custom PNG/SVG exists in docs/
    og_svg_path = out_dir / "og-preview.svg"
    if not (out_dir / "og-preview.png").exists() and not og_svg_path.exists():
        og_svg = f"""<svg xmlns="http://w3.org" width="1200" height="630" viewBox="0 0 1200 630">
  <defs>
    <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#0d1117"/>
      <stop offset="100%" stop-color="#161b22"/>
    </linearGradient>
  </defs>
  <rect width="1200" height="630" fill="url(#bg)"/>
  <rect x="48" y="48" width="1104" height="534" rx="20" fill="none" stroke="#30363d" stroke-width="2"/>
  <rect x="88" y="96" width="210" height="38" rx="8" fill="#198754"/>
  <text x="193" y="121" fill="#ffffff" font-family="system-ui,sans-serif" font-size="18" font-weight="700" text-anchor="middle">btlc v{html.escape(version)} · ABI Ready</text>
  <text x="88" y="210" fill="#e6edf3" font-family="system-ui,sans-serif" font-size="56" font-weight="800">BitlifeCrisis (btlc)</text>
  <text x="88" y="272" fill="#58a6ff" font-family="system-ui,sans-serif" font-size="28" font-weight="600">Sub-Milliwatt Bitstream Context &amp; Polyamoric Token VM</text>
  <text x="88" y="340" fill="#8b949e" font-family="system-ui,sans-serif" font-size="22">Zero-dependency JSON-driven BitLife Assembler, PC1 Binary Envelopes &amp; Stateless Counters</text>
  <text x="88" y="495" fill="#00FFAA" font-family="ui-monospace,monospace" font-size="22">{tpl_count} JSON Profiles · {lex_count} Lexicon Classes · Python / JS / Berry / Lua / Forth / eBPF / Subleq</text>
  <text x="88" y="535" fill="#8b949e" font-family="ui-monospace,monospace" font-size="19">{SITE_URL}</text>
</svg>
"""
        og_svg_path.write_text(og_svg, encoding="utf-8")

    # 2. Generate sitemap.xml for Google & Bing indexing
    sitemap_xml = f"""<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://sitemaps.org">
  <url>
    <loc>{SITE_URL}/</loc>
    <lastmod>{today}</lastmod>
    <changefreq>weekly</changefreq>
    <priority>1.0</priority>
  </url>
  <url>
    <loc>{SITE_URL}/visualizer/</loc>
    <lastmod>{today}</lastmod>
    <changefreq>weekly</changefreq>
    <priority>0.9</priority>
  </url>
</urlset>
"""
    (out_dir / "sitemap.xml").write_text(sitemap_xml, encoding="utf-8")

    # 3. Generate robots.txt pointing crawlers to sitemap.xml
    robots_txt = f"""User-agent: *
Allow: /

Sitemap: {SITE_URL}/sitemap.xml
"""
    (out_dir / "robots.txt").write_text(robots_txt, encoding="utf-8")

def build_docs(out_dir: pathlib.Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    cfg = load_json(BTLC_DIR / "btlc_config.json")
    manifest = load_json(MASTER / "btlc_manifest.json")
    lexicon = load_json(MASTER / "btlc_lexicon.json")
    poly = load_json(MASTER / "btlc_polycrisis.json")

    meta_cfg = cfg.get("meta", {})
    version = meta_cfg.get("version", "0.1.19")
    author = meta_cfg.get("author", "Gunther Voet")
    repo_url = meta_cfg.get("repository", "https://github.com/gowildchild/BitlifeCrisis")
    readme_path = MASTER / "README.md" if (MASTER / "README.md").exists() else ROOT / "README.md"
    readme_text = readme_path.read_text(encoding="utf-8") if readme_path.exists() else "# BitlifeCrisis (btlc)\n"

    tpl_cards = []
    for p in sorted((BTLC_DIR / "templates").glob("*.json")):
        d = load_json(p)
        m = d.get("meta", {})
        proto = d.get("protocol", {})
        rm = d.get("register_map", {})
        slots = rm.get("slots", [])
        pipes = d.get("execution_pipelines", [])
        branches = d.get("failure_branches", {})
        ratchet = d.get("ratchet_and_state", {})

        slot_rows = "".join(
            f"<tr><td><code>R{s.get('register_index', 0)}</code></td>"
            f"<td><code>{html.escape(str(s.get('alias', '')))}</code></td>"
            f"<td>{html.escape(str(s.get('datasize', 'DOUBLE')))}</td>"
            f"<td>{html.escape(str(s.get('source', 'WIRE_PAYLOAD')))}</td>"
            f"<td>{html.escape(str(s.get('pillar', 'META')))}</td></tr>"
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
                <strong>{html.escape(p.name)}</strong> — {html.escape(str(m.get('title', m.get('name', p.stem))))}
                <span class="meta-pill">{rm.get('register_count', 4)} regs &middot; {len(pipes)} pipelines &middot; scale={ratchet.get('counter_scale', '-')}</span>
              </summary>
              <p class="desc">{html.escape(str(m.get('description', '')))}</p>
              <div class="grid-2">
                <div>
                  <h4>Register Map</h4>
                  <table><thead><tr><th>Reg</th><th>Alias</th><th>Width</th><th>Source</th><th>Pillar</th></tr></thead>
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

    lex_classes = lexicon.get("classes", lexicon.get("registers", {}))
    lex_count = len(lex_classes) if isinstance(lex_classes, dict) else 31
    ring_info = manifest.get("governance", {}).get("required_ring", 246)

    build_seo_assets(out_dir, version, len(tpl_cards), lex_count)

    og_image_file = "og-preview.png" if (out_dir / "og-preview.png").exists() else "og-preview.svg"
    og_image_url = f"{SITE_URL}/{og_image_file}"
    page_title = f"Documentation | BitlifeCrisis (btlc) v{version} (Auto-Generated)"
    page_desc = (
        f"Official auto-generated documentation for BitlifeCrisis (btlc) v{version}: "
        f"{len(tpl_cards)} JSON profiles, {lex_count}-class orthogonal IntFlag lexicon, "
        f"PC1 binary wire protocol, and interactive PolyAmoric Token VM visualizer."
    )
    json_ld = json.dumps({
        "@context": "https://schema.org",
        "@type": "SoftwareSourceCode",
        "name": "BitlifeCrisis (btlc)",
        "version": version,
        "description": page_desc,
        "url": f"{SITE_URL}/",
        "codeRepository": repo_url,
        "programmingLanguage": ["Python", "JavaScript", "Berry", "Lua", "Forth", "C"],
        "author": {"@type": "Person", "name": author},
        "license": "https://polyformproject.org",
    }, indent=2)

    page_html = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>{html.escape(page_title)}</title>
  <meta name="description" content="{html.escape(page_desc)}">
  <meta name="keywords" content="BitlifeCrisis, btlc, BitLife Assembler, PolyAmoric, PolyPerpetual, PolyCrisis, PC1, bitstream VM, sub-milliwatt, eBPF, Berry, Forth, Subleq">
  <meta name="author" content="{html.escape(author)}">
  <meta name="robots" content="index, follow, max-snippet:-1, max-image-preview:large">
  <meta name="theme-color" content="#0d1117">
  <link rel="canonical" href="{SITE_URL}/">

  <!-- OpenGraph / Facebook / LinkedIn -->
  <meta property="og:type" content="website">
  <meta property="og:site_name" content="BitlifeCrisis (btlc)">
  <meta property="og:locale" content="en_US">
  <meta property="og:url" content="{SITE_URL}/">
  <meta property="og:title" content="{html.escape(page_title)}">
  <meta property="og:description" content="{html.escape(page_desc)}">
  <meta property="og:image" content="{html.escape(og_image_url)}">
  <meta property="og:image:width" content="1200">
  <meta property="og:image:height" content="630">
  <meta property="og:image:alt" content="BitlifeCrisis (btlc) Sub-Milliwatt Bitstream Context &amp; Polyamoric Token VM">

  <!-- Twitter / X Cards -->
  <meta name="twitter:card" content="summary_large_image">
  <meta name="twitter:url" content="{SITE_URL}/">
  <meta name="twitter:title" content="{html.escape(page_title)}">
  <meta name="twitter:description" content="{html.escape(page_desc)}">
  <meta name="twitter:image" content="{html.escape(og_image_url)}">
  <meta name="twitter:image:alt" content="BitlifeCrisis (btlc) Sub-Milliwatt Bitstream Context &amp; Polyamoric Token VM">

  <!-- Structured Data (Schema.org JSON-LD) -->
  <script type="application/ld+json">
{json_ld}
  </script>

  <style>
    :root {{ --bg:#0d1117; --panel:#161b22; --border:#30363d; --text:#e6edf3; --muted:#8b949e; --green:#198754; --accent:#58a6ff; }}
    * {{ box-sizing:border-box; }}
    body {{ background:var(--bg); color:var(--text); font-family:system-ui,-apple-system,sans-serif; max-width:1160px; margin:0 auto; padding:1.5rem; line-height:1.55; }}
    header {{ display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:1rem; background:var(--panel); border:1px solid var(--border); border-radius:12px; padding:1.25rem 1.5rem; margin-bottom:1.5rem; }}
    .btn {{ background:var(--green); color:#fff; text-decoration:none; padding:0.6rem 1.1rem; border-radius:8px; font-weight:600; display:inline-block; }}
    .tabs {{ display:flex; gap:0.5rem; margin-bottom:1rem; flex-wrap:wrap; }}
    .tab {{ background:var(--panel); color:var(--text); border:1px solid var(--border); padding:0.45rem 0.9rem; border-radius:8px; cursor:pointer; font-weight:600; }}
    .tab.active {{ border-color:var(--accent); color:var(--accent); }}
    .section {{ display:none; }}
    .section.active {{ display:block; }}
    .card {{ background:var(--panel); border:1px solid var(--border); border-radius:10px; padding:0.85rem 1rem; margin-bottom:0.75rem; }}
    summary {{ cursor:pointer; display:flex; flex-wrap:wrap; align-items:center; gap:0.5rem; }}
    .badge {{ background:#1f6feb33; color:var(--accent); border:1px solid #1f6feb66; padding:0.1rem 0.45rem; border-radius:6px; font-size:0.78rem; }}
    .meta-pill {{ margin-left:auto; color:var(--muted); font-size:0.82rem; }}
    .grid-2 {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(320px,1fr)); gap:1rem; margin-top:0.75rem; }}
    .grid-3 {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(260px,1fr)); gap:0.9rem; }}
    .mini-card {{ background:var(--panel); border:1px solid var(--border); border-radius:10px; padding:0.85rem; }}
    table {{ width:100%; border-collapse:collapse; font-size:0.84rem; }}
    th, td {{ text-align:left; padding:0.35rem 0.5rem; border-bottom:1px solid var(--border); }}
    th {{ color:var(--muted); }}
    input[type=search] {{ width:100%; max-width:420px; background:var(--panel); color:var(--text); border:1px solid var(--border); border-radius:8px; padding:0.5rem 0.75rem; margin-bottom:1rem; }}
    pre {{ white-space:pre-wrap; background:var(--panel); border:1px solid var(--border); border-radius:10px; padding:1.25rem; font-size:0.88rem; overflow-x:auto; }}
  </style>
</head>
<body>
  <header>
    <div>
      <h1 style="margin:0;font-size:1.4rem;">BitlifeCrisis (<code>btlc</code>) <span class="badge">v{html.escape(version)}</span></h1>
      <div style="color:var(--muted);font-size:0.9rem;margin-top:0.25rem;">
        {len(tpl_cards)} JSON Templates &middot; {lex_count} Lexicon Classes &middot; Governance Ring={html.escape(str(ring_info))}
      </div>
    </div>
    <div style="display:flex;gap:0.6rem;align-items:center;">
      <a class="btn" href="./visualizer/">Open Live Visualizer &rarr;</a>
    </div>
  </header>

  <div class="tabs">
    <button class="tab active" onclick="showTab('templates', this)">Templates ({len(tpl_cards)})</button>
    <button class="tab" onclick="showTab('wire', this)">PolyCrisis Wire Bitmasks</button>
    <button class="tab" onclick="showTab('readme', this)">Architecture &amp; README</button>
  </div>

  <div id="tab-templates" class="section active">
    <input type="search" placeholder="Filter templates by name, domain, or plane..." oninput="filterCards(this.value)">
    {''.join(tpl_cards)}
  </div>

  <div id="tab-wire" class="section">
    <div class="grid-3">{''.join(bitmask_sections)}</div>
  </div>

  <div id="tab-readme" class="section">
    <pre>{html.escape(readme_text)}</pre>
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
    (out_dir / "index.html").write_text(page_html, encoding="utf-8")


if __name__ == "__main__":
    target = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "_site"
    build_docs(target)
