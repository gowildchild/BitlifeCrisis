```
Welcome to the BitlifeCrisis/master folder, schema's are here!

 ┌───────┐ ┌───────┐ ┌───────┐ ┌───┐     ┌───────┐ ┌───────┐ ┌───────┐
═│∙  ╒═╕∙│═╘═╕∙  ╒═╛═╘═╕∙ ·╒═╛═│∙  │═════╘═╕∙  ╒═╛═│∙  ╒═╕∙│═│∙  ╒═╕∙│
 │   └─┘┌┘ ▓▓│   │░▓░░▒│   │▒░░│   │█▓▓▓ ▓▓│   │░▓ │   └┐└─┘ │   └┐└─┘
░│   ┌─┐╘╕░░░│   │▓█░░▒│   │▒░▒│   │▓┌─┐░░░│   │▓█░│   ┌┘░▒▓░│   ┌┘┌─┐
▒│   │░│ │▒▒▒│   │░▒░░▒│   │▒░▓│   └─┘ │▒▒▒│   │░▒▒│   │░░▒▓▒│   │░│ │
═│∙  ╘═╛∙│═┌─┘∙  └─┐═══│∙ ·│═══│∙     ∙│═┌─┘∙  └─┐═│∙  │═════│∙  ╘═╛∙│
 ╘═══════╛ ╘═══════╛   ╘═══╛   ╘═══════╛ ╘═══════╛ ╘═══╛     ╘═══════╛
                     ┌───────┐ ┌───────┐ ┌───────┐ ┌───────┐ ┌───────┐ ┌───────┐
                    ═│∙  ╒═╕∙│═│∙  ╒═╕∙│═╘═╕∙  ╒═╛═│∙╒═════╛═╘═╕∙  ╒═╛═│∙╒═════╛
                     │   │▓└─┘ │   └─┘┌┘ ▓▓│   │░▓▓│ └─────┐ ▓▓│   │░▓▓│ └─────┐
                    ░│   │░┌─┐░│   ╒═╕└┐░░░│   │▓██╘═══╕  ∙│░░░│   │▓██╘═══╕  ∙│
                    ▒│   │░│ │▒│   │░│ │▒▒▒│   │░▒▓┌───┘   │▒▒▒│   │░▒▓┌───┘   │
                    ═│∙  ╘═╛∙│═│∙  │═│∙│═┌─┘∙  └─┐═│∙     ∙│═┌─┘∙  └─┐═│∙     ∙│
                     ╘═══════╛ ╘═══╛ ╘═╛ ╘═══════╛ ╘═══════╛ ╘═══════╛ ╘═══════╛
```

# BitlifeCrisis (`btlc`)

**A Universal, Sub-Milliwatt, Stateless, Non-Discriminative Bitstream Context Language & Polyamoric Token Engine.**
Universal Stateless Bitstream Context Library designed as a stand-alone core to create any project, portable across Python, Berry, Forth, Lua, eBPF and Subleq. Strived to do everything in one clockcycle, when possible!


## Overview

**BitlifeCrisis (`btlc`)** exists out of many parts. Currently you are in the heart of the crisis.

---

## Master Neighbourhood (more detailed in docs)

```text
BitlifeCrisis/
├── LICENSE                         # PolyForm Noncommercial License 1.0.0
├── README.md                       # Project documentation & licensing terms
│
├── master/                         # Master Structures, references, lexicons, ....
│   ├── btlc_config.json            # Language-agnostic JSON files for cross-port codegen!
│   ├── btlc_lexicon.json           # Language-agnostic JSON files for cross-port codegen!
│   ├── btlc_manifest.json          # Language-agnostic JSON files for cross-port codegen!
│   ├── btlc_polycrisis.json        # Poly Crisis Stateless Handshake Protocol
│   ├── btlc_perpetual.json         # Stateless data with perpetual motion!
│   ├── btlc_profile.schema.json    # Unified JSON Profile Schema.
|   ├── blueprints/                 # Original Blueprints
|   ├── build-tools/                # (Auto) Building Tools, integrity checking, error management  
|   ├── README.md                   # You are here!
|   ├── btlc/                       # Bitshift Crisis engines and core code
|   |   |
|   |   |
|   |   ├── __init__.py             # Public API for drop-in integration into Django, FastAPI, CLI and Edge Nodes
|   |   ├── cryptographics.py       # Cross-Language ABI Cryptographic & Bitwise Primitives
|   |   ├── envelope.py             # Binary Wire Envelope Codec
|   |   ├── polykinetic.py          # PolyAmoric Handshake Engine with Perpetual Kinetic Engine
|   |   ├── registers.py            # Dynamic Multi-Register Bank without hard-coding!
|   |   ├── tracer.py               # Execution Tracer & Real-Time Debugger and Code Summary
|   |   ├── vm.py                   # Zero-Hardcoded Bitlife-Assembler & Token Virtual Machine
|   |   |
│   │   ├── add-ons/                # Extra add-ons, source code optimized for easy porting
|   |   ├── templates/              # 14 Example Templates, ready to rock your world in a few clockcycles!
│   │   ├── structures/             # BitMask Structures, ready to be imported for use
│   │   └── tests/                  # Testing Routines, Before Building Tools can be initiated
|   ├── tests/
│   └── build-tools/                # (Auto) Building Tools, integrity checking, error management     
│
├── dist/                 # When build-tools is succesfully, files are written here to distribute
│   ├── add-ons/          # Add-Ons to support extra functions
│   ├── btlc/             # btlc Core Code: Lexicon, Handshake, Kinetic and Polymorphic Engines
│   ├── structures/       # BitMask/Bitshift Structures, converted for easy import in any language
|   ├── tests/            # Test Routines for universal code. When tests are OK, ports are created.
│   └── tools/            # Various tools for the distribution process.
│
└── ports/                # Cross-Language ABI Ports (Planned & Active)
    ├── berry/            # btlc-berry: Lightweight policy compiler & C99 VM
    ├── ebpf/             # btlc-ebpf: Kernel-level BGP-TACO packet attestation
    ├── forth/            # btlc-forth: Minimal stack/tape dictionary interpreter
    ├── lua/              # btlc-lua: High-speed register VM for edge/API gateways
    ├── subleq/           # btlc-subleq: Zero-engine One-Instruction Set runner
    └── js/               # btlc.js: Client-side browser decoder for stateless web apps


---

## Licensing & Commercial Rights

* **Community & Non-Commercial Use (PolyForm Noncommercial License 1.0.0):** Free to use, study, port, self-host and modify for personal, educational, research and non-commercial projects. Any network or SaaS deployment of *modified* code must publicly share its source under Section 13 of the license.
* **Commercial & Enterprise Use by Third Parties:** Any commercial deployment, SaaS offering, proprietary integration or commercial hardware/software product by third parties requires a separate paid **Commercial License** from the copyright holder (`github.gowildchild@xsrv.net`).
* **First-Party Commercial Applications:** The copyright holder expressly reserves all rights to develop, distribute, and monetize commercial applications, services, and derivative works built upon this specification and codebase.
