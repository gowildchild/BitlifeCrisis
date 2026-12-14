```
Welcome to Bitlife CRISIS! 8-bits at a time, using that computer brain how it
was meant. Fast, optimized code based on bitshifting and its own stubborn
format to require the wildest things, while caring about the environment!

▄░▄▄▄▄▄▄▄▄▄  ▄▄░▄▄▄▄ ▄▄▄░▄▄▄      ▄▄▄░▄▄▄      ▄▄░▄▄▄▄ ▄▄▄▄░▄▄▄▄▄▄▄ ▄▄░▄▄▄▄▄▄▄▄▄
███████ ████ ███████ ███████      ███████      ███████ ███████ ████ ███████ ████
███████ ████ ███████ ███████████  ███████      ███████ ███████ ████ ███████ ████
███████ ████ ███████ ███████████  ███████      ███████ ███████ ▀▀▀▀ ███████     
████████████ ███████ ███████      ███████      ███████ ███████▄▄▄   ██████████  
███████ ████ ███████ ███████ ▄▄▄▄ ███████ ▄▄▄▄ ███████ ██████████   ███████     
███████ ████ ███████ ███████ ████ ███████ ████ ███████ ███████      ███████ ████
███████ ████ ███████ ███████ ████ ███████ ████ ███████ ███████      ███████ ████
▀▀▀░▀▀▀▀▀▀▀  ▀░▀▀▀░▀ ▀▀░▀▀▀▀▀▀░▀▀ ▀▀░▀▀▀▀▀▀▀░▀ ▀░▀▀▀░▀ ▀▀░▀▀▀▀      ▀▀░▀▀▀▀▀▀░▀▀
     ▄▄░▄▄▄▄▄▄▄▄▄ ▄▄░▄▄▄▄▄▄▄▄▄ ▄▄░▄▄▄▄ ▄░▄▄▄▄▄▄▄▄▄▄ ▄▄░▄▄▄▄ ▄░▄▄▄▄▄▄▄▄▄▄
     ███████ ████ ███████ ████ ███████ ██████▀▀░▀▀▀ ███████ ██████▀▀░▀▀▀
     ███████ ████ ███████ ████ ███████ ██████       ███████ ██████      
     ███████ ▀░▀▀ ███████ ▀▀░▀ ███████ ████████████ ███████ ████████████
     ███████      ███████      ███████ ████████████ ███████ ████████████
     ███████ ▄▄▄▄ ███████      ███████ ████████████ ███████ ████████████
     ███████ ████ ███████      ███████         ████ ███████         ████
     ███████ ████ ███████      ███████ ▄▄▄▄▄▄▄▄████ ███████ ▄▄▄▄▄▄▄▄████
     ▀▀▀▀▀▀▀▀▀░▀▀ ▀▀▀▀▀░▀      ▀░▀▀▀░▀ ▀▀▀▀▀▀▀▀▀▀░▀ ▀░▀▀▀░▀ ▀▀▀▀▀▀▀▀▀▀░▀
```
[BitlifeCrisis](https://github.com/gowildchild/BitlifeCrisis) | ([Existenz](https://github.com/gowildchild/Existenz) [demo](https://existenz.xsrv.net)) | [AutoMAutist](https://github.com/gowildchild/AutoMAutist) | [AUTHOR](https://github.com/gowildchild)

# BitlifeCrisis (`btlc`)

**A Universal, Sub-Milliwatt, Stateless, Non-Discriminative Bitstream Context Language & Polyamoric Token Engine.**
Universal Stateless Bitstream Context Library designed as a stand-alone core to create any project, portable across Python, Berry, Forth, Lua, eBPF and Subleq. Strived to do everything in one clockcycle, when possible!


* **Author & Copyright:** Copyright (c) 2009–2026 Gunther Voet. All Rights Reserved.
* **Community License:** PolyForm Noncommercial License 1.0.0
* **Commercial Inquiries:** `github.gowildchild@xsrv.net` (or open an issue)


## Overview

**BitlifeCrisis (`btlc`)** is a lightweight, zero-trust bytecode specification and execution engine built on pure bitshifting, power-of-2 `IntFlag` matrices and agnostic 32-bit registers (`R0`–`R15`).

Instead of relying on heavy stateful sessions or static bearer tokens, a `btlc` capsule carries its own **execution policy**, **context constraints** and **stateless counter (balanced)** inside a compact binary envelope. When all environmental and structural conditions align, branchless math resolves cleanly to `State.FREE`. If a single bit is tampered with or a boundary constraint fails, execution silently shifts into `State.DEFLECT` (honey-snare) without leaking error states.

### Energy & Compute Efficiency (Sub-Milliwatt Design)

Following the ultra-low-power design philosophy of **Existenz**, `btlc` replaces heavy string parsing, dynamic memory allocation and multi-round cryptographic overhead with deterministic, single-cycle bitwise ALU operations (`AND`, `OR`, `XOR`, `SHL`, `SHR`):

* **Microsecond Execution & Sub-Milliwatt Duty Cycle:** In native compiled ports (`C99`, `Berry`, `Forth`, `eBPF`, `Subleq`), evaluating a multi-register token capsule takes tens of CPU cycles (~0.3–2 µs on 32-bit microcontrollers), allowing edge nodes and ESP32/ARM devices to return immediately to deep sleep with an average continuous draw well below **1 mW (sub-milliwatt)**.
* **Dynamic Register:** The entire virtual register bank can be 8 (64 bytes), 16, 32 (256 bytes)and more bits. The complexity of
* your program will decide how big it gets. (`R0`–`R15`) fits inside 128 bytes of stack/cache memory with zero heap allocations.
* **Reference vs. Native Tiers:** `master/btlc_spec.py` serves as the readable Python reference engine and PoC testbed, while `ports/` delivers bare-metal and sub-milliwatt execution across constrained hardware and kernel packet paths.

### Key Architectural Pillars

* **31-Class Orthogonal `IntFlag` Lexicon:** Flattens relational operators, bitwise shifts, arithmetic, spatio-temporal bounds, permissions, and network telemetry into exact power-of-2 bitmasks (`btlc_lexicon.py` / `btlc_lexicon.json`).
* ** Agnostic (32-Bit) Registers (`R0`–`R15`):** Any register can be addressed as a full **32-bit `DOUBLE`**, two **16-bit `WORD`s**, four **8-bit `BYTE`s**, or eight **4-bit `NIBBLE`s** without overwriting adjacent bits.
* **64-Bit (8-Byte) Instruction Atoms:** Fixed-width `>BBBBI` atoms align natively across Python, C99, eBPF, Lua, Forth, Berry and Subleq.
* **Stateless Counter Equilibrium:** Paired ascending and descending counters (`counter_up + counter_down == Scale - 1`) bounded by configurable power-of-2 scales (`16` to `65536`). This can be used for the verification of incoming rogue data packets, since the stack is created to do instructions in the most optimal possible way. Does not require a database, only the knowledge of how tokens work. 

---

## Repository Structure

```text
BitlifeCrisis/
├── LICENSE                         # PolyForm Noncommercial License 1.0.0
├── README.md                       # Project documentation & licensing terms
│
├── master/                         # Master Structures, references, lexicons, ....
│   ├── btlc_spec.py
│   ├── btlc_lexicon.py             # Complete 31-class IntFlag lexicon
│   ├── btlc_lexicon.json           # Language-agnostic JSON files for cross-port codegen!
│   ├── btlc_polycrisis.json        # Poly Crisis Stateless Handshake Protocol
│   ├── btlc_perpetual.json         # Stateless data with perpetual motion!
|   |
│   ├── btlc_profile.schema.json    # Unified JSON Profile Schema.
|   |
|   ├── btlc/                       # Bitshift Crisis engines and core code
|   |   ├── templates/              # 14 Example Templates, ready to rock your world in a few clockcycles!
|   |   |   |
|   |   |   ├── 01_network_restrictions.json     # Token restriction with ASN, IPv4 Range & Salted Identifier
|   |   |   ├── 02_otp_restrictions.json         # Masked IP, 60s TOTP and Conditional Recovery Fallback
|   |   |   ├── 03_counter_review.json           # ASN Gate with Review Counter and Counters
|   |   |   ├── 04_anti_replay_granular.json     # Anti-Replay, short-lived package with 6-factor granular policies
|   |   |   ├── 05_oauth2_pkce_edge.json         # Dynamic +16 bit Register with OAUTH2/OIDC PKCE Edge Gate
|   |   |   ├── 06_mdm_perpetual_download.json   # Perpetual MDM Provisioning and Stateless Secure Asset Links
|   |   |   ├── 07_webhook_honeysnare.json       # Webhook HMAC Challenge-Response with Silent Honey-Snare
|   |   |   ├── 08_submilliwatt_iot_beacon.json  # Sub-Milliwatt IoT & eBPF Telemetry Beacon, small code, big solution!
|   |   |   ├── 09_polyamoric_bgp_life.json      # PolyAmoric BGP-Path & Flow Chain Control against ASN/BGP Spoofing! 
|   |   |   ├── 10_polyamoric_handshake.py       # PolyAmoric Dynamic Handshake, Multi-Factor Negotiation, Kinetic Endpoint!
|   |   |   ├── 11_bitshift_love.json            # Port of Bitshift Love which was created with Existenz and VisualMIX
|   |   |   ├── 12_assistive_cards.json          # Unencrypted educational version of AutoMAutist Assistive Cards
|   |   |   ├── 13_assistive_cards_secure.json   # Encrypted educational version of AutoMAutist Assistive Cards with Tokens
|   |   |   └── 14_assistive_cards_for_all.json  # Encrypted fully hybrid version of Assistive Cards for all to use, offline!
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
|   |   |   |
|   |   |   ├── action.py
|   |   |   ├── authenticate.py
|   |   |   ├── api.py
|   |   |   ├── call.py
|   |   |   ├── command.py
|   |   |   ├── cli.py
|   |   |   ├── integrity.py
|   |   |   ├── logger.py
|   |   |   ├── middleware.py
|   |   |   ├── networking.py
|   |   |   ├── notify.py
|   |   |   ├── provider.py
|   |   |   ├── rest_client.py
|   |   |   ├── rest_server.py
|   |   |   ├── token.py
|   |   |   ├── webhook.py
|   |   |   └── verify.py
│   │   ├── structures/             # BitMask Structures, ready to be imported for use
│   │   ├── tests/                  # Testing Routines, Before Building Tools can be initiated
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


```

---

## Quick Start (Python Reference Engine)

Add `master/` to your `PYTHONPATH` (or import directly from your workspace):

```python
from btlc_lexicon import Operators, Compares, Shifts, Datasize
from btlc_spec import BitlifeVM, RegisterBank, Capsule

# 1. Sub-slice a 32-bit register into two 16-bit WORDs
regs = RegisterBank()
regs.write_slice(10, Datasize.WORD, index=1, value=1024)  # High 16 bits
regs.write_slice(10, Datasize.WORD, index=0, value=3071)  # Low 16 bits

# 2. Pack a stateless capsule with a 4096 counter scale
raw_capsule = Capsule.pack_raw(b"\x01\x02\x03\x04", scale=4096)
is_valid, payload, counters = Capsule.unpack_raw(raw_capsule, scale=4096)
```

---

## Licensing & Commercial Rights

* **Community & Non-Commercial Use (PolyForm Noncommercial License 1.0.0):** Free to use, study, port, self-host and modify for personal, educational, research and non-commercial projects. Any network or SaaS deployment of *modified* code must publicly share its source under Section 13 of the license.
* **Commercial & Enterprise Use by Third Parties:** Any commercial deployment, SaaS offering, proprietary integration or commercial hardware/software product by third parties requires a separate paid **Commercial License** from the copyright holder (`github.gowildchild@xsrv.net`).
* **First-Party Commercial Applications:** The copyright holder expressly reserves all rights to develop, distribute, and monetize commercial applications, services, and derivative works built upon this specification and codebase.
