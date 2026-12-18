```
      Welcome to Bitlife CRISIS! Environmental power through bitshifting!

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

* **31-Class Orthogonal `IntFlag` Lexicon:** Flattens relational operators, bitwise shifts, arithmetic, spatio-temporal bounds, permissions, and network telemetry into exact power-of-2 bitmasks (`btlc_lexicon.json`).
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
│   ├── btlc_lexicon.json           # Language-agnostic JSON files for cross-port codegen!
│   ├── btlc_polycrisis.json        # Poly Crisis Stateless Handshake Protocol
│   ├── btlc_perpetual.json         # Stateless data with perpetual motion!
│   ├── btlc_security.json          # Security Routines!
│   ├── btlc_manifest.json          # BTLC file manifest
│   ├── btlc_config.json            # BTLC global Configuration
│   ├── btlc_config_manifest.json   # BTLC Manifest Configuraiton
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
│   ├── addons/           # Add-Ons to support extra functions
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

# BitlifeCrisis (`btlc`) Language & Lexicon Reference

- **Generated:** 2026-12-18 18:53
- **Files Audited:** 9
- **Validation Status:** PASS (0 errors)
- **License:** PolyForm Noncommercial License 1.0.0 — Copyright (c) 2009–2026 Gunther Voet

---

## 1. Core Lexicon & Governance Modules

| File | Category | ID | Version | Title |
| :--- | :--- | :--- | :--- | :--- |
| `btlc_config.json` | `config` | `btlc_config` | `0.1.41` | BitlifeCrisis - Configuration |
| `btlc_config_manifest.json` | `config` | `btlc_config_manifest` | `0.1.40` | BitlifeCrisis Integrity Config |
| `btlc_lexicon.json` | `lexicon` | `btlc_lexicon` | `0.1.40` | BTLC Universal Lexicon |
| `btlc_optimizer.json` | `lexicon` | `btlc_optimizer` | `0.1.40` | Single-Cycle Fusion Optimalization |
| `btlc_perpetual.json` | `core` | `btlc_perpetual` | `0.1.40` | BitlifeCrisis - Perpetual Motion |
| `btlc_polycrisis.json` | `core` | `btlc_polycrisis` | `0.1.40` | BitlifeCrisis - PolyCrisis Handshake Protocol |
| `btlc_security.json` | `security` | `btlc_security` | `0.1.40` | Profile Security |
| `btlc_shortcuts.json` | `lexicon` | `btlc_shortcuts` | `0.1.40` | BitlifeCrisis Shortcut Lexicon |
| `btlc_traffic.json` | `security` | `btlc_traffic` | `0.1.40` | Network Security Access |

---

## 2. Universal Bitstream Lexicon & Register ABI (`btlc_lexicon.json`)

### Register Sub-Slices (`register_abi.sub_slices`)

| Slice | Width (Bits) | Mask | Max Slices per 32-Bit Reg |
| :--- | :--- | :--- | :--- |
| `BOOL` | `1` | `0x00000001` | `32` |
| `NIBBLE` | `4` | `0x0000000F` | `8` |
| `BYTE` | `8` | `0x000000FF` | `4` |
| `WORD` | `16` | `0x0000FFFF` | `2` |
| `DOUBLE` | `32` | `0xFFFFFFFF` | `1` |

### Standard Register Roles (`R0`–`R15`)

| Register | Standard Role |
| :--- | :--- |
| `R0` | `outcome_state_flag` |
| `R1` | `fault_delta_accumulator` |
| `R2` | `scratchpad_a` |
| `R3` | `scratchpad_b` |
| `R4` | `telemetry_src_ip_or_id` |
| `R5` | `telemetry_mask_or_privacy_key` |
| `R6` | `telemetry_src_asn` |
| `R7` | `telemetry_dst_asn_or_nonce` |
| `R8` | `temporal_current_epoch` |
| `R9` | `temporal_expiration_ceiling` |
| `R10` | `stateless_counter_pair_hi_up_lo_down` |
| `R11` | `unified_bitspace_tier` |
| `R12` | `policy_or_feature_mask_a` |
| `R13` | `policy_or_feature_mask_b` |
| `R14` | `addon_binding_a` |
| `R15` | `addon_binding_b` |

### ALU & Logic Flags (8-Bit)

- **`Operators`**: `NONE=0` (`0x0`), `LESSER=1` (`0x1`), `BIGGER=2` (`0x2`), `MIN=4` (`0x4`), `MAX=8` (`0x8`), `IN=16` (`0x10`), `OUT=32` (`0x20`), `INCLUDES=64` (`0x40`), `EXCLUDES=128` (`0x80`)
- **`Compares`**: `NONE=0` (`0x0`), `EQUAL=1` (`0x1`), `APART=2` (`0x2`), `SIMILAR=4` (`0x4`), `DIFFERENT=8` (`0x8`), `EVER=16` (`0x10`), `NEVER=32` (`0x20`)
- **`Shifts`**: `NONE=0` (`0x0`), `OR=1` (`0x1`), `AND=2` (`0x2`), `IS=4` (`0x4`), `NOT=8` (`0x8`), `XOR=16` (`0x10`), `INVERT=32` (`0x20`), `SHL=64` (`0x40`), `SHR=128` (`0x80`)
- **`Arithmics`**: `NONE=0` (`0x0`), `ADD=1` (`0x1`), `INC=2` (`0x2`), `SUB=4` (`0x4`), `DEC=8` (`0x8`), `UP=16` (`0x10`), `DOWN=32` (`0x20`), `MULTIPLY=64` (`0x40`), `DIVIDE=128` (`0x80`)
- **`Evaluation`**: `NONE=0` (`0x0`), `LOWER=1` (`0x1`), `HIGHER=2` (`0x2`), `EQUAL=4` (`0x4`), `ABOVE=8` (`0x8`), `BELOW=16` (`0x10`), `ZERO=32` (`0x20`), `NON=64` (`0x40`)
- **`Execution`**: `NONE=0` (`0x0`), `JUMP=1` (`0x1`), `RETURN=2` (`0x2`), `GET=4` (`0x4`), `PUT=8` (`0x8`), `CALL=16` (`0x10`), `RET=32` (`0x20`)
- **`Memory`**: `NONE=0` (`0x0`), `NOP=1` (`0x1`), `DROP=2` (`0x2`), `ALLOC=4` (`0x4`), `DEALLOC=8` (`0x8`), `PUSH=16` (`0x10`), `POP=32` (`0x20`), `INGEST=64` (`0x40`), `REMOVE=128` (`0x80`)
- **`Validate`**: `NOP=0` (`0x0`), `CMP=1` (`0x1`), `NOT=2` (`0x2`)

### Lifecycle & Permissions Flags (8-Bit)

- **`Grants`**: `NONE=0` (`0x0`), `NO=1` (`0x1`), `YES=2` (`0x2`), `REJECT=4` (`0x4`), `ACCEPT=8` (`0x8`), `DROP=16` (`0x10`), `TAKE=32` (`0x20`), `DENY=64` (`0x40`), `GRANT=128` (`0x80`)
- **`Permissions`**: `NONE=0` (`0x0`), `CREATE=1` (`0x1`), `READ=2` (`0x2`), `UPDATE=4` (`0x4`), `DELETE=8` (`0x8`), `WRITE=16` (`0x10`), `EXTEND=32` (`0x20`), `EXPIRE=64` (`0x40`), `REVOKE=128` (`0x80`)
- **`Lifecycle`**: `NONE=0` (`0x0`), `NEW=1` (`0x1`), `EXISTS=2` (`0x2`), `UNIQUE=4` (`0x4`), `COPY=8` (`0x8`), `MOVE=16` (`0x10`), `OPEN=32` (`0x20`), `CLOSE=64` (`0x40`)
- **`Controls`**: `NONE=0` (`0x0`), `SKIP=1` (`0x1`), `NEXT=2` (`0x2`), `REWIND=4` (`0x4`), `FORWARD=8` (`0x8`), `PLAY=16` (`0x10`), `STOP=32` (`0x20`), `RESTART=64` (`0x40`), `RESET=128` (`0x80`)
- **`Status`**: `NONE=0` (`0x0`), `OPEN=1` (`0x1`), `CLOSED=2` (`0x2`), `INIT=4` (`0x4`), `IDLE=8` (`0x8`), `BUSY=16` (`0x10`)
- **`Response`**: `NONE=0` (`0x0`), `OK=1` (`0x1`), `ERROR=2` (`0x2`), `CRITICAL=4` (`0x4`), `SIGNAL=8` (`0x8`)

### Spatio-Temporal & Policy Flags (16-Bit)

- **`Times`**: `NONE=0` (`0x0`), `PAST=1` (`0x1`), `FUTURE=2` (`0x2`), `EARLY=4` (`0x4`), `LATE=8` (`0x8`), `ALWAYS=16` (`0x10`), `NEVER=32` (`0x20`), `PRESENT=64` (`0x40`), `AT=128` (`0x80`), `PASSED=256` (`0x100`), `YOUNGER=512` (`0x200`), `OLDER=1024` (`0x400`)
- **`Position`**: `NONE=0` (`0x0`), `BEGIN=1` (`0x1`), `END=2` (`0x2`), `START=4` (`0x4`), `STOP=8` (`0x8`), `FAR=16` (`0x10`), `CLOSEBY=32` (`0x20`), `HERE=64` (`0x40`), `THERE=128` (`0x80`)
- **`State`**: `NONE=0` (`0x0`), `NEAR=1` (`0x1`), `FAR=2` (`0x2`), `FREE=4` (`0x4`), `DETAINED=8` (`0x8`), `BUSY=16` (`0x10`), `DEFLECT=32` (`0x20`), `ATTRACT=64` (`0x40`)
- **`Kinetic`**: `NONE=0` (`0x0`), `INTERNAL=1` (`0x1`), `EXTERNAL=2` (`0x2`), `INSIDE=4` (`0x4`), `OUTSIDE=8` (`0x8`), `INNER=16` (`0x10`), `OUTER=32` (`0x20`), `CORE=64` (`0x40`), `LAYER=128` (`0x80`), `INWARDS=256` (`0x100`), `OUTWARDS=512` (`0x200`)
- **`Age`**: `NONE=0` (`0x0`), `YOUNG=1` (`0x1`), `OLD=2` (`0x2`), `FRESH=4` (`0x4`), `STALE=8` (`0x8`), `NEW=16` (`0x10`), `EXIST=32` (`0x20`)
- **`Weights`**: `NONE=0` (`0x0`), `LESSER=1` (`0x1`), `BIGGER=2` (`0x2`), `MINIMAL=4` (`0x4`), `MAXIMAL=8` (`0x8`), `LIGHT=16` (`0x10`), `HEAVY=32` (`0x20`), `ESTIMATED=64` (`0x40`), `MODIFIER=128` (`0x80`), `DOWNSIZE=256` (`0x100`), `SCALE=512` (`0x200`)
- **`Policy`**: `NONE=0` (`0x0`), `ASK=1` (`0x1`), `DEMAND=2` (`0x2`), `RECOMMEND=4` (`0x4`), `REQUIRE=8` (`0x8`), `POLICY=16` (`0x10`), `BOUNDS=32` (`0x20`), `LIMIT=64` (`0x40`), `GRANT=128` (`0x80`), `AVOID=256` (`0x100`), `PRELUDE=512` (`0x200`), `INTRO=1024` (`0x400`), `OUTRO=2048` (`0x800`), `ABSOLUTE=4096` (`0x1000`)

### Datatypes & Metadata Flags (16-Bit)

- **`Grouping`**: `NONE=0` (`0x0`), `SINGLE=1` (`0x1`), `MULTIPLE=2` (`0x2`), `SOLO=4` (`0x4`), `DUO=8` (`0x8`), `SELECT=16` (`0x10`), `CHAIN=32` (`0x20`), `AT_START=64` (`0x40`), `AT_END=128` (`0x80`)
- **`Store`**: `NONE=0` (`0x0`), `KEY=1` (`0x1`), `VALUE=2` (`0x2`), `FIELD=4` (`0x4`), `RESULT=8` (`0x8`), `SELECT=16` (`0x10`), `STRUCTURE=32` (`0x20`)
- **`Type`**: `NONE=0` (`0x0`), `ALPHA=1` (`0x1`), `NUMERIC=2` (`0x2`), `SINGLE=4` (`0x4`), `MULTIPLE=8` (`0x8`), `LIST=16` (`0x10`), `DICT=32` (`0x20`), `OBJECT=64` (`0x40`), `COLLECTION=128` (`0x80`)
- **`Integrity`**: `NONE=0` (`0x0`), `EXACT=1` (`0x1`), `VERIFY=2` (`0x2`), `AUDIT=4` (`0x4`), `HASHED=8` (`0x8`), `TSTAMPED=16` (`0x10`), `NOTARIZED=32` (`0x20`), `PUBLISHED=64` (`0x40`)
- **`Crypto`**: `NONE=0` (`0x0`), `WITH=1` (`0x1`), `TIMSTAMP=2` (`0x2`), `LOCATION=4` (`0x4`), `IDENTITY=8` (`0x8`), `WITNESS=16` (`0x10`), `SIGNED=32` (`0x20`), `PRIVATE=64` (`0x40`), `WITHOUT=128` (`0x80`), `EXTRACT=256` (`0x100`), `INJECT=512` (`0x200`)
- **`Amount`**: `NONE=0` (`0x0`), `A1=1` (`0x1`), `A2=2` (`0x2`), `A4=4` (`0x4`), `A8=8` (`0x8`), `A16=16` (`0x10`), `A32=32` (`0x20`), `A64=64` (`0x40`), `A128=128` (`0x80`)
- **`Quantify`**: `NONE=0` (`0x0`), `Q1=1` (`0x1`), `Q2=2` (`0x2`), `Q3=4` (`0x4`), `Q5=8` (`0x8`), `Q10=16` (`0x10`), `Q100=32` (`0x20`), `Q1000=64` (`0x40`), `Q10000=128` (`0x80`)
- **`Datasize`**: `NONE=0` (`0x0`), `BOOL=1` (`0x1`), `NIBBLE=2` (`0x2`), `BYTE=4` (`0x4`), `WORD=8` (`0x8`), `DOUBLE=16` (`0x10`), `DYNAMIC=32` (`0x20`), `ARRAY=64` (`0x40`)

### Networking & Telemetry Flags (32-Bit)

- **`Boundary`**: `NONE=0` (`0x0`), `SRC=1` (`0x1`), `DST=2` (`0x2`), `SOURCE=4` (`0x4`), `TARGET=8` (`0x8`), `ORIGIN=16` (`0x10`)
- **`SourceTargetNet`**: `NONE=0` (`0x0`), `IP=1` (`0x1`), `RANGE=2` (`0x2`), `ASN=4` (`0x4`), `ORG=8` (`0x8`), `MEDIUM=16` (`0x10`)

### Modular Reality-Verification Addons (`modular_addons`)

| Addon Key | ID | Name | Bound Registers | Required Lexicon |
| :--- | :--- | :--- | :--- | :--- |
| `0x01_ipv4_cidr_check` | `1` | IPv4 Subnet / CIDR Reality Attestation | `R4`, `R5` | `Operators.IN`, `Compares.EQUAL`, `Shifts.AND`, `SourceTargetNet.IP` |
| `0x02_bgp_asn_boundary` | `2` | BGP Autonomous System Number (ASN) Attestation | `R6`, `R7` | `Operators.IN`, `Operators.EXCLUDES`, `Compares.EQUAL`, `SourceTargetNet.ASN` |
| `0x03_epoch_time_window` | `3` | Temporal Expiration & Lease Window Check | `R8`, `R9` | `Operators.LESSER`, `Operators.BIGGER`, `Times.YOUNGER`, `Times.PASSED`, `Policy.BOUNDS` |
| `0x04_stateless_counter_equilibrium` | `4` | Paired Ascending/Descending Counter Scale | `R10` | `Arithmics.UP`, `Arithmics.DOWN`, `Weights.SCALE`, `Integrity.EXACT` |
| `0x05_privacy_key_xor_attestation` | `5` | 32-Bit User Privacy Key XOR Challenge | `R5`, `R7` | `Shifts.XOR`, `Crypto.PRIVATE`, `Crypto.IDENTITY`, `Integrity.VERIFY` |


---

## 3. Typed Shortcuts, Opcodes & Permissions (`btlc_shortcuts.json`)

### Typed Field & I/O Keys

| Shortcut | Canonical / Target | Group | Details (`inf`) |
| :--- | :--- | :--- | :--- |
| `var` | `variable` | `data` | Single variable or register binding |
| `lst` | `list` | `data` | Ordered list of values or steps |
| `int` | `integer` | `data` | Signed or unsigned integer value |
| `val` | `value` | `data` | Unsigned decimal scalar value |
| `hex` | `hex` | `data` | Hexadecimal literal value |
| `bin` | `binary` | `data` | Binary literal or raw bitstream (e.g. 0b1010) |
| `msk` | `mask` | `data` | Power-of-2 bitmask or flag expression |
| `str` | `string` | `data` | UTF-8 or ASCII string |
| `rnd` | `random` | `data` | Entropy / random 32-bit value or nonce |
| `lim` | `limit` | `data` | Upper/lower boundary ceiling or rate limit |
| `byt` | `byte` | `struct` | 8-bit byte slice (0x00..0xFF) |
| `reg` | `register` | `struct` | Dynamic register index (R0..Rn) |
| `bnk` | `bank` | `struct` | Register bank allocation or slice group |
| `buf` | `buffer` | `struct` | Packed byte/register buffer |
| `src` | `source` | `addr` | Source operand, register, or origin |
| `dst` | `destination` | `addr` | Destination register or target slot |
| `tgt` | `target` | `addr` | Target endpoint, pipeline, or destination |
| `ip` | `ip` | `net` | Single IPv4 or IPv6 host address |
| `ip4` | `ipv4` | `net` | Single IPv4 host address |
| `ip6` | `ipv6` | `net` | Single IPv6 host address |
| `net` | `network` | `net` | CIDR network prefix (e.g. 192.168.0.0/24) |
| `asn` | `asn` | `net` | 32-bit Autonomous System Number |
| `ref` | `reference` | `link` | Symbolic reference to a lexicon entry or slot |
| `lnk` | `link` | `link` | Pointer or link to another pipeline, profile, or URI |
| `inp` | `input` | `io` | Incoming context parameter or payload field |
| `out` | `output` | `io` | Outgoing register result or emitted field |
| `key` | `key_input` | `io` | Interactive keystroke, button press, or secret key input |
| `con` | `console` | `io` | Console / terminal I/O stream |
| `grp` | `group` | `meta` | Logical grouping label |
| `inf` | `info` | `meta` | Human-readable information string |

### Structural Section Aliases

| Shortcut | Canonical / Target | Group | Details (`inf`) |
| :--- | :--- | :--- | :--- |
| `met` | `meta` | `structure` | Metadata header section |
| `cor` | `core` | `structure` | Core engine or primitive specification |
| `lex` | `lexicon` | `structure` | Lexicon class and bitmask dictionary |
| `tpe` | `templates` | `structure` | Program profile templates collection |
| `chn` | `chain` | `structure` | Execution pipeline or step chain |

### Arithmetic & Counter Operations (`math_ops`)

| Shortcut | Canonical / Target | Group | Details (`inf`) |
| :--- | :--- | :--- | :--- |
| `sum` | `Math.ADD` | `math` | Add operands or sum all elements in lst |
| `sub` | `Math.SUB` | `math` | Subtract operands or fold-subtract lst left-to-right |
| `mul` | `Math.MUL` | `math` | Multiply operands or product-reduce all elements in lst |
| `div` | `Math.DIV` | `math` | Integer-divide operands or fold-divide lst left-to-right |
| `mod` | `Math.MOD` | `math` | Modulo remainder (lhs % rhs) |
| `abs` | `Math.ABS` | `sign` | Absolute value |
| `pos` | `Math.POS` | `sign` | Positive value (abs / clear sign bit) |
| `neg` | `Math.NEG` | `sign` | Negative value (two's-complement negate) |
| `amt` | `Math.MUL (`val=2`)` | `math` | Auto-multiply register or counter by 2 |
| `adt` | `Math.DIV (`val=2`)` | `math` | Auto-divide register or counter by 2 |
| `aic` | `Math.INC (`val=1`)` | `math` | Auto-increment register or counter by +1 |
| `adc` | `Math.DEC (`val=1`)` | `math` | Auto-decrement register or counter by -1 |
| `tic` | `Math.INC (`val=10`)` | `math` | Auto-increment register or counter by +10 |
| `tdc` | `Math.DEC (`val=10`)` | `math` | Auto-decrement register or counter by -10 |
| `hic` | `Math.INC (`val=100`)` | `math` | Auto-increment register or counter by +100 |
| `hdc` | `Math.DEC (`val=100`)` | `math` | Auto-decrement register or counter by -100 |

### Memory, Shift, Bitwise & Compare Operations (`alu_ops`)

| Shortcut | Canonical / Target | Group | Details (`inf`) |
| :--- | :--- | :--- | :--- |
| `mov` | `Operators.MOV` | `memory` | Move or copy value into target register/slice |
| `cpy` | `Operators.CPY` | `memory` | Copy value or buffer slice without clearing source |
| `clr` | `Operators.CLR` | `memory` | Clear register, slice, or buffer to zero (0x00000000) |
| `rmv` | `Operators.CLR` | `memory` | Remove value from page, program or ratchet slot |
| `prg` | `Operators.MEM` | `memory` | Program register state into persistent/ratchet slot in advance |
| `pag` | `Operators.MEM` | `memory` | Memorize or latch current register state into Page |
| `mem` | `Operators.MEM` | `memory` | Memorize or latch current register state into persistent/ratchet slot |
| `xtc` | `Operators.MEM` | `memory` | Add an extra counter |
| `shl` | `Shifts.SHL` | `shift` | Bitwise shift left (<<) |
| `shr` | `Shifts.SHR` | `shift` | Logical bitwise shift right (>>>) |
| `rol` | `Shifts.ROL` | `shift` | Bitwise rotate left |
| `ror` | `Shifts.ROR` | `shift` | Bitwise rotate right |
| `and` | `Operators.AND` | `bitwise` | Bitwise AND (&) |
| `or` | `Operators.OR` | `bitwise` | Bitwise OR (|) |
| `xor` | `Operators.XOR` | `bitwise` | Bitwise XOR (^) |
| `not` | `Operators.NOT` | `bitwise` | Bitwise inversion (~) |
| `eq` | `Compares.EQ` | `compare` | Equal (==) |
| `ne` | `Compares.NE` | `compare` | Not equal (!=) |
| `gt` | `Compares.GT` | `compare` | Greater than (>) |
| `ge` | `Compares.GE` | `compare` | Greater than or equal (>=) |
| `lt` | `Compares.LT` | `compare` | Less than (<) |
| `le` | `Compares.LE` | `compare` | Less than or equal (<=) |

### Control, Routing, Verdict & Signal Operations (`flow_ops`)

| Shortcut | Canonical / Target | Group | Details (`inf`) |
| :--- | :--- | :--- | :--- |
| `act` | `State.ACTION` | `control` | Execute target action or state transition |
| `bgn` | `State.BEGIN` | `control` | Begin execution block, frame, or loop |
| `pau` | `State.HOLD` | `control` | Pause execution temporarily (alias: pae) |
| `pae` | `State.HOLD` | `control` | Alias for pau (pause execution) |
| `cue` | `State.CONTINUE` | `control` | Continue or resume execution (alias: coe) |
| `coe` | `State.CONTINUE` | `control` | Alias for cue (continue execution) |
| `stp` | `State.STOP` | `control` | Halt execution cleanly at current state |
| `chn` | `State.CHAIN` | `control` | Chain into next pipeline or stage |
| `cnc` | `State.CANCEL` | `control` | Cancel pipeline, stage or runtime |
| `rew` | `State.BACK` | `routing` | Step cursor back or back packet/token |
| `fwd` | `State.FORWARD` | `routing` | Step cursor forward or forward packet/token |
| `bck` | `State.BACK` | `routing` | Step cursor backward or revert to prior stage |
| `acc` | `State.FREE` | `verdict` | Accept and grant access (State.FREE / ACA_ALLOW) |
| `dny` | `State.BLOCK` | `verdict` | Deny access silently (ACA_BLOCK) |
| `rej` | `State.REJECT` | `verdict` | Reject explicitly with refusal signal (ACA_REJECT) |
| `drp` | `State.DROP` | `verdict` | Drop packet or frame immediately without response |
| `wrn` | `State.WARNING` | `signal` | Emit non-fatal drift or threshold warning (ORANGE) |
| `err` | `State.ERROR` | `signal` | Emit recoverable execution or validation error |
| `fat` | `State.ABORT` | `signal` | Emit unrecoverable fatal fault and abort immediately |
| `prn` | `Evaluation.PRINT` | `io` | Emit formatted register/buffer output to display or trace |
| `dsp` | `Evaluation.DISPLAY` | `io` | Render visual output, color state, or UI stage frame |
| `cri` | `State.POET` | `easter` | Bitlife Crisis mode: shows a haiku or poem! |
| `exz` | `State.EXISTENZ` | `easter` | Bitlife Crisis prepares a 32-bit structure with Existenz |

### Storage & Mutation Permissions (`storage_perms`)

| Shortcut | Canonical / Target | Group | Details (`inf`) |
| :--- | :--- | :--- | :--- |
| `imm` | `IMMUTABLE (`0x01`)` | `policy` | Immutable constant; cannot be altered once loaded |
| `ro` | `READ_ONLY (`0x02`)` | `policy` | Read-only access permitted |
| `rw` | `READ_WRITE (`0x04`)` | `policy` | Read and write access permitted |
| `wrm` | `WORM (`0x08`)` | `policy` | Write-once, read-many (append/seal after first write) |
| `upd` | `UPDATE (`0x10`)` | `mutate` | In-place value update permitted |
| `chg` | `CHANGE (`0x20`)` | `mutate` | State or type transition permitted |
| `ren` | `RENAME (`0x40`)` | `mutate` | Alias or key rename permitted |
| `del` | `DELETE (`0x80`)` | `mutate` | Deletion or zero-wipe permitted |

### User-Definable Custom Slots (`BC0`–`BC9`)

| Shortcut | Canonical / Target | Group | Details (`inf`) |
| :--- | :--- | :--- | :--- |
| `BC0` | `slot 0` | `user_defined` | Bitlife Custom field 0 (user-definable per program) |
| `BC1` | `slot 1` | `user_defined` | Bitlife Custom field 1 (user-definable per program) |
| `BC2` | `slot 2` | `user_defined` | Bitlife Custom field 2 (user-definable per program) |
| `BC3` | `slot 3` | `user_defined` | Bitlife Custom field 3 (user-definable per program) |
| `BC4` | `slot 4` | `user_defined` | Bitlife Custom field 4 (user-definable per program) |
| `BC5` | `slot 5` | `user_defined` | Bitlife Custom field 5 (user-definable per program) |
| `BC6` | `slot 6` | `user_defined` | Bitlife Custom field 6 (user-definable per program) |
| `BC7` | `slot 7` | `user_defined` | Bitlife Custom field 7 (user-definable per program) |
| `BC8` | `slot 8` | `user_defined` | Bitlife Custom field 8 (user-definable per program) |
| `BC9` | `slot 9` | `user_defined` | Bitlife Custom field 9 (user-definable per program) |

---

## 4. Single-Cycle Instruction Fusion (`btlc_optimizer.json`)

### `twins` (26 macros)

| Macro | Pattern | Expression | Description |
| :--- | :--- | :--- | :--- |
| `SHR_AND` | `shr -> and` | `(src >> sh) & msk` | Extract arbitrary bitfield or sub-slice (NIBBLE/BYTE/WORD) in one barrel-shift cycle |
| `SHL_OR` | `shl -> or` | `dst |= (val << sh)` | Shift and merge bits into target register without clearing existing flags |
| `SHL_AND` | `shl -> and` | `(src << sh) & msk` | Left-shift and mask overflow bits cleanly to target width |
| `AND_OR` | `and -> or` | `(dst & ~msk) | val` | Atomic masked bitfield replace (clear target bits and insert new bits) |
| `AND_NOT` | `and -> not` | `dst & ~msk` | Bitwise clear (BIC): clear specific mask bits in one instruction |
| `XOR_ROL` | `xor -> rol` | `rol(dst ^ src, sh)` | ARX half-round: XOR mix followed by circular left rotation |
| `XOR_ROR` | `xor -> ror` | `ror(dst ^ src, sh)` | ARX inverse half-round: XOR mix followed by circular right rotation |
| `ADD_ROL` | `sum -> rol` | `rol((dst + src) & 0xFFFFFFFF, sh)` | 32-bit modular addition followed by circular rotation |
| `ADD_XOR` | `sum -> xor` | `((dst + src) & 0xFFFFFFFF) ^ msk` | Modular addition folded into XOR state |
| `AND_EQ` | `and -> eq` | `(src & msk) == val` | Masked flag or CIDR subnet prefix equality check |
| `AND_NE` | `and -> ne` | `(src & msk) != val` | Masked flag mismatch or forbidden-bit detector |
| `XOR_EQ` | `xor -> eq` | `(src ^ val) == 0` | Constant-time equality check (timing-attack resistant) |
| `XOR_NE` | `xor -> ne` | `(src ^ val) != 0` | Constant-time inequality check |
| `AIC_LT` | `aic -> lt` | `(++dst) < lim` | Increment counter by +1 and verify below ceiling limit |
| `AIC_LE` | `aic -> le` | `(++dst) <= lim` | Increment counter by +1 and verify within inclusive limit |
| `ADC_GT` | `adc -> gt` | `(--dst) > 0` | Decrement countdown counter by -1 and check remaining steps |
| `ADC_EQ` | `adc -> eq` | `(--dst) == 0` | Decrement countdown counter and trigger on zero expiry |
| `AIC_MOD` | `aic -> mod` | `(dst + 1) & (lim - 1)` | Power-of-2 ring counter increment with branchless wrap-around |
| `SUM_EQ` | `sum -> eq` | `(src + dst) == lim` | Stateless counter equilibrium check (counter_up + counter_down == Scale - 1) |
| `AMT_ADD` | `amt -> sum` | `(dst << 1) + src` | Shift-and-add (LEA idiom): double accumulator and add offset |
| `CPY_CLR` | `cpy -> clr` | `dst = src; src = 0` | Atomic destructive move: transfer register value and zero-wipe source |
| `MOV_MEM` | `mov -> mem` | `dst = src; latch(dst)` | Load register and immediately commit to persistent ratchet slot |
| `CLR_MEM` | `clr -> mem` | `dst = 0; latch(dst)` | Zero-wipe register and seal cleared state in ratchet slot |
| `EQ_ACC` | `eq -> acc` | `if (src == val) State.FREE` | Compare equality and immediately resolve GREEN_ALL_CLEAR |
| `NE_CRI` | `ne -> cri` | `if (src != val) State.DEFLECT` | Compare mismatch and silently deflect into honey-snare |
| `GT_DRP` | `gt -> drp` | `if (src > lim) State.DROP` | Threshold ceiling check with immediate silent packet drop |

### `triplets` (19 macros)

| Macro | Pattern | Expression | Description |
| :--- | :--- | :--- | :--- |
| `SHR_AND_EQ` | `shr -> and -> eq` | `((src >> sh) & msk) == val` | Extract sub-slice (NIBBLE/BYTE/WORD) and test equality in a single dispatch |
| `SHR_AND_NE` | `shr -> and -> ne` | `((src >> sh) & msk) != val` | Extract sub-slice and detect mismatch in one cycle |
| `SHR_AND_OR` | `shr -> and -> or` | `dst |= ((src >> sh) & msk)` | Extract bitfield from source and merge directly into destination register |
| `AND_SHL_OR` | `and -> shl -> or` | `dst |= ((src & msk) << sh)` | Mask incoming value, shift to target lane and pack into destination register |
| `AND_EQ_ACC` | `and -> eq -> acc` | `if ((src & msk) == val) State.FREE` | One-atom CIDR/flag gate: verify masked match and immediately grant GREEN_ALL_CLEAR |
| `AND_NE_CRI` | `and -> ne -> cri` | `if ((src & msk) != val) State.DEFLECT` | One-atom zero-trust trap: trip honey-snare deflection on any masked bit mismatch |
| `AND_NE_DRP` | `and -> ne -> drp` | `if ((src & msk) != val) State.DROP` | One-atom eBPF/XDP packet filter: drop non-matching CIDR or protocol flag immediately |
| `AND_EQ_DNY` | `and -> eq -> dny` | `if ((src & msk) == val) State.BLOCK` | Blocklist / threat-tag match (`ACC_ATK_*`) with immediate silent block |
| `XOR_EQ_ACC` | `xor -> eq -> acc` | `if ((src ^ val) == 0) State.FREE` | Constant-time token/MAC match resolving directly to GREEN_ALL_CLEAR |
| `XOR_NE_CRI` | `xor -> ne -> cri` | `if ((src ^ val) != 0) State.DEFLECT` | Constant-time MAC/nonce mismatch deflecting silently into honey-snare |
| `XOR_ROL_XOR` | `xor -> rol -> xor` | `dst = rol(dst ^ a, sh) ^ b` | Full ARX diffusion step: XOR-inject, rotate left and fold round key |
| `ADD_XOR_ROL` | `sum -> xor -> rol` | `dst = rol(((dst + a) & 0xFFFFFFFF) ^ b, sh)` | ChaCha/SipHash ARX quarter-step: modular add, XOR fold and rotate |
| `AIC_MOD_MEM` | `aic -> mod -> mem` | `dst = (dst + 1) & (lim - 1); latch(dst)` | Advance PolyPerpetual power-of-2 ring counter and persist ratcheted state |
| `AIC_LT_MEM` | `aic -> lt -> mem` | `if ((++dst) < lim) latch(dst)` | Increment bounded session/step counter, verify ceiling and commit state |
| `AIC_GT_WRN` | `aic -> gt -> wrn` | `if ((++dst) > lim) State.WARNING` | Increment drift/retry counter and emit ORANGE_DRIFT_WARN when threshold exceeded |
| `ADC_EQ_STP` | `adc -> eq -> stp` | `if ((--dst) == 0) State.STOP` | Decrement remaining TTL/step budget and halt cleanly when budget reaches zero |
| `SUM_NE_CRI` | `sum -> ne -> cri` | `if ((src + dst) != lim) State.DEFLECT` | Stateless counter equilibrium guard: deflect if counter_up + counter_down != Scale - 1 |
| `CPY_CLR_MEM` | `cpy -> clr -> mem` | `dst = src; src = 0; latch(dst)` | Ephemeral secret handoff: move value, wipe source register and seal destination |
| `MOV_DSP_AIC` | `mov -> dsp -> aic` | `dst = val; display(dst); ++step` | Assistive card / stage frame step: load frame, render UI state and advance cursor |

### `quadra` (13 macros)

| Macro | Pattern | Expression | Description |
| :--- | :--- | :--- | :--- |
| `SHR_AND_EQ_ACC` | `shr -> and -> eq -> acc` | `if (((src >> sh) & msk) == val) State.FREE` | Extract sub-slice (NIBBLE/BYTE/WORD), match exact value and resolve GREEN_ALL_CLEAR in one atom |
| `SHR_AND_NE_CRI` | `shr -> and -> ne -> cri` | `if (((src >> sh) & msk) != val) State.DEFLECT` | Extract sub-slice and silently deflect into honey-snare on any bit mismatch |
| `SHR_AND_NE_DRP` | `shr -> and -> ne -> drp` | `if (((src >> sh) & msk) != val) State.DROP` | Extract packet header slice (TTL/protocol/ASN tag) and drop immediately on mismatch |
| `SHR_AND_SHL_OR` | `shr -> and -> shl -> or` | `dst |= (((src >> sh_in) & msk) << sh_out)` | Bitfield lane transplant: extract slice from src and insert into different bit lane of dst |
| `AND_NOT_OR_MEM` | `and -> not -> or -> mem` | `dst = (dst & ~msk) | val; latch(dst)` | Atomic masked flag update and immediate commit to persistent ratchet slot |
| `XOR_EQ_AIC_MEM` | `xor -> eq -> aic -> mem` | `if ((src ^ val) == 0) { ++cnt; latch(cnt); }` | Constant-time token verification fused with PolyPerpetual ratchet advance and commit |
| `XOR_NE_AIC_WRN` | `xor -> ne -> aic -> wrn` | `if ((src ^ val) != 0) { ++drift; State.WARNING; }` | Constant-time mismatch detector that increments drift counter and emits ORANGE_DRIFT_WARN |
| `SUM_XOR_ROL_XOR` | `sum -> xor -> rol -> xor` | `dst = rol((dst + a) & 0xFFFFFFFF, sh) ^ b` | Complete ARX cryptographic round (modular add, key XOR, barrel rotate, feedback XOR) |
| `AND_EQ_AIC_ACC` | `and -> eq -> aic -> acc` | `if ((src & msk) == val) { ++cnt; State.FREE; }` | CIDR/IntFlag policy match fused with pass-counter increment and GREEN_ALL_CLEAR grant |
| `AND_NE_AIC_CRI` | `and -> ne -> aic -> cri` | `if ((src & msk) != val) { ++snare_hits; State.DEFLECT; }` | Zero-trust perimeter trap: log snare hit counter and deflect into honey-snare in one cycle |
| `SUM_EQ_AIC_MEM` | `sum -> eq -> aic -> mem` | `if ((up + down) == lim) { ++up; latch(up); }` | Verify stateless counter equilibrium (up + down == Scale - 1), advance ratchet and seal |
| `CPY_CLR_XOR_MEM` | `cpy -> clr -> xor -> mem` | `dst ^= src; src = 0; latch(dst)` | Zero-residue entropy fold: XOR ephemeral secret into accumulator, wipe source and latch |
| `KEY_EQ_MOV_DSP` | `key -> eq -> mov -> dsp` | `if (key == expected) { dst = frame; display(dst); }` | Interactive button/card trigger: validate key input, load next stage frame and render UI |

### `cinqo` (7 macros)

| Macro | Pattern | Expression | Description |
| :--- | :--- | :--- | :--- |
| `SUM_EQ_AIC_MEM_ACC` | `sum -> eq -> aic -> mem -> acc` | `if ((up + down) == lim) { ++up; latch(up); State.FREE; }` | Complete stateless equilibrium handshake: verify (up + down == Scale - 1), advance counter, commit ratchet and grant GREEN_ALL_CLEAR |
| `SHR_AND_EQ_AIC_ACC` | `shr -> and -> eq -> aic -> acc` | `if (((src >> sh) & msk) == val) { ++cnt; State.FREE; }` | Extract sub-slice (NIBBLE/BYTE/WORD), match policy value, increment pass counter and resolve GREEN_ALL_CLEAR |
| `SHR_AND_NE_AIC_CRI` | `shr -> and -> ne -> aic -> cri` | `if (((src >> sh) & msk) != val) { ++snare; State.DEFLECT; }` | Extract sub-slice, detect tampering, increment snare counter and silently deflect into honey-snare |
| `XOR_EQ_AIC_MEM_ACC` | `xor -> eq -> aic -> mem -> acc` | `if ((src ^ val) == 0) { ++cnt; latch(cnt); State.FREE; }` | Full constant-time token verification: match MAC/nonce, ratchet PolyPerpetual counter, latch state and grant access |
| `AND_NE_AIC_WRN_MEM` | `and -> ne -> aic -> wrn -> mem` | `if ((src & msk) != val) { ++drift; latch(drift); State.WARNING; }` | Non-fatal drift detector: increment drift counter, persist warning state and emit ORANGE_DRIFT_WARN |
| `KEY_EQ_AIC_MOV_DSP` | `key -> eq -> aic -> mov -> dsp` | `if (key == expected) { ++step; dst = frame; display(dst); }` | Complete assistive-card / UI cycle: validate key press, advance step counter, load next frame and render display |
| `CPY_CLR_XOR_ROL_MEM` | `cpy -> clr -> xor -> rol -> mem` | `dst = rol(dst ^ src, sh); src = 0; latch(dst)` | Zero-residue ARX key-schedule step: fold ephemeral secret, rotate state, wipe source and latch |

---

## 5. Network Security & Traffic Flags (`btlc_traffic.json`)

### `traffic_action`

| Flag | Bit | Mask | Group | Description |
| :--- | :--- | :--- | :--- | :--- |
| `ACA_NONE` | `-1` | `0x00000000` | `deny` | - |
| `ACA_BLOCK` | `0` | `0x00000001` | `deny` | - |
| `ACA_REJECT` | `1` | `0x00000002` | `deny` | - |
| `ACA_DEFLECT` | `2` | `0x00000004` | `monitor` | - |
| `ACA_HONEYPOT` | `3` | `0x00000008` | `monitor` | - |
| `ACA_BLACKLIST` | `4` | `0x00000010` | `list` | - |
| `ACA_SPAMLIST` | `5` | `0x00000020` | `list` | - |
| `ACA_MINIMAL` | `11` | `0x00000800` | `limit` | - |
| `ACA_LIMIT` | `12` | `0x00001000` | `limit` | - |
| `ACA_GREYLIST` | `13` | `0x00002000` | `limit` | - |
| `ACA_ALLOW` | `15` | `0x00008000` | `accept` | - |
| `ACA_FORWARD` | `16` | `0x00010000` | `accept` | - |
| `ACA_RETURN` | `17` | `0x00020000` | `accept` | - |
| `ACA_WHITELIST` | `18` | `0x00040000` | `accept` | - |

### `traffic_trust`

| Flag | Bit | Mask | Group | Description |
| :--- | :--- | :--- | :--- | :--- |
| `TRUST_NONE` | `-1` | `0x00000000` | `-` | - |
| `TRUST_ZERO` | `0` | `0x00000001` | `-` | - |
| `TRUST_LIMITED` | `1` | `0x00000002` | `-` | - |
| `TRUST_GUEST` | `2` | `0x00000004` | `-` | - |
| `TRUST_OUTSIDER` | `3` | `0x00000008` | `-` | - |
| `TRUST_INSIDER` | `4` | `0x00000010` | `-` | - |
| `TRUST_KNOWN` | `5` | `0x00000020` | `-` | - |
| `TRUST_COLLEGA` | `6` | `0x00000040` | `-` | - |
| `TRUST_FRIEND` | `7` | `0x00000080` | `-` | - |
| `TRUST_FAMILY` | `8` | `0x00000100` | `-` | - |
| `TRUST_STAFF` | `9` | `0x00000200` | `-` | - |
| `TRUST_ADMIN` | `10` | `0x00000400` | `-` | - |

### `traffic_extra`

| Flag | Bit | Mask | Group | Description |
| :--- | :--- | :--- | :--- | :--- |
| `ACE_NONE` | `-1` | `0x00000000` | `-` | No special rule |
| `ACE_LOG` | `0` | `0x00000001` | `-` | Extra Logging To Logfile |
| `ACE_SYSLOG` | `1` | `0x00000002` | `-` | Extra Logging To Syslog |
| `ACE_WEBHOOK` | `2` | `0x00000004` | `-` | Notification Through Webhook |
| `ACE_NOTIFY` | `3` | `0x00000008` | `-` | Notification Through Message |
| `ACE_MONITOR` | `4` | `0x00000010` | `-` | Extra Monitoring |
| `ACE_LIMIT` | `5` | `0x00000020` | `-` | Limit Host |
| `ACE_STORE_RW` | `7` | `0x00000080` | `-` | Read/Write Media |
| `ACE_STORE_WORM` | `8` | `0x00000100` | `-` | Write/Once Read/Many Media |
| `ACE_TEMPORARY` | `11` | `0x00000800` | `-` | Temporary Time |
| `ACE_EXPIRE` | `12` | `0x00001000` | `-` | Expires |
| `ACE_PERMANENT` | `13` | `0x00002000` | `-` | Permanent Entry |
| `ACE_LOCAL` | `15` | `0x00008000` | `-` | Local Traffic |
| `ACE_REMOTE` | `16` | `0x00010000` | `-` | Remote Traffic |
| `ACE_INTRANET` | `17` | `0x00020000` | `-` | Intranet Traffic |
| `ACE_INTERNET` | `18` | `0x00040000` | `-` | Internet Traffic |

### `traffic_type`

| Flag | Bit | Mask | Group | Description |
| :--- | :--- | :--- | :--- | :--- |
| `ACT_NONE` | `-1` | `0x00000000` | `-` | Not stored |
| `ACT_PING` | `0` | `0x00000001` | `-` | ICMP Proto |
| `ACT_IPV4` | `1` | `0x00000002` | `-` | IP v4 |
| `ACT_IPV6` | `2` | `0x00000004` | `-` | IP v6 |
| `ACT_WAN1` | `3` | `0x00000008` | `-` | WAN1 |
| `ACT_WAN2` | `4` | `0x00000010` | `-` | WAN2 |
| `ACT_HONEY` | `5` | `0x00000020` | `-` | Honeypot |
| `ACT_LANDING` | `6` | `0x00000040` | `-` | Landing Page |
| `ACT_DASH` | `7` | `0x00000080` | `-` | Dashboard |
| `ACT_IDP` | `8` | `0x00000100` | `-` | IDP |
| `ACT_NGINX` | `9` | `0x00000200` | `-` | NGINX |
| `ACT_STORAGE` | `10` | `0x00000400` | `-` | STORAGE |
| `ACT_BORDER` | `11` | `0x00000800` | `-` | Border Router |
| `ACT_PUBLIC` | `12` | `0x00001000` | `-` | Public Access |
| `ACT_PRIVATE` | `13` | `0x00002000` | `-` | Private Access |
| `ACT_ALL` | `15` | `0x00008000` | `-` | All |

### `traffic_tags`

| Flag | Bit | Mask | Group | Description |
| :--- | :--- | :--- | :--- | :--- |
| `ACC_NONE` | `-1` | `0x00000000` | `zero-trust` | - |
| `ACC_NEW` | `0` | `0x00000001` | `zero-trust` | - |
| `ACC_UNKNOWN` | `1` | `0x00000002` | `zero-trust` | - |
| `ACC_ACTOR` | `2` | `0x00000004` | `zero-trust` | - |
| `ACC_TELEMETRY` | `3` | `0x00000008` | `vector` | - |
| `ACC_BGP` | `4` | `0x00000010` | `vector` | - |
| `ACC_RISK` | `5` | `0x00000020` | `vector` | - |
| `ACC_MULTI` | `6` | `0x00000040` | `vector` | - |
| `ACC_INT_AUTO` | `8` | `0x00000100` | `intent` | - |
| `ACC_INT_HUMAN` | `9` | `0x00000200` | `intent` | - |
| `ACC_INT_SCRIPTED` | `10` | `0x00000400` | `intent` | - |
| `ACC_INT_SCAN` | `11` | `0x00000800` | `intent` | - |
| `ACC_INT_AUTOMATED` | `12` | `0x00001000` | `intent` | - |
| `ACC_INT_MALWARE` | `13` | `0x00002000` | `risk` | - |
| `ACC_INT_0DAY` | `14` | `0x00004000` | `risk` | - |
| `ACC_INT_HARVEST` | `15` | `0x00008000` | `risk` | - |
| `ACC_ATK_LOCAL` | `16` | `0x00010000` | `target` | - |
| `ACC_ATK_GLOBAL` | `17` | `0x00020000` | `target` | - |
| `ACC_IS_RANDOM` | `18` | `0x00040000` | `target` | - |
| `ACC_IS_PERSONAL` | `19` | `0x00080000` | `target` | - |
| `ACC_IS_STALKER` | `20` | `0x00100000` | `target` | - |
| `ACC_IS_SPECIFIC` | `21` | `0x00200000` | `target` | - |
| `ACC_LIST_CIARMY` | `22` | `0x00400000` | `listed` | - |
| `ACC_LIST_CINS` | `23` | `0x00800000` | `listed` | - |

---

## 6. Perpetual Motion & PolyAmoric Engine (`btlc_perpetual.json`)

- **`PerpetualMode`** (8b): `NONE=0` (`0x0`), `SINGLE_USE_BURN=1` (`0x1`), `RATCHET_FORWARD=2` (`0x2`), `MIRROR_EQUILIBRIUM=4` (`0x4`), `ROLLING_SALT_XOR=8` (`0x8`), `EPOCH_WINDOW_1M=16` (`0x10`), `SELF_HEAL_LAG_T1=32` (`0x20`), `LOCAL_VAULT_PERSIST=64` (`0x40`), `DYNAMIC_ENDPOINT_MORPH=128` (`0x80`)
- **`PolyAmoricState`** (8b): `NONE=0` (`0x0`), `GREEN_ALL_CLEAR=1` (`0x1`), `ORANGE_DRIFT_WARN=2` (`0x2`), `RED_LOCK_BREACH=4` (`0x4`), `HONEY_SNARE_DEFLECT=8` (`0x8`), `COOLDOWN_15S_ACTIVE=16` (`0x10`), `SOFT_RESET_PENDING=32` (`0x20`), `BRICKED_ZEROED=64` (`0x40`)
- **`EndpointMotionFlag`** (16b): `NONE=0` (`0x0`), `ADVERTISE_CHALLENGE=1` (`0x1`), `RANDOM_FACTOR_ORDER=2` (`0x2`), `ANY_ONE_FACTOR_SUFFICES=4` (`0x4`), `ALL_FACTORS_REQUIRED=8` (`0x8`), `UNFOLD_ON_TOUCH=16` (`0x10`), `EMIT_NEXT_LOCAL_TOKEN=32` (`0x20`), `EMIT_REDACTED_PAYLOAD=64` (`0x40`), `TRIGGER_OUTBOUND_HOOK=128` (`0x80`), `BIND_CLIENT_CONTEXT=256` (`0x100`), `ROTATE_ENDPOINT_URI=512` (`0x200`)

---

## 7. PolyCrisis Handshake Protocol (`btlc_polycrisis.json`)

- **`PolySizeFlag`** (8b): `NONE=0` (`0x0`), `SYSTEM_BINDING=1` (`0x1`), `TOKEN_PREPARATION=2` (`0x2`), `INTERMEDIATE_STEPS=4` (`0x4`), `PROVISION_PAYLOAD=8` (`0x8`), `ACTIVE_USAGE=16` (`0x10`), `DYNAMIC_TRAILER=32` (`0x20`), `ARGORITHM_CANARY=64` (`0x40`), `COMPRESSED_BODY=128` (`0x80`)
- **`PolyFieldFlag`** (32b): `NONE=0` (`0x0`), `NONCE_32=1` (`0x1`), `MONOTONIC_COUNTER=2` (`0x2`), `ISSUED_AT_EPOCH=4` (`0x4`), `EXPIRES_AT_EPOCH=8` (`0x8`), `WINDOW_STEP_64S=16` (`0x10`), `MAX_USES_REMAINING=32` (`0x20`), `ROLLING_SALT_32=64` (`0x40`), `SESSION_EPOCH_HASH=128` (`0x80`), `METHOD_UUID_32=256` (`0x100`), `RULE_CHAIN_REF=512` (`0x200`), `TARGET_OBJECT_ID=1024` (`0x400`), `USER_REF_HASH_32=2048` (`0x800`), `PAYLOAD_LEN_CRC16=4096` (`0x1000`), `RATE_BUCKET_LIMIT=8192` (`0x2000`), `CANARY_VECTOR_32=16384` (`0x4000`), `EXTENSION_WORDS=32768` (`0x8000`)
- **`PolyCrypto`** (16b): `NONE=0` (`0x0`), `HMAC_TAG_128=1` (`0x1`), `AEAD_ENVELOPE=2` (`0x2`), `HKDF_USER_BOUND=4` (`0x4`), `XOR_SECRET_MASK=8` (`0x8`), `ECDH_KEY_EXCHANGE=16` (`0x10`), `CMS_PKCS7_SIGN=32` (`0x20`), `GPG_ARMORED=64` (`0x40`), `ROLLING_SALT=128` (`0x80`)
- **`PolyAlgorithm`** (16b): `NONE=0` (`0x0`), `CRC32=1` (`0x1`), `MODULO_256=2` (`0x2`), `SHA256=4` (`0x4`), `SHA512=8` (`0x8`), `BLAKE2B=16` (`0x10`), `AES_256_GCM=32` (`0x20`), `CHACHA20_POLY1305=64` (`0x40`), `X25519_ED25519=128` (`0x80`)
- **`PolyVerify`** (16b): `NONE=0` (`0x0`), `CRC32_HEADER=1` (`0x1`), `MOD256_INVARIANT=2` (`0x2`), `ASN_REPUTATION=4` (`0x4`), `DEVICE_ATTEST=8` (`0x8`), `SECRET_KNOWLEDGE=16` (`0x10`), `IDENTITY_WEBAUTHN=32` (`0x20`), `REPLAY_COUNTER=64` (`0x40`), `SCRIPT_SELF_HASH=128` (`0x80`), `CANARY_HEARTBEAT=256` (`0x100`)
- **`PolyHandshake`** (16b): `NONE=0` (`0x0`), `STATELESS_SINGLE=1` (`0x1`), `CHALLENGE_64S=2` (`0x2`), `RADIUS_OOB_GATE=4` (`0x4`), `DEVICE_CODE_QR=8` (`0x8`), `WEBAUTHN_ASSERT=16` (`0x10`), `OIDC_PKCE_EXCH=32` (`0x20`), `NGINX_AUTH_REQ=64` (`0x40`), `MUTUAL_TLS_CERT=128` (`0x80`)
- **`PolyUsageFlag`** (16b): `NONE=0` (`0x0`), `ALWAYS_ON_DEMAND=1` (`0x1`), `CONTINUOUS_ATTEST=2` (`0x2`), `AUTO_KEY_ROTATION=4` (`0x4`), `IDLE_TIMEOUT_LOCK=8` (`0x8`), `BANDWIDTH_QUOTA=16` (`0x10`), `USAGE_TELEMETRY=32` (`0x20`), `SELF_HEAL_REBUILD=64` (`0x40`), `REMOTE_KILL_SWITCH=128` (`0x80`)
- **`PolyGlue`** (16b): `NONE=0` (`0x0`), `USER_SESSION_BIND=1` (`0x1`), `OBLIVIOUS_XOR_MASK=2` (`0x2`), `SILENT_HONEY_SNARE=4` (`0x4`), `AUTO_ROLLING_SALT=8` (`0x8`), `NGINX_CACHE_SYNC=16` (`0x10`), `WEBFINGER_HYDRATE=32` (`0x20`), `AUDIT_FORENSIC_LOG=64` (`0x40`), `DUMB_CLIENT_SPLIT=128` (`0x80`)

---

## 8. Input Governance & Secrecy (`btlc_security.json`)

- **`feature_secrecy`**: `ALLOW_NONE` (`0x00000000`), `ALLOW_PUBLIC` (`0x00000001`), `ALLOW_GUEST` (`0x00000002`), `ALLOW_STAFF` (`0x00000004`), `ALLOW_ADMIN` (`0x00000008`), `ALLOW_PRIVATE` (`0x00000010`), `ALLOW_SECRET` (`0x00000020`), `ALLOW_SYSTEM` (`0x00000040`)
- **`feature_special`**: `SPECIAL_NONE` (`0x00000000`), `SPECIAL_VALIDATE` (`0x00000001`), `SPECIAL_VERIFY` (`0x00000002`), `SPECIAL_SANITIZE` (`0x00000004`), `SPECIAL_DYNAMIC` (`0x00000008`), `SPECIAL_CONVERT` (`0x00000010`), `SPECIAL_REQUIRED` (`0x00000020`), `SPECIAL_LOCKED` (`0x00000040`), `SPECIAL_IMMUTE` (`0x00000080`)
- **`feature_storage`**: `STORE_NONE` (`0x00000000`), `STORE_ONCE` (`0x00000001`), `STORE_TEMP` (`0x00000002`), `STORE_PERM` (`0x00000004`), `STORE_HASH` (`0x00000008`), `STORE_CHKSUM` (`0x00000010`), `STORE_ENCRYPT` (`0x00000020`), `STORE_LOCAL` (`0x00000040`), `STORE_COOKIE` (`0x00000080`), `STORE_LOCKED` (`0x00000100`), `STORE_REMOTE` (`0x00000200`), `STORE_STATE` (`0x00000400`)
- **`feature_input`**: `INPUT_NONE` (`0x00000000`), `INPUT_NEW` (`0x00000001`), `INPUT_READ` (`0x00000002`), `INPUT_UPDATE` (`0x00000004`), `INPUT_DELETE` (`0x00000008`), `INPUT_FIELD` (`0x00000010`), `INPUT_MULTIPLE` (`0x00000020`), `INPUT_EMULATE` (`0x00000040`), `INPUT_CURRENT` (`0x00000080`), `INPUT_REALITY` (`0x00000100`), `INPUT_LIST` (`0x00000200`), `INPUT_EMPTY` (`0x00004000`), `INPUT_COMPARE` (`0x00020000`), `INPUT_REFRESH` (`0x00080000`), `INPUT_RELOAD` (`0x00100000`), `INPUT_CHANGE_MAX_0` (`0x00200000`), `INPUT_CHANGE_MAX_1` (`0x00400000`), `INPUT_CHANGE_MAX_2` (`0x00800000`), `SHOW_API` (`0x10000000`), `SHOW_VISUALIZER` (`0x20000000`), `SHOW_META` (`0x40000000`), `SHOW_DEFAULT` (`0x80000000`)

---

## 9. Runtime Protection Modes & Cycle Weights (`btlc_config.json`)

- **`PUBLIC_SANDBOX`** (ring `7`): Community & guest profile execution with pure bitwise/hash operations only.
- **`VERIFIED_BUILDER`** (ring `55`): Approved app builders permitted to bind allowlisted read-only context add-ons.
- **`ADMIN_GOVERNED`** (ring `246`): Full administrative clearance for custom add-ons, chain promotion, and governance.
- **Cycle Weights**: `envelope_unpack=12`, `envelope_pack=14`, `register_hydrate=4`, `step_base=3`, `transform_NONE=1`, `transform_CRC32=8`, `transform_SHA256=32`, `transform_XOR_MASK=2`, `transform_HKDF=48`, `transform_AES_256_GCM=64`, `ratchet_step=10`



---

## Licensing & Commercial Rights

* **Community & Non-Commercial Use (PolyForm Noncommercial License 1.0.0):** Free to use, study, port, self-host and modify for personal, educational, research and non-commercial projects. Any network or SaaS deployment of *modified* code must publicly share its source under Section 13 of the license.
* **Commercial & Enterprise Use by Third Parties:** Any commercial deployment, SaaS offering, proprietary integration or commercial hardware/software product by third parties requires a separate paid **Commercial License** from the copyright holder (`github.gowildchild@xsrv.net`).
* **First-Party Commercial Applications:** The copyright holder expressly reserves all rights to develop, distribute, and monetize commercial applications, services, and derivative works built upon this specification and codebase.
