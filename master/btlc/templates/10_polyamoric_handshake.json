{
  "$schema": "../../btlc_profile.schema.json",
  "file": {
    "repo": "https://github.com/gowildchild/BitlifeCrisis",
    "path": "/tree/main/btlc/templates/",
    "filename": "10_polyamoric_handshake.json",
    "raw": "https://raw.githubusercontent.com/gowildchild/BitlifeCrisis/refs/heads/main/master/btlc/templates/10_polyamoric_handshake.json"
  },
  "meta": {
    "project": "BitlifeCrisis",
    "prefix": "btlc",
    "id": "10_polyamoric_handshake",
    "version": "0.1.0",
    "title": "PoC 10 — PolyAmoric Dynamic Multi-FA Endpoint Handshake",
    "name": "PolyAmoric Dynamic Endpoint & Order-Independent Factor Handshake",
    "description": "Order-independent multi-factor negotiation and kinetic endpoint rotation engine, serves as the portable core for local client-saved tokens (AutoMAutist & VisualMIX).",
    "summary": "Endpoint advertises dynamic multi-factor requirements in arbitrary order; token complies via bitwise subset attestatio, anchored by salted username hash and emits the next local API endpoint token upon success.",
    "author": "Gunther Voet",
    "license": "PolyForm-Noncommercial-1.0.0"
  },
  "integrity": {
    "file": "sha256-of-file",
    "meta": "sha256-of-meta",
    "protocol": "sha256-of-protocol",
    "envelope": "sha256-of-envelope"
  },
  "protocol": {
    "plane": "PLANE_HYBRID",
    "domain": "polyamoric_dynamic_handshake",
    "visual_semantics": {
      "GREEN_ALL_CLEAR": { "color_hex": "#00FFAA", "label": "HANDSHAKE COMPLETE — NEXT LOCAL TOKEN ISSUED", "icon": "arrow-repeat" },
      "ORANGE_DRIFT_WARN": { "color_hex": "#FFA500", "label": "ADVERTISED FACTOR SET INCOMPLETE", "icon": "puzzle-fill" },
      "RED_LOCK_BREACH": { "color_hex": "#FF2A55", "label": "IDENTITY ANCHOR OR REPLAY BREACH", "icon": "shield-slash-fill" }
    }
  },
  "envelope": {
    "prefix": "PC1",
    "magic_hex": "4152",
    "polysize_flags": ["SYSTEM_BINDING", "TOKEN_PREPARATION", "INTERMEDIATE_STEPS", "PROVISION_PAYLOAD", "ACTIVE_USAGE", "DYNAMIC_TRAILER"],
    "zones": {
      "system_words": 2,
      "prep_words": 3,
      "step_count": 4,
      "provision_words": 3,
      "usage_words": 2,
      "extension_words": 1
    },
    "trailer_fields": ["NONCE_32", "MONOTONIC_COUNTER", "EXPIRES_AT_EPOCH", "ROLLING_SALT_32", "METHOD_UUID_32"],
    "crypto": ["AEAD_ENVELOPE", "HKDF_USER_BOUND", "XOR_SECRET_MASK", "ROLLING_SALT"],
    "algorithms": ["AES_256_GCM", "SHA256", "CRC32", "MODULO_256"],
    "verify": ["CRC32_HEADER", "MOD256_INVARIANT", "DEVICE_ATTEST", "SECRET_KNOWLEDGE", "IDENTITY_WEBAUTHN", "REPLAY_COUNTER"],
    "handshake": ["POLYAMORIC_NEGOTIATE", "CHALLENGE_64S"],
    "usage": ["ALWAYS_ON_DEMAND", "AUTO_KEY_ROTATION", "USAGE_TELEMETRY"],
    "glue": ["USER_SESSION_BIND", "SILENT_HONEY_SNARE", "AUTO_ROLLING_SALT", "AUDIT_FORENSIC_LOG"]
  },
  "register_map": {
    "register_count": 16,
    "word_width_bits": 32,
    "slots": [
      { "alias": "VM_OUTCOME", "register": "R0", "datasize": "DOUBLE", "slice_index": 0, "source": "DERIVED_COMPUTE", "pillar": "STATE" },
      { "alias": "FAULT_ACCUM", "register": "R1", "datasize": "DOUBLE", "slice_index": 0, "source": "DERIVED_COMPUTE", "pillar": "STATE" },
      { "alias": "SCRATCH_USER_HASH", "register": "R2", "datasize": "DOUBLE", "slice_index": 0, "source": "DERIVED_COMPUTE", "pillar": "META", "comment": "Computed SHA256_TRUNC32(username || rolling_salt)" },
      { "alias": "SCRATCH_FACTOR_AND", "register": "R3", "datasize": "DOUBLE", "slice_index": 0, "source": "DERIVED_COMPUTE", "pillar": "META", "comment": "Bitwise intersection (LIVE_SUPPLIED_MASK & LIVE_ADVERTISED_MASK)" },
      { "alias": "WIRE_USER_ANCHOR_HASH", "register": "R4", "datasize": "DOUBLE", "slice_index": 0, "source": "WIRE_PAYLOAD", "pillar": "WHAT_YOU_ARE", "comment": "Mandatory salted username anchor digest" },
      { "alias": "WIRE_CAPABILITY_MASK", "register": "R5", "datasize": "DOUBLE", "slice_index": 0, "source": "WIRE_PAYLOAD", "pillar": "WHAT_YOU_HAVE", "comment": "Bitmask of all cryptographic factors supported by this token" },
      { "alias": "WIRE_FACTOR_COMMIT_ROOT", "register": "R6", "datasize": "DOUBLE", "slice_index": 0, "source": "WIRE_PAYLOAD", "pillar": "WHAT_YOU_KNOW", "comment": "Order-invariant XOR/SHA256 root commitment of enrolled factor secrets" },
      { "alias": "WIRE_EXPIRES_EPOCH", "register": "R7", "datasize": "DOUBLE", "slice_index": 0, "source": "WIRE_TRAILER", "pillar": "TEMPORAL", "comment": "Handshake lease expiration epoch" },
      { "alias": "LIVE_USERNAME_RAW", "register": "R8", "datasize": "DOUBLE", "slice_index": 0, "source": "LIVE_CONTEXT", "context_key": "username", "pillar": "WHAT_YOU_ARE" },
      { "alias": "LIVE_ADVERTISED_MASK", "register": "R9", "datasize": "DOUBLE", "slice_index": 0, "source": "LIVE_CONTEXT", "context_key": "advertised_factor_mask", "pillar": "WHAT_YOU_USE", "comment": "Dynamic bitmask of random factors requested by endpoint" },
      { "alias": "LIVE_SUPPLIED_MASK", "register": "R10", "datasize": "DOUBLE", "slice_index": 0, "source": "LIVE_CONTEXT", "context_key": "supplied_factor_mask", "pillar": "WHAT_YOU_HAVE", "comment": "Bitmask of validated factors supplied in arbitrary order" },
      { "alias": "LIVE_FACTOR_PROOF_ROOT", "register": "R11", "datasize": "DOUBLE", "slice_index": 0, "source": "LIVE_CONTEXT", "context_key": "factor_proof_root", "pillar": "WHAT_YOU_KNOW", "comment": "Commutative XOR-folded digest of supplied factor proofs" },
      { "alias": "LIVE_UNIX_EPOCH", "register": "R12", "datasize": "DOUBLE", "slice_index": 0, "source": "LIVE_CONTEXT", "context_key": "unix_epoch", "pillar": "TEMPORAL" },
      { "alias": "HANDSHAKE_COUNTER_UP", "register": "R13", "datasize": "WORD", "slice_index": 1, "bit_offset": 16, "bit_mask": "0xFFFF0000", "source": "WIRE_TRAILER", "pillar": "COUNTER" },
      { "alias": "HANDSHAKE_COUNTER_DOWN", "register": "R13", "datasize": "WORD", "slice_index": 0, "bit_offset": 0, "bit_mask": "0x0000FFFF", "source": "WIRE_TRAILER", "pillar": "COUNTER" },
      { "alias": "ROLLING_SALT", "register": "R14", "datasize": "DOUBLE", "slice_index": 0, "source": "WIRE_TRAILER", "pillar": "WHAT_YOU_KNOW" },
      { "alias": "ENDPOINT_METHOD_UUID", "register": "R15", "datasize": "DOUBLE", "slice_index": 0, "source": "WIRE_TRAILER", "pillar": "META" }
    ]
  },
  "endpoint_contract": {
    "generates_dynamic_endpoint": true,
    "route_template": "/api/btlc/v1/{id}/{epoch_window}/{next_salt_hex}/handoff",
    "http_methods": ["POST"],
    "motion_flags": ["POLYAMORIC_NEGOTIATE", "EMIT_NEXT_LOCAL_TOKEN", "BIND_CLIENT_CONTEXT", "ROTATE_ENDPOINT_URI"],
    "client_storage_directive": {
      "persist_next_token": true,
      "storage_key": "btlc_poc10_polyamoric_local_token",
      "offline_capable": true
    }
  },
  "execution_pipelines": [
    {
      "pipeline_id": "pipe_mandatory_username_anchor",
      "description": "Enforce mandatory identity anchor: compute SHA256_TRUNC32(username || rolling_salt) and match WIRE_USER_ANCHOR_HASH.",
      "group_mode": "CHAIN_ALL",
      "steps": [
        {
          "step_id": "step_hash_username_anchor",
          "lexicon": { "Integrity": "HASHED", "Crypto": "IDENTITY" },
          "transform": "SHA256_TRUNC32",
          "target_alias": "SCRATCH_USER_HASH",
          "operand_alias": "LIVE_USERNAME_RAW",
          "salt_alias": "ROLLING_SALT",
          "atom_encoding": { "b0_op_comp": 0, "b1_shift_arith": 16, "b2_eval_valid": 1, "b3_reg_slice": 32, "u32_imm_ref": "ROLLING_SALT" }
        },
        {
          "step_id": "step_cmp_username_anchor",
          "lexicon": { "Operators": "IN", "Compares": "EQUAL", "Validate": "CMP" },
          "transform": "NONE",
          "target_alias": "SCRATCH_USER_HASH",
          "operand_alias": "WIRE_USER_ANCHOR_HASH",
          "atom_encoding": { "b0_op_comp": 17, "b1_shift_arith": 0, "b2_eval_valid": 4, "b3_reg_slice": 32, "u32_imm_ref": "WIRE_USER_ANCHOR_HASH" }
        }
      ],
      "on_pass_action": "Grants.ACCEPT",
      "on_fail_branch": "BRANCH_IDENTITY_ANCHOR_FAIL"
    },
    {
      "pipeline_id": "pipe_order_independent_factor_compliance",
      "description": "Verify supplied factors satisfy all dynamically advertised endpoint requirements regardless of arrival order ((LIVE_SUPPLIED_MASK & LIVE_ADVERTISED_MASK) == LIVE_ADVERTISED_MASK).",
      "group_mode": "CHAIN_ALL",
      "steps": [
        {
          "step_id": "step_intersect_advertised_factors",
          "lexicon": { "Shifts": "AND", "Operators": "INCLUDES" },
          "transform": "CIDR_AND",
          "target_alias": "SCRATCH_FACTOR_AND",
          "operand_alias": "LIVE_SUPPLIED_MASK",
          "salt_alias": "LIVE_ADVERTISED_MASK",
          "atom_encoding": { "b0_op_comp": 64, "b1_shift_arith": 2, "b2_eval_valid": 0, "b3_reg_slice": 48, "u32_imm_ref": "LIVE_ADVERTISED_MASK" }
        },
        {
          "step_id": "step_cmp_all_advertised_satisfied",
          "lexicon": { "Operators": "IN", "Compares": "EQUAL", "Integrity": "EXACT" },
          "transform": "NONE",
          "target_alias": "SCRATCH_FACTOR_AND",
          "operand_alias": "LIVE_ADVERTISED_MASK",
          "atom_encoding": { "b0_op_comp": 17, "b1_shift_arith": 0, "b2_eval_valid": 4, "b3_reg_slice": 48, "u32_imm_ref": "LIVE_ADVERTISED_MASK" }
        }
      ],
      "on_pass_action": "Grants.ACCEPT",
      "on_fail_branch": "BRANCH_FACTOR_NEGOTIATION_INCOMPLETE"
    },
    {
      "pipeline_id": "pipe_commutative_factor_proof_root",
      "description": "Verify order-invariant XOR-folded proof root matches enrolled WIRE_FACTOR_COMMIT_ROOT.",
      "group_mode": "CHAIN_ALL",
      "steps": [
        {
          "step_id": "step_cmp_factor_proof_root",
          "lexicon": { "Operators": "IN", "Compares": "EQUAL", "Crypto": "WITNESS" },
          "transform": "NONE",
          "target_alias": "LIVE_FACTOR_PROOF_ROOT",
          "operand_alias": "WIRE_FACTOR_COMMIT_ROOT",
          "atom_encoding": { "b0_op_comp": 17, "b1_shift_arith": 0, "b2_eval_valid": 4, "b3_reg_slice": 176, "u32_imm_ref": "WIRE_FACTOR_COMMIT_ROOT" }
        }
      ],
      "on_pass_action": "Grants.ACCEPT",
      "on_fail_branch": "BRANCH_FACTOR_PROOF_TAMPER"
    },
    {
      "pipeline_id": "pipe_handshake_lease_window",
      "description": "Ensure handshake negotiation occurs within active WIRE_EXPIRES_EPOCH window.",
      "group_mode": "CHAIN_ALL",
      "addon_ref": "0x03_epoch_time_window",
      "steps": [
        {
          "step_id": "step_handshake_not_expired",
          "lexicon": { "Operators": "LESSER", "Times": "YOUNGER", "Policy": "BOUNDS" },
          "transform": "NONE",
          "target_alias": "LIVE_UNIX_EPOCH",
          "operand_alias": "WIRE_EXPIRES_EPOCH",
          "atom_encoding": { "b0_op_comp": 1, "b1_shift_arith": 0, "b2_eval_valid": 16, "b3_reg_slice": 192, "u32_imm_ref": "WIRE_EXPIRES_EPOCH" }
        }
      ],
      "on_pass_action": "Grants.GRANT",
      "on_fail_branch": "BRANCH_HANDSHAKE_WINDOW_EXPIRED"
    }
  ],
  "failure_branches": {
    "BRANCH_IDENTITY_ANCHOR_FAIL": {
      "action_code": "DENY_MANDATORY_USERNAME_ANCHOR_MISMATCH",
      "vm_state": "State.DEFLECT",
      "polyamoric_state": "RED_LOCK_BREACH",
      "lexicon_grants": "Grants.DENY",
      "lexicon_response": "Response.CRITICAL",
      "http_status_hint": 401
    },
    "BRANCH_FACTOR_NEGOTIATION_INCOMPLETE": {
      "action_code": "POLYAMORIC_RETRY_MISSING_ADVERTISED_FACTORS",
      "vm_state": "State.DETAINED",
      "polyamoric_state": "ORANGE_DRIFT_WARN",
      "lexicon_grants": "Grants.NO",
      "lexicon_response": "Response.SIGNAL",
      "http_status_hint": 428
    },
    "BRANCH_FACTOR_PROOF_TAMPER": {
      "action_code": "DENY_FACTOR_PROOF_ROOT_MISMATCH",
      "vm_state": "State.DEFLECT",
      "polyamoric_state": "RED_LOCK_BREACH",
      "lexicon_grants": "Grants.REJECT",
      "lexicon_response": "Response.CRITICAL",
      "http_status_hint": 403
    },
    "BRANCH_HANDSHAKE_WINDOW_EXPIRED": {
      "action_code": "HANDSHAKE_LEASE_EXPIRED_RENEGOTIATE",
      "vm_state": "State.DETAINED",
      "polyamoric_state": "ORANGE_DRIFT_WARN",
      "lexicon_grants": "Grants.NO",
      "lexicon_response": "Response.SIGNAL",
      "http_status_hint": 410
    },
    "DEFAULT_DEFLECT": {
      "action_code": "HONEY_SNARE",
      "vm_state": "State.DEFLECT",
      "polyamoric_state": "HONEY_SNARE_DEFLECT",
      "lexicon_grants": "Grants.DROP",
      "lexicon_response": "Response.CRITICAL",
      "http_status_hint": 403
    }
  },
  "ratchet_and_state": {
    "perpetual_modes": ["RATCHET_FORWARD", "MIRROR_EQUILIBRIUM", "ROLLING_SALT_XOR", "DYNAMIC_ENDPOINT_MORPH"],
    "counter_scale": 65536,
    "counter_direction": "PAIRED_MIRROR",
    "up_counter_alias": "HANDSHAKE_COUNTER_UP",
    "down_counter_alias": "HANDSHAKE_COUNTER_DOWN",
    "salt_alias": "ROLLING_SALT",
    "epoch_alias": "WIRE_EXPIRES_EPOCH",
    "emit_next_token": true,
    "compound_all_fail_branch": "DEFAULT_DEFLECT"
  }
}
