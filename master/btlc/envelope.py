"""   Look here the forbidden dark art of bitshifting 
              that framework-gluers forget existed...
              
┏┓ ╻╺┳╸╻  ╻┏━╸┏━╸   ┏━╸┏━┓╻┏━┓╻┏━┓   
┣┻┓┃ ┃ ┃  ┃┣╸ ┣╸    ┃  ┣┳┛┃┗━┓┃┗━┓  
┗━┛╹ ╹ ┗━╸╹╹  ┗━╸   ┗━╸╹┗╸╹┗━┛╹┗━┛        BitlifeCrisis (btlc)
                                  (c)2009-2026 by Gunther Voet
╭─╴╭─╮╷╭─╮╷╭─╮     ┏┓ ╻╺┳╸╻  ╻┏━╸┏━╸       All Rights Reserved
│  ├┬╯│╰─╮│╰─╮     ┣┻┓┃ ┃ ┃  ┃┣╸ ┣╸  
╰─╴╵╰╴╵╰─╯╵╰─╯     ┗━┛╹ ╹ ┗━╸╹╹  ┗━╸

PolyCrisis PC1 - Binary Wire Envelope Codec

Implements the deterministic big-endian PC1 capsule header (magic 0x4152 + 48-bit PolySize),
wire payload words, dynamic PolyFieldFlag trailer words, CRC32 & MODULO_256 integrity
and optional AES-256-GCM AEAD sealing.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from .cryptographics import (
    MASK_32,
    aes256_gcm_decrypt,
    aes256_gcm_encrypt,
    crc32_u32,
    hkdf_sha256,
    mod256_checksum,
    u32,
)

MAGIC_BYTES = b"\x41\x52"  # 0x4152 ("AR")
PREFIX_STR = "PC1"

POLYSIZE_FLAGS: Dict[str, int] = {
    "NONE": 0,
    "SYSTEM_BINDING": 1,
    "TOKEN_PREPARATION": 2,
    "INTERMEDIATE_STEPS": 4,
    "PROVISION_PAYLOAD": 8,
    "ACTIVE_USAGE": 16,
    "DYNAMIC_TRAILER": 32,
    "ARGORITHM_CANARY": 64,
    "COMPRESSED_BODY": 128,
}

POLYFIELD_FLAGS: Dict[str, int] = {
    "NONE": 0,
    "NONCE_32": 1,
    "MONOTONIC_COUNTER": 2,
    "ISSUED_AT_EPOCH": 4,
    "EXPIRES_AT_EPOCH": 8,
    "WINDOW_STEP_64S": 16,
    "MAX_USES_REMAINING": 32,
    "ROLLING_SALT_32": 64,
    "SESSION_EPOCH_HASH": 128,
    "METHOD_UUID_32": 256,
    "RULE_CHAIN_REF": 512,
    "TARGET_OBJECT_ID": 1024,
    "USER_REF_HASH_32": 2048,
    "PAYLOAD_LEN_CRC16": 4096,
    "RATE_BUCKET_LIMIT": 8192,
    "CANARY_VECTOR_32": 16384,
    "EXTENSION_WORDS": 32768,
}


@dataclass
class DecodedEnvelope:
    valid: bool
    reason: str
    polysize_flags: int
    zones: Dict[str, int]
    trailer_mask: int
    wire_words: List[int] = field(default_factory=list)
    trailer_map: Dict[str, int] = field(default_factory=dict)
    encrypted: bool = False
    raw_bytes: bytes = b""


class PolyCrisisEnvelope:
    """
    Wire Layout (Big-Endian):
      [0..1]   : Magic 0x4152
      [2..7]   : 48-bit PolySize (flags, system_words, prep_words, step_count, provision_words, usage_words)
      [8..11]  : 32-bit PolyFieldFlag trailer selector mask
      [12..15] : 16-bit wire_word_count + 8-bit flags (bit0=AEAD) + 8-bit MODULO_256 checksum
      [16..]   : Wire payload words (N * 4 bytes, plaintext or AES-256-GCM ciphertext + 12B nonce + 16B tag)
      [...]    : Trailer words (M * 4 bytes, ordered by ascending PolyFieldFlag bit)
      [last 4] : CRC32 over all preceding bytes
    """

    @staticmethod
    def _compute_masks(profile: Dict[str, Any]) -> Tuple[int, int]:
        env = profile.get("envelope", {})
        ps_mask = 0
        for name in env.get("polysize_flags", []):
            ps_mask |= POLYSIZE_FLAGS.get(name, 0)
        tf_mask = 0
        for name in env.get("trailer_fields", []):
            tf_mask |= POLYFIELD_FLAGS.get(name, 0)
        return ps_mask, tf_mask

    @staticmethod
    def _ordered_trailer_names(trailer_mask: int) -> List[str]:
        ordered = sorted(
            [(bit, name) for name, bit in POLYFIELD_FLAGS.items() if bit > 0 and (trailer_mask & bit)],
            key=lambda item: item[0],
        )
        return [name for _, name in ordered]

    @classmethod
    def pack(
        cls,
        profile: Dict[str, Any],
        wire_words: List[int],
        trailer_values: Optional[Dict[str, int]] = None,
        master_secret: Optional[Union[str, bytes]] = None,
    ) -> str:
        env = profile.get("envelope", {})
        zones = env.get("zones", {})
        ps_mask, tf_mask = cls._compute_masks(profile)
        trailer_values = trailer_values or {}

        polysize_bytes = struct.pack(
            ">BBBBBB",
            ps_mask & 0xFF,
            int(zones.get("system_words", 0)) & 0xFF,
            int(zones.get("prep_words", 0)) & 0xFF,
            int(zones.get("step_count", 0)) & 0xFF,
            int(zones.get("provision_words", 0)) & 0xFF,
            int(zones.get("usage_words", 0)) & 0xFF,
        )

        raw_word_bytes = b"".join(struct.pack(">I", u32(w)) for w in wire_words)
        crypto_modes = set(env.get("crypto", []))
        use_aead = "AEAD_ENVELOPE" in crypto_modes

        ordered_names = cls._ordered_trailer_names(tf_mask)
        trailer_bytes = b"".join(
            struct.pack(">I", u32(trailer_values.get(name, 0))) for name in ordered_names
        )

        header_prefix = (
            MAGIC_BYTES
            + polysize_bytes
            + struct.pack(">IHB", u32(tf_mask), len(wire_words) & 0xFFFF, 1 if use_aead else 0)
        )

        if use_aead:
            secret_bytes = (
                master_secret.encode("utf-8")
                if isinstance(master_secret, str)
                else (master_secret or b"btlc-default-dev-key")
            )
            salt_val = u32(trailer_values.get("ROLLING_SALT_32", trailer_values.get("NONCE_32", 0)))
            nonce_val = u32(trailer_values.get("NONCE_32", 0x13579BDF))
            nonce12 = struct.pack(">III", nonce_val, salt_val, len(wire_words))
            aead_key = hkdf_sha256(secret_bytes, struct.pack(">I", salt_val), b"btlc-aead-v1", 32)
            ct, tag = aes256_gcm_encrypt(aead_key, nonce12, raw_word_bytes, aad=header_prefix + trailer_bytes)
            body_bytes = nonce12 + ct + tag
        else:
            body_bytes = raw_word_bytes

        mod_sum = mod256_checksum(header_prefix + body_bytes + trailer_bytes)
        frame_wo_crc = header_prefix + bytes([mod_sum]) + body_bytes + trailer_bytes
        crc = crc32_u32(frame_wo_crc)
        full_bytes = frame_wo_crc + struct.pack(">I", crc)
        return f"{PREFIX_STR}.{full_bytes.hex()}"

    @classmethod
    def unpack(
        cls,
        token: str,
        master_secret: Optional[Union[str, bytes]] = None,
    ) -> DecodedEnvelope:
        empty = DecodedEnvelope(
            valid=False, reason="MALFORMED_TOKEN", polysize_flags=0, zones={}, trailer_mask=0
        )
        if not isinstance(token, str) or not token.startswith(f"{PREFIX_STR}."):
            return empty
        try:
            raw = bytes.fromhex(token[4:])
        except ValueError:
            return empty

        if len(raw) < 20 or raw[:2] != MAGIC_BYTES:
            return DecodedEnvelope(
                valid=False, reason="BAD_MAGIC_OR_LENGTH", polysize_flags=0, zones={}, trailer_mask=0, raw_bytes=raw
            )

        expected_crc = struct.unpack(">I", raw[-4:])[0]
        actual_crc = crc32_u32(raw[:-4])
        if expected_crc != actual_crc:
            return DecodedEnvelope(
                valid=False, reason="CRC32_MISMATCH", polysize_flags=0, zones={}, trailer_mask=0, raw_bytes=raw
            )

        ps_flags, sys_w, prep_w, step_c, prov_w, use_w = struct.unpack(">BBBBBB", raw[2:8])
        zones = {
            "system_words": sys_w,
            "prep_words": prep_w,
            "step_count": step_c,
            "provision_words": prov_w,
            "usage_words": use_w,
        }
        tf_mask, word_count, enc_flag, mod_sum = struct.unpack(">IHBB", raw[8:16])
        use_aead = bool(enc_flag & 1)

        header_prefix = raw[:15]
        payload_and_trailer = raw[16:-4]
        if mod256_checksum(header_prefix + payload_and_trailer) != mod_sum:
            return DecodedEnvelope(
                valid=False,
                reason="MOD256_CHECKSUM_MISMATCH",
                polysize_flags=ps_flags,
                zones=zones,
                trailer_mask=tf_mask,
                encrypted=use_aead,
                raw_bytes=raw,
            )

        ordered_names = cls._ordered_trailer_names(tf_mask)
        trailer_byte_len = len(ordered_names) * 4
        if len(payload_and_trailer) < trailer_byte_len:
            return DecodedEnvelope(
                valid=False,
                reason="TRUNCATED_TRAILER",
                polysize_flags=ps_flags,
                zones=zones,
                trailer_mask=tf_mask,
                encrypted=use_aead,
                raw_bytes=raw,
            )

        body_bytes = payload_and_trailer[: len(payload_and_trailer) - trailer_byte_len]
        trailer_bytes = payload_and_trailer[len(payload_and_trailer) - trailer_byte_len :]
        trailer_map: Dict[str, int] = {}
        for idx, name in enumerate(ordered_names):
            trailer_map[name] = struct.unpack(">I", trailer_bytes[idx * 4 : (idx + 1) * 4])[0]

        if use_aead:
            if len(body_bytes) < 28 + (word_count * 4):
                return DecodedEnvelope(
                    valid=False,
                    reason="TRUNCATED_AEAD_BODY",
                    polysize_flags=ps_flags,
                    zones=zones,
                    trailer_mask=tf_mask,
                    trailer_map=trailer_map,
                    encrypted=True,
                    raw_bytes=raw,
                )
            nonce12 = body_bytes[:12]
            ct = body_bytes[12:-16]
            tag = body_bytes[-16:]
            secret_bytes = (
                master_secret.encode("utf-8")
                if isinstance(master_secret, str)
                else (master_secret or b"btlc-default-dev-key")
            )
            salt_val = u32(trailer_map.get("ROLLING_SALT_32", trailer_map.get("NONCE_32", 0)))
            aead_key = hkdf_sha256(secret_bytes, struct.pack(">I", salt_val), b"btlc-aead-v1", 32)
            try:
                plain_words = aes256_gcm_decrypt(
                    aead_key, nonce12, ct, tag, aad=header_prefix + trailer_bytes
                )
            except ValueError:
                return DecodedEnvelope(
                    valid=False,
                    reason="AEAD_TAG_TAMPER",
                    polysize_flags=ps_flags,
                    zones=zones,
                    trailer_mask=tf_mask,
                    trailer_map=trailer_map,
                    encrypted=True,
                    raw_bytes=raw,
                )
        else:
            plain_words = body_bytes

        if len(plain_words) != word_count * 4:
            return DecodedEnvelope(
                valid=False,
                reason="WIRE_WORD_COUNT_MISMATCH",
                polysize_flags=ps_flags,
                zones=zones,
                trailer_mask=tf_mask,
                trailer_map=trailer_map,
                encrypted=use_aead,
                raw_bytes=raw,
            )

        words = [
            struct.unpack(">I", plain_words[i * 4 : (i + 1) * 4])[0]
            for i in range(word_count)
        ]

        return DecodedEnvelope(
            valid=True,
            reason="OK",
            polysize_flags=ps_flags,
            zones=zones,
            trailer_mask=tf_mask,
            wire_words=words,
            trailer_map=trailer_map,
            encrypted=use_aead,
            raw_bytes=raw,
        )
