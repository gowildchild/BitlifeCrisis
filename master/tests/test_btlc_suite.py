"""  Universal, Stateless, Sub-Milliwatt Bitstream Context Library 
┏┓ ╻╺┳╸╻  ╻┏━╸┏━╸   ╭─╴╭─╮╷╭─╮╷╭─╮   (c)2009-2026 by Gunther Voet
┣┻┓┃ ┃ ┃  ┃┣╸ ┣╸    │  ├┬╯│╰─╮│╰─╮            All Rights Reserved
┗━┛╹ ╹ ┗━╸╹╹  ┗━╸   ╰─╴╵╰╴╵╰─╯╵╰─╯         bitlifecrisis.xsrv.net
BitlifeCrisis (btlc) Test Suite & Cross-Port Hex Vector Generator

Zero external dependencies (runs via `python3 -m unittest` or `pytest`).
Exercises all PoC profiles, PolyPerpetual kinetic ratcheting, PolyAmoric GREEN/ORANGE/RED
state transitions, AEAD tamper deflection, and exports deterministic cross-port hex vectors.
"""

from __future__ import annotations

import io
import json
import struct
import sys
import unittest
from pathlib import Path
from typing import Any, Dict, Optional

MASTER_DIR = Path(__file__).resolve().parent.parent
if str(MASTER_DIR) not in sys.path:
    sys.path.insert(0, str(MASTER_DIR))

import btlc
from btlc.cryptographics import (
    crc32_u32,
    hmac_sha256_trunc32,
    sha256_trunc32,
    sha256_trunc64,
    totp_60s_u32,
    u32,
)
from btlc.envelope import PolyCrisisEnvelope
from btlc.polykinetic import PolyAmoric
from btlc.registers import RegisterBank

def ipv4_to_u32(ip: str) -> int:
    parts = [int(p) for p in ip.split(".")]
    return ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) & 0xFFFFFFFF

class TestBitlifeCrisisCoreAndProfiles(unittest.TestCase):
    """Comprehensive verification across registers, envelope, VM, ratchet, and PoCs."""

    def test_00_register_sub_slicing_and_qword_merged(self) -> None:
        bank = RegisterBank(count=6)
        bank.write_slice(2, "WORD", 1, 0xABCD)
        bank.write_slice(2, "WORD", 0, 0x1234)
        self.assertEqual(bank.read_reg(2), 0xABCD1234)
        self.assertEqual(bank.read_slice(2, "BYTE", 3), 0xAB)
        self.assertEqual(bank.read_slice(2, "NIBBLE", 0), 0x4)
        self.assertEqual(bank.read_slice(2, "BOOL", 2), 1)

        bank.write_slice(4, "QWORD_MERGED", 0, 0x0123456789ABCDEF)
        self.assertEqual(bank.read_reg(4), 0x01234567)
        self.assertEqual(bank.read_reg(5), 0x89ABCDEF)
        self.assertEqual(bank.read_slice(4, "QWORD_MERGED", 0), 0x0123456789ABCDEF)

    def test_00b_summary_trace_and_debug_stream(self) -> None:
        prof = btlc.load_profile("01_network_restrictions")
        summ = btlc.summary(prof)
        self.assertEqual(summ["meta"]["id"], "01_network_restrictions")
        self.assertEqual(summ["registers"]["count"], 16)
        self.assertEqual(len(summ["pipelines"]), 3)

        salt = 0xDEADBEEF
        user_hash = sha256_trunc32("alice", salt)
        tok = btlc.issue(
            prof,
            wire_words=[64512, ipv4_to_u32("10.0.0.1"), ipv4_to_u32("10.0.0.254"), user_hash, salt],
            trailer_values={"NONCE_32": 0x11223344, "MONOTONIC_COUNTER": 1, "EXPIRES_AT_EPOCH": 1900000000},
        )
        ctx = {"connecting_asn": 64512, "connecting_ipv4": ipv4_to_u32("10.0.0.42"), "username": "alice"}
        traced = btlc.trace(tok, prof, live_context=ctx)
        self.assertTrue(traced["verdict"]["valid"])
        self.assertGreaterEqual(len(traced["events"]), 6)

        buf = io.StringIO()
        btlc.debug(tok, prof, live_context=ctx, stream=buf)
        log_output = buf.getvalue()
        self.assertIn("[BTLC:UNPACK]", log_output)
        self.assertIn("[BTLC:STEP]", log_output)
        self.assertIn("[BTLC:VERDICT]", log_output)

    def test_01_network_restrictions(self) -> None:
        prof = btlc.load_profile("01_network_restrictions")
        salt = 0xCAFEBABE
        u_hash = sha256_trunc32("gunther", salt)
        words = [286, ipv4_to_u32("192.168.1.10"), ipv4_to_u32("192.168.1.200"), u_hash, salt]
        tok = btlc.issue(prof, wire_words=words, trailer_values={"NONCE_32": 1, "MONOTONIC_COUNTER": 1, "EXPIRES_AT_EPOCH": 1900000000})

        ok = btlc.verify_and_step(
            tok, prof, live_context={"connecting_asn": 286, "connecting_ipv4": ipv4_to_u32("192.168.1.50"), "username": "gunther"}
        )
        self.assertTrue(ok["valid"])
        self.assertEqual(ok["vm_state"], "State.FREE")

        bad_net = btlc.verify_and_step(
            tok, prof, live_context={"connecting_asn": 999, "connecting_ipv4": ipv4_to_u32("192.168.1.50"), "username": "gunther"}
        )
        self.assertFalse(bad_net["valid"])
        self.assertEqual(bad_net["triggered_branch"], "BRANCH_NETWORK_DENY")

        bad_user = btlc.verify_and_step(
            tok, prof, live_context={"connecting_asn": 286, "connecting_ipv4": ipv4_to_u32("192.168.1.50"), "username": "mallory"}
        )
        self.assertFalse(bad_user["valid"])
        self.assertEqual(bad_user["triggered_branch"], "BRANCH_IDENTITY_DENY")

    def test_02_otp_restrictions(self) -> None:
        prof = btlc.load_profile("02_otp_restrictions")
        net_prefix = ipv4_to_u32("10.20.0.0")
        net_mask = ipv4_to_u32("255.255.0.0")
        totp_time = 1790000040
        otp_key = 0x55AA33CC
        user_hash = sha256_trunc32("operator1", 0)
        valid_otp = totp_60s_u32(otp_key, totp_time)

        tok = btlc.issue(
            prof,
            wire_words=[net_prefix, net_mask, totp_time, otp_key, user_hash],
            trailer_values={"NONCE_32": 7, "WINDOW_STEP_64S": totp_time // 64},
        )
        res_ok = btlc.verify_and_step(
            tok,
            prof,
            live_context={"connecting_ipv4": ipv4_to_u32("10.20.44.9"), "otp_code": valid_otp, "unix_epoch": totp_time, "username": "operator1"},
        )
        self.assertTrue(res_ok["valid"])

        res_bad_otp = btlc.verify_and_step(
            tok,
            prof,
            live_context={"connecting_ipv4": ipv4_to_u32("10.20.44.9"), "otp_code": 999999, "unix_epoch": totp_time, "username": "operator1"},
        )
        self.assertFalse(res_bad_otp["valid"])
        self.assertEqual(res_bad_otp["triggered_branch"], "BRANCH_SEND_EMAIL_TOKEN")

        res_unknown_user = btlc.verify_and_step(
            tok,
            prof,
            live_context={"connecting_ipv4": ipv4_to_u32("10.20.44.9"), "otp_code": 999999, "unix_epoch": totp_time, "username": "intruder"},
        )
        self.assertFalse(res_unknown_user["valid"])
        self.assertEqual(res_unknown_user["triggered_branch"], "BRANCH_WARN_USER_MISUSE")

    def test_03_counter_review_reset(self) -> None:
        prof = btlc.load_profile("03_counter_review")
        seed_c, seed_d = 0x11112222, 0x33334444
        # Pack R5 with LOGIN_COUNTER_UP=250 (hi byte) and LOGIN_COUNTDOWN=5 (lo byte)
        r5_packed = (250 << 8) | 5
        tok = btlc.issue(
            prof,
            wire_words=[64512, 10, seed_c, seed_d],
            trailer_values={"NONCE_32": 2, "MONOTONIC_COUNTER": r5_packed, "MAX_USES_REMAINING": 5, "ROLLING_SALT_32": 0x99887766},
        )
        res = btlc.verify_and_step(tok, prof, live_context={"connecting_asn": 64512, "now_epoch": 1790000100})
        self.assertTrue(res["valid"])
        self.assertIsNotNone(res["next_token"])

        # Countdown == 0 -> demands file review
        r5_zero = (255 << 8) | 0
        tok_zero = btlc.issue(
            prof,
            wire_words=[64512, 10, seed_c, seed_d],
            trailer_values={"NONCE_32": 3, "MONOTONIC_COUNTER": r5_zero, "MAX_USES_REMAINING": 0, "ROLLING_SALT_32": 0x99887766},
        )
        res_zero = btlc.verify_and_step(tok_zero, prof, live_context={"connecting_asn": 64512})
        self.assertFalse(res_zero["valid"])
        self.assertEqual(res_zero["triggered_branch"], "BRANCH_DEMAND_FILE_REVIEW")

    def test_04_anti_replay_granular(self) -> None:
        prof = btlc.load_profile("04_anti_replay_granular")
        asn_and_salt = 65001
        user_hash = sha256_trunc32("bob", asn_and_salt)
        ttl_ceiling = 1790000300
        param_hash = sha256_trunc32("file=report.pdf&tier=full", 0)
        up_cnt = 10
        down_cnt = 65535 - up_cnt
        r8_pair = (up_cnt << 16) | down_cnt

        tok = btlc.issue(
            prof,
            wire_words=[user_hash, asn_and_salt, ttl_ceiling, param_hash],
            trailer_values={"NONCE_32": 9, "MONOTONIC_COUNTER": r8_pair, "EXPIRES_AT_EPOCH": ttl_ceiling, "ROLLING_SALT_32": 0x1234},
        )
        base_ctx = {
            "username": "bob",
            "connecting_asn": asn_and_salt,
            "unix_epoch": 1790000100,
            "last_seen_counter": 9,
            "download_params_raw": "file=report.pdf&tier=full",
        }
        ok = btlc.verify_and_step(tok, prof, live_context=base_ctx)
        self.assertTrue(ok["valid"])

        # Replay attack (last_seen_counter == 10) -> ALERT_SYSADMIN
        replay_ctx = {**base_ctx, "last_seen_counter": 10}
        rep = btlc.verify_and_step(tok, prof, live_context=replay_ctx)
        self.assertEqual(rep["action_code"], "ALERT_SYSADMIN")

        # Bad ASN only -> ALLOW_DOWNLOAD_REDACTED
        bad_asn_ctx = {**base_ctx, "connecting_asn": 65002}
        red = btlc.verify_and_step(tok, prof, live_context=bad_asn_ctx)
        self.assertEqual(red["action_code"], "ALLOW_DOWNLOAD_REDACTED")

        # Expired TTL only -> SHOW_DETAIL_SCREEN
        exp_ctx = {**base_ctx, "unix_epoch": 1790000500}
        exp = btlc.verify_and_step(tok, prof, live_context=exp_ctx)
        self.assertEqual(exp["action_code"], "SHOW_DETAIL_SCREEN")

    def test_05_oauth2_pkce_edge_24_registers(self) -> None:
        prof = btlc.load_profile("05_oauth2_pkce_edge")
        verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        challenge64 = sha256_trunc64(verifier, 0)
        ch_hi = (challenge64 >> 32) & 0xFFFFFFFF
        ch_lo = challenge64 & 0xFFFFFFFF
        state_val = 0x89ABCDEF
        sub_hash = sha256_trunc32("user-sub-42")
        client_hash = sha256_trunc32("client-spa-01")
        allowed_scopes = 0b0111
        ttl = 1790000600

        tok = btlc.issue(
            prof,
            wire_words=[ch_hi, ch_lo, state_val, sub_hash, client_hash, allowed_scopes, ttl],
            trailer_values={
                "NONCE_32": 42,
                "MONOTONIC_COUNTER": (1 << 16) | 65534,
                "EXPIRES_AT_EPOCH": ttl,
                "ROLLING_SALT_32": 0xABCDEF01,
                "METHOD_UUID_32": 0x10203040,
                "EXTENSION_WORDS": 0x55667788,
            },
            master_secret="pkce-edge-secret",
        )
        res = btlc.verify_and_step(
            tok,
            prof,
            live_context={
                "code_verifier": verifier,
                "state": state_val,
                "sub_hash": sub_hash,
                "client_id_hash": client_hash,
                "requested_scope_mask": 0b0011,
                "unix_epoch": 1790000100,
                "now_epoch": 1790000100,
            },
            master_secret="pkce-edge-secret",
        )
      
        self.assertTrue(res["valid"])
        self.assertIn("/api/btlc/v1/05_oauth2_pkce_edge/", res["next_endpoint_uri"])


    def test_06_mdm_perpetual_download(self) -> None:
        prof = btlc.load_profile("06_mdm_perpetual_download")
        salt = 0x10203040
        api_token = "mdm-enroll-bearer-991"
        api_hash = sha256_trunc32(api_token, salt)
        udid_hash = sha256_trunc32("00008110-001A2B3C4D5E6F")
        profile_uuid = 0x778899AA
        expires = 1790001000
        step = 1
        r13_pair = (step << 16) | (4095 - step)

        tok = btlc.issue(
            prof,
            wire_words=[api_hash, udid_hash],
            trailer_values={
                "NONCE_32": 0xAABBCCDD,
                "MONOTONIC_COUNTER": r13_pair,
                "EXPIRES_AT_EPOCH": expires,
                "ROLLING_SALT_32": salt,
                "TARGET_OBJECT_ID": profile_uuid,
            },
            master_secret="mdm-master-key",
        )
        ctx = {
            "api_bearer_token": api_token,
            "device_udid_hash": udid_hash,
            "requested_profile_uuid": profile_uuid,
            "unix_epoch": 1790000200,
            "now_epoch": 1790000200,
            "expected_ratchet_step": 1,
        }
        res = btlc.verify_and_step(tok, prof, live_context=ctx, master_secret="mdm-master-key")
        self.assertTrue(res["valid"])
        self.assertIsNotNone(res["next_token"])
        self.assertIn("/profile.mobileconfig", res["next_endpoint_uri"])

        # Replay of burned single-use link fails with BRANCH_SINGLE_USE_BURNED
        burned = btlc.verify_and_step(
            tok, prof, live_context={**ctx, "expected_ratchet_step": 2}, master_secret="mdm-master-key"
        )
        self.assertFalse(burned["valid"])
        self.assertEqual(burned["triggered_branch"], "BRANCH_SINGLE_USE_BURNED")

    def test_07_webhook_hmac_honey_snare(self) -> None:
        prof = btlc.load_profile("07_webhook_honeysnare")
        salt = 0x55667788
        body = '{"event":"provision.ready","node":"brussels-01"}'
        hmac64 = sha256_trunc64(body, salt)
        hmac_hi = (hmac64 >> 32) & 0xFFFFFFFF
        hmac_lo = hmac64 & 0xFFFFFFFF
        canary = 0x4152474F
        win_step = 1790000000 // 64
        net_prefix = ipv4_to_u32("198.51.100.0")
        net_mask = ipv4_to_u32("255.255.255.0")

        tok = btlc.issue(
            prof,
            wire_words=[hmac_hi, hmac_lo, net_prefix, net_mask],
            trailer_values={
                "NONCE_32": 11,
                "WINDOW_STEP_64S": win_step,
                "ROLLING_SALT_32": salt,
                "CANARY_VECTOR_32": canary,
            },
        )
        ctx = {
            "webhook_payload_bytes": body,
            "expected_canary_32": canary,
            "current_window_64s": win_step,
            "connecting_ipv4": ipv4_to_u32("198.51.100.25"),
        }
        ok = btlc.verify_and_step(tok, prof, live_context=ctx)
        self.assertTrue(ok["valid"])

        # Tampered webhook body -> silent State.DEFLECT honey-snare (HTTP 200 hint)
        tampered = btlc.verify_and_step(
            tok, prof, live_context={**ctx, "webhook_payload_bytes": body + " "}
        )
        self.assertFalse(tampered["valid"])
        self.assertEqual(tampered["vm_state"], "State.DEFLECT")
        self.assertEqual(tampered["polyamoric_state"], "HONEY_SNARE_DEFLECT")

    def test_08_submilliwatt_iot_beacon_8_registers(self) -> None:
        prof = btlc.load_profile("08_submilliwatt_iot_beacon")
        silicon_id = crc32_u32("ESP32-S3-EFUSE-00112233")
        frame_crc = crc32_u32("temp=21.4;rh=48;bat=3290mV")
        step_curr = 100
        r5_pair = (step_curr << 16) | (4095 - step_curr)

        tok = btlc.issue(
            prof,
            wire_words=[silicon_id, frame_crc],
            trailer_values={
                "MONOTONIC_COUNTER": r5_pair,
                "PAYLOAD_LEN_CRC16": 26,
                "ROLLING_SALT_32": 0x13579BDF,
            },
        )
        res = btlc.verify_and_step(
            tok,
            prof,
            live_context={
                "device_silicon_id": silicon_id,
                "last_beacon_step": 99,
                "telemetry_frame_crc32": frame_crc,
            },
        )
        self.assertTrue(res["valid"])
        self.assertIsNotNone(res["next_token"])

    def test_09_polyamoric_bgp_green_orange_red(self) -> None:
        prof = btlc.load_profile("09_polyamoric_bgp_life")
        salt = 0x2468ACE0
        reset_secret = "noc-emergency-reset-2026"
        reset_digest = sha256_trunc32(reset_secret, salt)
        prev_asn = 64512
        curr_cnt = 10
        r6_pair = (curr_cnt << 16) | (65535 - curr_cnt)

        tok = btlc.issue(
            prof,
            wire_words=[prev_asn, reset_digest],
            trailer_values={
                "NONCE_32": 1,
                "MONOTONIC_COUNTER": r6_pair,
                "EXPIRES_AT_EPOCH": 1790000015,
                "ROLLING_SALT_32": salt,
                "CANARY_VECTOR_32": 0x00000001,
            },
        )

        # 1. GREEN: counter advances (10 > 9) AND next_asn == prev_asn + 1 (64513)
        green = btlc.verify_and_step(
            tok,
            prof,
            live_context={"next_asn": 64513, "prev_counter": 9, "unix_epoch": 1790000005},
        )
        self.assertTrue(green["valid"])
        self.assertEqual(green["polyamoric_state"], "GREEN_ALL_CLEAR")

        # 2. ORANGE: counter advances (10 > 9) BUT next_asn drifts (64999 != 64513)
        orange = btlc.verify_and_step(
            tok,
            prof,
            live_context={"next_asn": 64999, "prev_counter": 9, "unix_epoch": 1790000005},
        )
        self.assertFalse(orange["valid"])
        self.assertEqual(orange["polyamoric_state"], "ORANGE_DRIFT_WARN")

        # 3. RED: counter reverses (10 <= 12) without valid reset key -> RED lock
        red = btlc.verify_and_step(
            tok,
            prof,
            live_context={
                "next_asn": 64513,
                "prev_counter": 12,
                "soft_reset_token": "wrong-key",
                "unix_epoch": 1790000005,
            },
        )
        self.assertFalse(red["valid"])
        self.assertEqual(red["polyamoric_state"], "RED_LOCK_BREACH")

        # 4. RED Recovery via valid cryptographic soft_reset_token
        recovered = btlc.verify_and_step(
            tok,
            prof,
            live_context={
                "next_asn": 64513,
                "prev_counter": 12,
                "soft_reset_token": reset_secret,
                "unix_epoch": 1790000005,
            },
        )
        self.assertTrue(recovered["valid"])

    def test_10_polyamoric_dynamic_handshake(self) -> None:
        prof = btlc.load_profile("10_polyamoric_handshake")
        salt = 0x99AABBCC
        user_hash = sha256_trunc32("gunther", salt)
        cap_mask = 0b0111
        commit_root = 0x11223344 ^ 0x55667788
        epoch = 1790000020
        r13_pair = (5 << 16) | (65535 - 5)

        tok = btlc.issue(
            prof,
            wire_words=[user_hash, cap_mask, commit_root],
            trailer_values={
                "NONCE_32": 3,
                "MONOTONIC_COUNTER": r13_pair,
                "EXPIRES_AT_EPOCH": epoch + 300,
                "ROLLING_SALT_32": salt,
                "METHOD_UUID_32": 0xABCDEF12,
            },
        )
        # Advertise 3 factors in reversed/random order; username anchor + 1 factor succeeds
        res = btlc.verify_and_step(
            tok,
            prof,
            live_context={
                "username": "gunther",
                "advertised_factor_mask": 0b0101,
                "supplied_factor_mask": 0b0111,
                "factor_proof_root": commit_root,
                "unix_epoch": epoch,
            },
        )
        self.assertTrue(res["valid"])
        self.assertIsNotNone(res["next_token"])

    def test_11_bitshift_love_existenz_matrix(self) -> None:
        prof = btlc.load_profile("11_bitshift_love")
        default_existenz = 0xA7F7FFFF
        r13_pair = (1 << 16) | (65535 - 1)
        tok = btlc.issue(
            prof,
            wire_words=[default_existenz],
            trailer_values={
                "NONCE_32": 1,
                "MONOTONIC_COUNTER": r13_pair,
                "ROLLING_SALT_32": 0x2772FF,
                "CANARY_VECTOR_32": 0x26262208,
            },
        )
        ok = btlc.verify_and_step(tok, prof, live_context={"existenz_bitmask_32": default_existenz})
        self.assertTrue(ok["valid"])
        self.assertEqual(ok["polyamoric_state"], "GREEN_ALL_CLEAR")

        # Clearing Bit-0 EXISTENCE triggers immediate RED lock
        no_exist = btlc.verify_and_step(
            tok, prof, live_context={"existenz_bitmask_32": default_existenz & ~1}
        )
        self.assertFalse(no_exist["valid"])
        self.assertEqual(no_exist["triggered_branch"], "BRANCH_ROOT_EXISTENCE_CLEARED")

    def test_12_and_13_automautist_assistive_cards_and_aead_tamper(self) -> None:
        # PoC 12: Plaintext offline assistive card (MOOD_FINE = 1)
        p12 = btlc.load_profile("12_assistive_cards")
        r14_pair = (1 << 16) | (65535 - 1)
        tok12 = btlc.issue(
            p12,
            wire_words=[0x00000001, 0x00000003, 0x00000001, 0x00000000, 0x00000000, 0x00000005],
            trailer_values={
                "NONCE_32": 1,
                "MONOTONIC_COUNTER": r14_pair,
                "PAYLOAD_LEN_CRC16": 24,
                "TARGET_OBJECT_ID": 0x1001,
            },
        )
        fine = btlc.verify_and_step(tok12, p12, live_context={"mood_mask": 1})
        self.assertTrue(fine["valid"])
        self.assertEqual(fine["polyamoric_state"], "GREEN_ALL_CLEAR")

        # PoC 12 with MOOD_MELTDOWN (1 << 4 = 16) -> RED crisis card
        tok12_melt = btlc.issue(
            p12,
            wire_words=[0x00000010, 0x00000003, 0x00000001, 0x00000000, 0x00000000, 0x00000005],
            trailer_values={
                "NONCE_32": 2,
                "MONOTONIC_COUNTER": r14_pair,
                "PAYLOAD_LEN_CRC16": 24,
                "TARGET_OBJECT_ID": 0x1001,
            },
        )
        melt = btlc.verify_and_step(tok12_melt, p12, live_context={"mood_mask": 16})
        self.assertEqual(melt["action_code"], "RENDER_AUTOMAUTIST_RED_CRISIS_CARD")

        # PoC 13: AES-256-GCM AEAD Encrypted Assistive Card + bit tamper check
        p13 = btlc.load_profile("13_assistive_cards_secure")
        salt = 0x88776655
        holder_key = "caregiver-pin-7391"
        holder_hash = sha256_trunc32(holder_key, salt)
        tok13 = btlc.issue(
            p13,
            wire_words=[0x00000001, 0x00000003, 0x00000001, 0x00000000, 0x00000000, 0x00000005, holder_hash],
            trailer_values={
                "NONCE_32": 9,
                "MONOTONIC_COUNTER": r14_pair,
                "EXPIRES_AT_EPOCH": 1900000000,
                "ROLLING_SALT_32": salt,
                "TARGET_OBJECT_ID": 0x2002,
            },
            master_secret="automautist-aead-secret",
        )
        dec_ok = btlc.verify_and_step(
            tok13, p13, live_context={"holder_key": holder_key}, master_secret="automautist-aead-secret"
        )
        self.assertTrue(dec_ok["valid"])

        # Flip 1 byte in hex ciphertext -> silent AEAD tamper honey-snare
        tampered_hex = tok13[:-4] + ("00" if tok13[-4:-2] != "00" else "FF") + tok13[-2:]
        tampered_res = btlc.verify_and_step(
            tampered_hex,
            p13,
            live_context={"holder_key": holder_key},
            master_secret="automautist-aead-secret",
        )
        self.assertFalse(tampered_res["valid"])
        self.assertEqual(tampered_res["action_code"], "HONEY_SNARE_AEAD_TAMPER")
    def test_14_universal_assistive_cards_for_all(self) -> None:
        p14 = btlc.load_profile("14_assistive_cards_for_all")
        schema_crc = crc32_u32("universal_aac_neurodiversity.v1")
        salt = 0x55443322
        pin = "caregiver-9482"
        pin_hash = sha256_trunc32(pin, salt)
        r17_pair = (1 << 16) | (65535 - 1)

        # 1. Urgency tier 0 (Calm/Ready) -> GREEN_ALL_CLEAR + next ratcheted local token
        r5_green = (1 & 0xFFFF) | (0 << 16) | (1 << 24)
        tok14_green = btlc.issue(
            p14,
            wire_words=[
                schema_crc,
                r5_green,
                0x00000005,  # WIRE_SENSORY_NEED_MASK (noise + bright light)
                0x00000003,  # WIRE_COGNITIVE_COMM_MASK (plain language + visual steps)
                0x00000001,  # WIRE_MOBILITY_SOMATIC_MASK (seated pacing)
                0x00000009,  # WIRE_SUPPORT_DIRECTIVE_MASK (quiet space + ICE)
                0x00198754,  # WIRE_CARD_COLOR_RGB24 (#198754 green)
                pin_hash,
            ],
            trailer_values={
                "NONCE_32": 11,
                "MONOTONIC_COUNTER": r17_pair,
                "ROLLING_SALT_32": salt,
                "TARGET_OBJECT_ID": 0x4001,
                "PAYLOAD_LEN_CRC16": 32,
            },
        )
        res_green = btlc.verify_and_step(
            tok14_green,
            p14,
            live_context={"schema_id_crc32": schema_crc, "urgency_tier": 0, "holder_pin": pin},
        )
        self.assertTrue(res_green["valid"])
        self.assertEqual(res_green["polyamoric_state"], "GREEN_ALL_CLEAR")
        self.assertIsNotNone(res_green["next_token"])

        # 2. Urgency tier 1 (Accommodation Active) -> ORANGE sensory support card
        r5_orange = (1 & 0xFFFF) | (1 << 16) | (1 << 24)
        tok14_orange = btlc.issue(
            p14,
            wire_words=[schema_crc, r5_orange, 0x00000005, 0x00000003, 0x00000001, 0x00000009, 0x00FD7E14, pin_hash],
            trailer_values={
                "NONCE_32": 12,
                "MONOTONIC_COUNTER": r17_pair,
                "ROLLING_SALT_32": salt,
                "TARGET_OBJECT_ID": 0x4001,
                "PAYLOAD_LEN_CRC16": 32,
            },
        )
        res_orange = btlc.verify_and_step(
            tok14_orange,
            p14,
            live_context={"schema_id_crc32": schema_crc, "urgency_tier": 1, "holder_pin": pin},
        )
        self.assertFalse(res_orange["valid"])
        self.assertEqual(res_orange["action_code"], "RENDER_UNIVERSAL_ORANGE_ACCOMMODATION_CARD")
        self.assertEqual(res_orange["polyamoric_state"], "ORANGE_DRIFT_WARN")

        # 3. Urgency tier 2 (Immediate Support / Quiet Exit) -> RED universal crisis card
        r5_red = (1 & 0xFFFF) | (2 << 16) | (1 << 24)
        tok14_red = btlc.issue(
            p14,
            wire_words=[schema_crc, r5_red, 0x0000001F, 0x0000000F, 0x00000003, 0x0000001F, 0x00DC3545, pin_hash],
            trailer_values={
                "NONCE_32": 13,
                "MONOTONIC_COUNTER": r17_pair,
                "ROLLING_SALT_32": salt,
                "TARGET_OBJECT_ID": 0x4001,
                "PAYLOAD_LEN_CRC16": 32,
            },
        )
        res_red = btlc.verify_and_step(
            tok14_red,
            p14,
            live_context={"schema_id_crc32": schema_crc, "urgency_tier": 2, "holder_pin": pin},
        )
        self.assertFalse(res_red["valid"])
        self.assertEqual(res_red["action_code"], "RENDER_UNIVERSAL_RED_CRISIS_ICE_CARD")
        self.assertEqual(res_red["polyamoric_state"], "RED_LOCK_BREACH")

        # 4. External schema dictionary mismatch -> WebFinger dictionary hydration branch
        res_hydrate = btlc.verify_and_step(
            tok14_green,
            p14,
            live_context={"schema_id_crc32": crc32_u32("unknown_schema.v9"), "urgency_tier": 0, "holder_pin": pin},
        )
        self.assertFalse(res_hydrate["valid"])
        self.assertEqual(res_hydrate["action_code"], "FETCH_SCHEMA_DICTIONARY_AND_RENDER_RAW_BITS")

def export_cross_port_hex_vectors(output_path: Optional[Path] = None) -> Dict[str, Any]:
    """
    Generates deterministic hex test vectors across all PoC profiles for
    1:1 cross-language ABI verification (JavaScript, Berry, Lua, Forth, eBPF, Subleq).
    """
    out_file = output_path or (MASTER_DIR / "btlc" / "vectors" / "btlc_vectors.json")
    out_file.parent.mkdir(parents=True, exist_ok=True)

    vectors: Dict[str, Any] = {
        "$schema": "https://json-schema.org",
        "meta": {
            "project": "BitlifeCrisis",
            "version": "0.1.20",
            "purpose": "Deterministic cross-port hex test vectors for JS, Berry, Lua, Forth, eBPF, Subleq",
        },
        "primitives": {
            "u32_add_wrap": {"a": "0xFFFFFFFF", "b": "0x00000002", "expected": f"0x{u32(0xFFFFFFFF + 2):08X}"},
            "sha256_trunc32_alice": {
                "input": "alice",
                "salt": "0xDEADBEEF",
                "expected": f"0x{sha256_trunc32('alice', 0xDEADBEEF):08X}",
            },
            "crc32_esp32": {
                "input": "ESP32-S3-EFUSE-00112233",
                "expected": f"0x{crc32_u32('ESP32-S3-EFUSE-00112233'):08X}",
            },
        },
        "profile_vectors": {},
    }

    # Vector 1: PoC 01 Network Restrictions
    p01 = btlc.load_profile("01_network_restrictions")
    salt01 = 0xDEADBEEF
    tok01 = btlc.issue(
        p01,
        wire_words=[64512, ipv4_to_u32("10.0.0.1"), ipv4_to_u32("10.0.0.254"), sha256_trunc32("alice", salt01), salt01],
        trailer_values={"NONCE_32": 0x11223344, "MONOTONIC_COUNTER": 1, "EXPIRES_AT_EPOCH": 1900000000},
    )
    vectors["profile_vectors"]["01_network_restrictions"] = {
        "token_hex": tok01,
        "valid_context": {"connecting_asn": 64512, "connecting_ipv4": ipv4_to_u32("10.0.0.42"), "username": "alice"},
        "expected_valid": True,
        "expected_vm_state": "State.FREE",
    }

    # Vector 2: PoC 08 Sub-Milliwatt IoT Beacon (8-register minimal)
    p08 = btlc.load_profile("08_submilliwatt_iot_beacon")
    sid = crc32_u32("ESP32-S3-EFUSE-00112233")
    fcrc = crc32_u32("temp=21.4;rh=48;bat=3290mV")
    tok08 = btlc.issue(
        p08,
        wire_words=[sid, fcrc],
        trailer_values={"MONOTONIC_COUNTER": (100 << 16) | 3995, "PAYLOAD_LEN_CRC16": 26, "ROLLING_SALT_32": 0x13579BDF},
    )
    res08 = btlc.verify_and_step(
        tok08, p08, live_context={"device_silicon_id": sid, "last_beacon_step": 99, "telemetry_frame_crc32": fcrc}
    )
    vectors["profile_vectors"]["08_submilliwatt_iot_beacon"] = {
        "token_hex": tok08,
        "next_token_hex": res08["next_token"],
        "valid_context": {"device_silicon_id": sid, "last_beacon_step": 99, "telemetry_frame_crc32": fcrc},
        "expected_valid": True,
        "expected_vm_state": "State.FREE",
    }

    # Vector 3: PoC 11 VisualMIX Bitshift Love Existenz Matrix
    p11 = btlc.load_profile("11_bitshift_love")
    tok11 = btlc.issue(
        p11,
        wire_words=[0xA7F7FFFF],
        trailer_values={"NONCE_32": 1, "MONOTONIC_COUNTER": (1 << 16) | 65534, "ROLLING_SALT_32": 0x2772FF, "CANARY_VECTOR_32": 0x26262208},
    )
    vectors["profile_vectors"]["11_bitshift_love"] = {
        "token_hex": tok11,
        "valid_context": {"existenz_bitmask_32": 0xA7F7FFFF},
        "expected_valid": True,
        "expected_polyamoric_state": "GREEN_ALL_CLEAR",
    }

    p14 = btlc.load_profile("14_assistive_cards_for_all")
    schema14 = crc32_u32("universal_aac_neurodiversity.v1")
    salt14 = 0x55443322
    tok14 = btlc.issue(
        p14,
        wire_words=[
            schema14,
            (1 & 0xFFFF) | (1 << 24),
            0x00000005,
            0x00000003,
            0x00000001,
            0x00000009,
            0x00198754,
            sha256_trunc32("caregiver-9482", salt14),
        ],
        trailer_values={
            "NONCE_32": 11,
            "MONOTONIC_COUNTER": (1 << 16) | 65534,
            "ROLLING_SALT_32": salt14,
            "TARGET_OBJECT_ID": 0x4001,
            "PAYLOAD_LEN_CRC16": 32,
        },
    )
    vectors["profile_vectors"]["14_assistive_cards_for_all"] = {
        "token_hex": tok14,
        "valid_context": {"schema_id_crc32": schema14, "urgency_tier": 0, "holder_pin": "caregiver-9482"},
        "expected_valid": True,
        "expected_polyamoric_state": "GREEN_ALL_CLEAR",
    }

    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(vectors, f, indent=2)
    return vectors


if __name__ == "__main__":
    vecs = export_cross_port_hex_vectors()
    print(f"[+] Exported cross-port hex vectors ({len(vecs['profile_vectors'])} profiles) -> master/btlc/vectors/btlc_vectors.json")
    unittest.main(verbosity=2)
