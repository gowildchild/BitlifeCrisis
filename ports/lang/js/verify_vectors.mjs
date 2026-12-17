import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { PolyPerpetual, crc32U32, sha256Trunc32, u32 } from "./btlc.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "../../..");
const masterDir = path.join(repoRoot, "master");
const defaultVectors = path.join(masterDir, "btlc/vectors/btlc_vectors.json");
const vectorPath = process.argv[2] ? path.resolve(process.cwd(), process.argv[2]) : defaultVectors;

const vectors = JSON.parse(fs.readFileSync(vectorPath, "utf8"));
let passed = 0;
let failed = 0;

function check(label, actual, expected) {
  if (actual === expected) {
    console.log(`[PASS] ${label}: ${actual}`);
    passed++;
  } else {
    console.error(`[FAIL] ${label}: got ${actual}, expected ${expected}`);
    failed++;
  }
}

function fmtHex32(val) {
  return typeof val === "string" && val.startsWith("0x")
    ? val.toUpperCase()
    : `0x${u32(val).toString(16).toUpperCase().padStart(8, "0")}`;
}

// 1. Primitive checks
const p = vectors.primitives || {};
if (p.u32_add_wrap !== undefined) {
  const exp = typeof p.u32_add_wrap === "object" ? p.u32_add_wrap.expected : fmtHex32(p.u32_add_wrap);
  check("u32_add_wrap", fmtHex32(0xffffffff + 2), exp);
}
if (p.sha256_trunc32_alice !== undefined) {
  const isObj = typeof p.sha256_trunc32_alice === "object";
  const exp = isObj ? p.sha256_trunc32_alice.expected : fmtHex32(p.sha256_trunc32_alice);
  const actual = isObj && p.sha256_trunc32_alice.salt !== undefined
    ? sha256Trunc32("alice", p.sha256_trunc32_alice.salt)
    : isObj
      ? sha256Trunc32("alice", 0xdeadbeef)
      : sha256Trunc32("alice");
  check("sha256_trunc32_alice", fmtHex32(actual), exp);
}

if (p.crc32_esp32 !== undefined) {
  const exp = typeof p.crc32_esp32 === "object" ? p.crc32_esp32.expected : fmtHex32(p.crc32_esp32);
  check("crc32_esp32", fmtHex32(crc32U32("ESP32-S3-EFUSE-00112233")), exp);
}

// 2. Profile vector checks
for (const [profileId, vec] of Object.entries(vectors.profile_vectors || {})) {
  const tplFile = vec.template_file || `${profileId}.json`;
  const profFile = path.join(masterDir, "btlc/templates", tplFile);
  const profile = JSON.parse(fs.readFileSync(profFile, "utf8"));
  const res = PolyPerpetual.step(vec.token_hex, profile, vec.valid_context);

  if (res.valid !== vec.expected_valid) {
    console.error(`[TRACE ${profileId}]`, JSON.stringify(res.trace));
  }
  check(`${profileId}.valid`, res.valid, vec.expected_valid);
  if (vec.expected_vm_state) check(`${profileId}.vm_state`, res.vm_state, vec.expected_vm_state);
  if (vec.expected_polyamoric_state) check(`${profileId}.polyamoric_state`, res.polyamoric_state, vec.expected_polyamoric_state);

  const actualNext = res.next_token ?? res.next_token_hex;
  if (vec.next_token_hex && actualNext) {
    check(`${profileId}.next_token_prefix`, actualNext.startsWith("PC1."), true);
  }

  // Verify drift_context matches Python's drift outcome (false for gated profiles, true for open profiles)
  if (vec.drift_context && Object.keys(vec.drift_context).length > 0) {
    const driftRes = PolyPerpetual.step(vec.token_hex, profile, vec.drift_context);
    const expectedDriftValid = vec.drift_expected_valid ?? false;
    check(`${profileId}.drift_rejected`, driftRes.valid, expectedDriftValid);
  }
}

console.log(`\nSummary (${path.basename(vectorPath)}): ${passed} passed, ${failed} failed`);
process.exit(failed > 0 ? 1 : 0);
