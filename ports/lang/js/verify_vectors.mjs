import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { u32, sha256Trunc32, crc32U32, PolyPerpetual } from "./btlc.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const masterDir = path.resolve(__dirname, "../../../master");
const vecPath = path.join(masterDir, "btlc/vectors/btlc_vectors.json");

const vectors = JSON.parse(fs.readFileSync(vecPath, "utf8"));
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

// 1. Primitive checks
const p = vectors.primitives;
check("u32_add_wrap", `0x${u32(0xffffffff + 2).toString(16).toUpperCase().padStart(8, "0")}`, p.u32_add_wrap.expected);
check("sha256_trunc32_alice", `0x${sha256Trunc32("alice", 0xdeadbeef).toString(16).toUpperCase().padStart(8, "0")}`, p.sha256_trunc32_alice.expected);
check("crc32_esp32", `0x${crc32U32("ESP32-S3-EFUSE-00112233").toString(16).toUpperCase().padStart(8, "0")}`, p.crc32_esp32.expected);

// 2. Profile vector checks
for (const [profileId, vec] of Object.entries(vectors.profile_vectors || {})) {
  const profFile = path.join(masterDir, "btlc/templates", `${profileId}.json`);
  const profile = JSON.parse(fs.readFileSync(profFile, "utf8"));
  const res = PolyPerpetual.step(vec.token_hex, profile, vec.valid_context);
  if (res.valid !== vec.expected_valid) {
    console.error(`[TRACE ${profileId}]`, JSON.stringify(res.trace));
  }
  check(`${profileId}.valid`, res.valid, vec.expected_valid);
  if (vec.expected_vm_state) check(`${profileId}.vm_state`, res.vm_state, vec.expected_vm_state);
  if (vec.expected_polyamoric_state) check(`${profileId}.polyamoric_state`, res.polyamoric_state, vec.expected_polyamoric_state);
}

console.log(`\nSummary: ${passed} passed, ${failed} failed`);
process.exit(failed > 0 ? 1 : 0);
