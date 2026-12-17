/** 
 * BitlifeCrisis (btlc) — Zero-Dependency JavaScript ABI Runtime (v0.1.21+)
 * 1:1 Cross-Language Parity with Python master/btlc/ (PC1 Wire Format & >BBBBI Atoms)
 */
export function hkdfSha256(ikmBytes, saltBytes, infoStr = "btlc-aead-v1", length = 32) {
  const zeroSalt = new Uint8Array(32);
  const prk = hmacSha256(saltBytes && saltBytes.length ? saltBytes : zeroSalt, ikmBytes);
  const infoBytes = new TextEncoder().encode(infoStr);
  const out = new Uint8Array(length);
  let t = new Uint8Array(0);
  let offset = 0;
  let counter = 1;
  while (offset < length) {
    const msg = new Uint8Array(t.length + infoBytes.length + 1);
    msg.set(t);
    msg.set(infoBytes, t.length);
    msg[msg.length - 1] = counter++;
    t = hmacSha256(prk, msg);
    const take = Math.min(t.length, length - offset);
    out.set(t.subarray(0, take), offset);
    offset += take;
  }
  return out;
}

const AES_SBOX = new Uint8Array([
  0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
  0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
  0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
  0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
  0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
  0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
  0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
  0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
  0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
  0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
  0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
  0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
  0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
  0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
  0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
  0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
]);
const AES_RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];
const xtime = (a) => ((a & 0x80) ? (((a << 1) ^ 0x1b) & 0xff) : ((a << 1) & 0xff));

function aes256ExpandKey(key32) {
  const w = new Uint8Array(240);
  w.set(key32);
  for (let i = 8; i < 60; i++) {
    const off = i * 4, prev = (i - 1) * 4;
    let t0 = w[prev], t1 = w[prev + 1], t2 = w[prev + 2], t3 = w[prev + 3];
    if (i % 8 === 0) {
      const nt0 = AES_SBOX[t1] ^ AES_RCON[(i >> 3) - 1];
      t1 = AES_SBOX[t2]; t2 = AES_SBOX[t3]; t3 = AES_SBOX[t0]; t0 = nt0;
    } else if (i % 8 === 4) {
      t0 = AES_SBOX[t0]; t1 = AES_SBOX[t1]; t2 = AES_SBOX[t2]; t3 = AES_SBOX[t3];
    }
    const base = (i - 8) * 4;
    w[off] = w[base] ^ t0; w[off + 1] = w[base + 1] ^ t1;
    w[off + 2] = w[base + 2] ^ t2; w[off + 3] = w[base + 3] ^ t3;
  }
  return w;
}

function aes256EncryptBlock(block16, rk) {
  const s = new Uint8Array(16);
  for (let i = 0; i < 16; i++) s[i] = block16[i] ^ rk[i];
  for (let rnd = 1; rnd <= 14; rnd++) {
    const sb = new Uint8Array(16);
    for (let i = 0; i < 16; i++) sb[i] = AES_SBOX[s[i]];
    s[0] = sb[0];  s[1] = sb[5];  s[2] = sb[10]; s[3] = sb[15];
    s[4] = sb[4];  s[5] = sb[9];  s[6] = sb[14]; s[7] = sb[3];
    s[8] = sb[8];  s[9] = sb[13]; s[10] = sb[2]; s[11] = sb[7];
    s[12] = sb[12]; s[13] = sb[1]; s[14] = sb[6]; s[15] = sb[11];
    if (rnd < 14) {
      for (let c = 0; c < 16; c += 4) {
        const a0 = s[c], a1 = s[c + 1], a2 = s[c + 2], a3 = s[c + 3];
        const t = a0 ^ a1 ^ a2 ^ a3;
        s[c] ^= t ^ xtime(a0 ^ a1); s[c + 1] ^= t ^ xtime(a1 ^ a2);
        s[c + 2] ^= t ^ xtime(a2 ^ a3); s[c + 3] ^= t ^ xtime(a3 ^ a0);
      }
    }
    const rOff = rnd * 16;
    for (let i = 0; i < 16; i++) s[i] ^= rk[rOff + i];
  }
  return s;
}

function ghash(hBytes, aad, ciphertext) {
  const vH = new DataView(hBytes.buffer, hBytes.byteOffset, 16);
  const h = (vH.getBigUint64(0, false) << 64n) | vH.getBigUint64(8, false);
  let y = 0n;
  for (const seg of [aad || new Uint8Array(0), ciphertext]) {
    const pad = seg.length % 16 === 0 ? seg : (() => {
      const p = new Uint8Array(seg.length + (16 - (seg.length % 16)));
      p.set(seg); return p;
    })();
    for (let i = 0; i < pad.length; i += 16) {
      const v = new DataView(pad.buffer, pad.byteOffset + i, 16);
      let x = y ^ ((v.getBigUint64(0, false) << 64n) | v.getBigUint64(8, false));
      let z = 0n, vv = h;
      for (let b = 127n; b >= 0n; b--) {
        if ((x >> b) & 1n) z ^= vv;
        vv = (vv & 1n) ? ((vv >> 1n) ^ 0xe1000000000000000000000000000000n) : (vv >> 1n);
      }
      y = z;
    }
  }
  let x = y ^ ((BigInt((aad ? aad.length : 0) * 8) << 64n) | BigInt(ciphertext.length * 8));
  let z = 0n, vv = h;
  for (let b = 127n; b >= 0n; b--) {
    if ((x >> b) & 1n) z ^= vv;
    vv = (vv & 1n) ? ((vv >> 1n) ^ 0xe1000000000000000000000000000000n) : (vv >> 1n);
  }
  const out = new Uint8Array(16);
  const ov = new DataView(out.buffer);
  ov.setBigUint64(0, (z >> 64n) & 0xffffffffffffffffn, false);
  ov.setBigUint64(8, z & 0xffffffffffffffffn, false);
  return out;
}

function inc32Ctr(iv16) {
  const next = new Uint8Array(iv16);
  const v = new DataView(next.buffer);
  v.setUint32(12, (v.getUint32(12, false) + 1) >>> 0, false);
  return next;
}

function aes256GcmEncrypt(key32, nonce12, plaintext, aad) {
  const rk = aes256ExpandKey(key32);
  const h = aes256EncryptBlock(new Uint8Array(16), rk);
  const j0 = new Uint8Array(16); j0.set(nonce12); j0[15] = 1;
  let ctr = inc32Ctr(j0);
  const ct = new Uint8Array(plaintext.length);
  for (let i = 0; i < plaintext.length; i += 16) {
    const stream = aes256EncryptBlock(ctr, rk);
    for (let j = i; j < Math.min(plaintext.length, i + 16); j++) ct[j] = plaintext[j] ^ stream[j - i];
    ctr = inc32Ctr(ctr);
  }
  const s = ghash(h, aad, ct);
  const j0Enc = aes256EncryptBlock(j0, rk);
  const tag = new Uint8Array(16);
  for (let i = 0; i < 16; i++) tag[i] = s[i] ^ j0Enc[i];
  return { ct, tag };
}

function aes256GcmDecrypt(key32, nonce12, ciphertext, tag16, aad) {
  const rk = aes256ExpandKey(key32);
  const h = aes256EncryptBlock(new Uint8Array(16), rk);
  const j0 = new Uint8Array(16); j0.set(nonce12); j0[15] = 1;
  const s = ghash(h, aad, ciphertext);
  const j0Enc = aes256EncryptBlock(j0, rk);
  let diff = 0;
  for (let i = 0; i < 16; i++) diff |= (s[i] ^ j0Enc[i]) ^ tag16[i];
  if (diff !== 0) throw new Error("AES-256-GCM authentication tag mismatch.");
  let ctr = inc32Ctr(j0);
  const out = new Uint8Array(ciphertext.length);
  for (let i = 0; i < ciphertext.length; i += 16) {
    const stream = aes256EncryptBlock(ctr, rk);
    for (let j = i; j < Math.min(ciphertext.length, i + 16); j++) out[j] = ciphertext[j] ^ stream[j - i];
    ctr = inc32Ctr(ctr);
  }
  return out;
}


const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    }
    table[i] = c >>> 0;
  }
  return table;
})();

export function u32(val) {
  return (Number(BigInt(val) & 0xffffffffn)) >>> 0;
}

export function hexToBytes(hex) {
  const clean = hex.trim().replace(/^0x/i, "");
  if (clean.length % 2 !== 0) throw new Error("Invalid hex string length");
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function crc32Bytes(bytes) {
  let crc = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) {
    crc = CRC32_TABLE[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

export function crc32U32(input) {
  const bytes = typeof input === "string"
    ? new TextEncoder().encode(input)
    : input instanceof Uint8Array
      ? input
      : new Uint8Array(input);
  return crc32Bytes(bytes);
}

// Pure-JS synchronous SHA-256 (FIPS 180-4) for zero-dependency sync VM parity
const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

export function sha256Bytes(msg) {
  const rotr = (x, n) => (x >>> n) | (x << (32 - n));
  const bitLen = BigInt(msg.length) * 8n;
  const padLen = ((msg.length + 8) >> 6) + 1;
  const buf = new Uint8Array(padLen * 64);
  buf.set(msg);
  buf[msg.length] = 0x80;
  const view = new DataView(buf.buffer);
  view.setBigUint64(buf.length - 8, bitLen, false);

  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
  let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
  const w = new Uint32Array(64);

  for (let offset = 0; offset < buf.length; offset += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getUint32(offset + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + temp1) >>> 0;
      d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }
  const out = new Uint8Array(32);
  const ov = new DataView(out.buffer);
  [h0, h1, h2, h3, h4, h5, h6, h7].forEach((val, idx) => ov.setUint32(idx * 4, val, false));
  return out;
}

export function sha256Trunc32(input, salt = null) {
  const raw = typeof input === "string" ? new TextEncoder().encode(input) : new Uint8Array(input);
  let payload = raw;
  if (salt !== null && salt !== undefined) {
    const sb = new Uint8Array(4);
    new DataView(sb.buffer).setUint32(0, u32(salt), false);
    payload = new Uint8Array(raw.length + 4);
    payload.set(raw);
    payload.set(sb, raw.length);
  }
  const digest = sha256Bytes(payload);
  return new DataView(digest.buffer).getUint32(0, false) >>> 0;
}

export function sha256Trunc64(input, salt = null) {
  const raw = typeof input === "string" ? new TextEncoder().encode(input) : new Uint8Array(input);
  let payload = raw;
  if (salt !== null && salt !== undefined) {
    const sb = new Uint8Array(4);
    new DataView(sb.buffer).setUint32(0, u32(salt), false);
    payload = new Uint8Array(raw.length + 4);
    payload.set(raw);
    payload.set(sb, raw.length);
  }
  const digest = sha256Bytes(payload);
  return new DataView(digest.buffer).getBigUint64(0, false);
}

export function hmacSha256(keyBytes, msgBytes) {
  const blockSize = 64;
  const k = keyBytes.length > blockSize ? sha256Bytes(keyBytes) : keyBytes;
  const oPad = new Uint8Array(blockSize).fill(0x5c);
  const iPad = new Uint8Array(blockSize).fill(0x36);
  for (let i = 0; i < k.length; i++) {
    oPad[i] ^= k[i];
    iPad[i] ^= k[i];
  }
  const inner = new Uint8Array(blockSize + msgBytes.length);
  inner.set(iPad);
  inner.set(msgBytes, blockSize);
  const innerHash = sha256Bytes(inner);
  const outer = new Uint8Array(blockSize + 32);
  outer.set(oPad);
  outer.set(innerHash, blockSize);
  return sha256Bytes(outer);
}

export function totp60sU32(secretSeed, epochSeconds) {
  const counter = BigInt(Math.floor(Number(epochSeconds) / 60));
  const msg = new Uint8Array(8);
  new DataView(msg.buffer).setBigUint64(0, counter, false);
  const key = new Uint8Array(4);
  new DataView(key.buffer).setUint32(0, u32(secretSeed), false);
  const digest = hmacSha256(key, msg);
  const offset = digest[digest.length - 1] & 0x0f;
  const code = new DataView(digest.buffer).getUint32(offset, false) & 0x7fffffff;
  return (code % 1_000_000) >>> 0;
}

const SLICE_WIDTHS = { BOOL: 1, NIBBLE: 4, BYTE: 8, WORD: 16, DOUBLE: 32, QWORD_MERGED: 64 };

export class RegisterBank {
  constructor(registerCount = 16) {
    if (registerCount < 4) throw new Error("RegisterBank requires >= 4 registers");
    this.regs = new Uint32Array(registerCount);
    this.slots = new Map();
  }

  static fromProfile(profile) {
    const rmap = profile.register_map || {};
    const bank = new RegisterBank(Number(rmap.register_count || 16));
    for (const s of rmap.slots || []) {
      const regIdx = Number(String(s.register).replace(/^R/i, ""));
      const datasize = String(s.datasize || "DOUBLE").toUpperCase();
      const width = SLICE_WIDTHS[datasize] || 32;
      const bitOffset = s.bit_offset !== undefined ? Number(s.bit_offset) : (Number(s.slice_index || 0) * (width < 32 ? width : 0));
      const bitMask = s.bit_mask !== undefined
        ? (typeof s.bit_mask === "string" ? parseInt(s.bit_mask, 16) >>> 0 : u32(s.bit_mask))
        : (width >= 32 ? 0xffffffff : (((1 << width) - 1) << bitOffset) >>> 0);

      const spec = {
        alias: s.alias,
        register: s.register,
        registerIndex: regIdx,
        registerSpan: Number(s.register_span || (datasize === "QWORD_MERGED" ? 2 : 1)),
        datasize,
        sliceIndex: Number(s.slice_index || 0),
        bitOffset,
        bitMask,
        source: s.source,
        contextKey: s.context_key || null,
        pillar: s.pillar || "META",
        immediate: s.immediate !== undefined ? s.immediate : null,
        comment: s.comment || "",
      };
      bank.slots.set(spec.alias, spec);
      if (spec.source === "CONSTANT" && spec.immediate !== null) {
        bank.writeAlias(spec.alias, spec.immediate);
      }
    }
    return bank;
  }

  readReg(idx) {
    return this.regs[idx] >>> 0;
  }

  writeReg(idx, val) {
    this.regs[idx] = u32(val);
  }

  readAlias(alias) {
    const s = this.slots.get(alias);
    if (!s) throw new Error(`Unknown register alias: ${alias}`);
    if (s.datasize === "QWORD_MERGED" || s.registerSpan === 2) {
      const hi = BigInt(this.readReg(s.registerIndex));
      const lo = BigInt(this.readReg(s.registerIndex + 1));
      return (hi << 32n) | lo;
    }
    const raw = this.readReg(s.registerIndex);
    if (s.bitMask === 0xffffffff && s.bitOffset === 0) return raw >>> 0;
    return ((raw & s.bitMask) >>> s.bitOffset) >>> 0;
  }

  writeAlias(alias, val) {
    const s = this.slots.get(alias);
    if (!s) throw new Error(`Unknown register alias: ${alias}`);
    if (s.datasize === "QWORD_MERGED" || s.registerSpan === 2) {
      const big = BigInt(val) & 0xffffffffffffffffn;
      this.writeReg(s.registerIndex, Number((big >> 32n) & 0xffffffffn));
      this.writeReg(s.registerIndex + 1, Number(big & 0xffffffffn));
      return;
    }
    const v = u32(val);
    if (s.bitMask === 0xffffffff && s.bitOffset === 0) {
      this.writeReg(s.registerIndex, v);
      return;
    }
    const cleared = (this.readReg(s.registerIndex) & (~s.bitMask >>> 0)) >>> 0;
    const shifted = ((v << s.bitOffset) & s.bitMask) >>> 0;
    this.writeReg(s.registerIndex, (cleared | shifted) >>> 0);
  }

  dumpHex() {
    const out = {};
    for (let i = 0; i < this.regs.length; i++) {
      out[`R${i}`] = `0x${this.regs[i].toString(16).padStart(8, "0")}`;
    }
    return out;
  }

  dumpAliases() {
    const out = {};
    for (const [alias, spec] of this.slots.entries()) {
      const val = this.readAlias(alias);
      out[alias] = typeof val === "bigint" ? `0x${val.toString(16).padStart(16, "0")}` : Number(val);
    }
    return out;
  }
}

const POLYSIZE_FLAGS = {
  NONE: 0,
  SYSTEM_BINDING: 1,
  TOKEN_PREPARATION: 2,
  INTERMEDIATE_STEPS: 4,
  PROVISION_PAYLOAD: 8,
  ACTIVE_USAGE: 16,
  DYNAMIC_TRAILER: 32,
  ARGORITHM_CANARY: 64,
  COMPRESSED_BODY: 128,
};

const POLYFIELD_ORDER = [
  ["NONCE_32", 1],
  ["MONOTONIC_COUNTER", 2],
  ["ISSUED_AT_EPOCH", 4],
  ["EXPIRES_AT_EPOCH", 8],
  ["WINDOW_STEP_64S", 16],
  ["MAX_USES_REMAINING", 32],
  ["ROLLING_SALT_32", 64],
  ["SESSION_EPOCH_HASH", 128],
  ["METHOD_UUID_32", 256],
  ["RULE_CHAIN_REF", 512],
  ["TARGET_OBJECT_ID", 1024],
  ["USER_REF_HASH_32", 2048],
  ["PAYLOAD_LEN_CRC16", 4096],
  ["RATE_BUCKET_LIMIT", 8192],
  ["CANARY_VECTOR_32", 16384],
  ["EXTENSION_WORDS", 32768],
];

export class PolyCrisisEnvelope {
  static pack(profile, wireWords, trailerValues = {}, masterSecret = null) {
    const env = profile.envelope || {};
    const zones = env.zones || {};
    const magic = parseInt(env.magic_hex || "4152", 16) & 0xffff;
    const useAead = (env.crypto || []).includes("AEAD_ENVELOPE");

    let sizeFlag = 0;
    for (const f of env.polysize_flags || []) {
      sizeFlag |= POLYSIZE_FLAGS[f] || 0;
    }

    let fieldMask = 0;
    const orderedTrailer = [];
    for (const [fname, bit] of POLYFIELD_ORDER) {
      if ((env.trailer_fields || []).includes(fname) || fname in trailerValues) {
        fieldMask |= bit;
        orderedTrailer.push(u32(trailerValues[fname] ?? 0));
      }
    }

    const rawWordBytes = new Uint8Array(wireWords.length * 4);
    const rwView = new DataView(rawWordBytes.buffer);
    wireWords.forEach((w, idx) => rwView.setUint32(idx * 4, u32(w), false));

    const trailerBytes = new Uint8Array(orderedTrailer.length * 4);
    const trView = new DataView(trailerBytes.buffer);
    orderedTrailer.forEach((tw, idx) => trView.setUint32(idx * 4, u32(tw), false));

    const headerPrefix = new Uint8Array(15);
    const hpView = new DataView(headerPrefix.buffer);
    hpView.setUint16(0, magic, false);
    headerPrefix[2] = sizeFlag & 0xff;
    headerPrefix[3] = (zones.system_words || 0) & 0xff;
    headerPrefix[4] = (zones.prep_words || 0) & 0xff;
    headerPrefix[5] = (zones.step_count || 0) & 0xff;
    headerPrefix[6] = (zones.provision_words || 0) & 0xff;
    headerPrefix[7] = (zones.usage_words || 0) & 0xff;
    hpView.setUint32(8, fieldMask >>> 0, false);
    hpView.setUint16(12, wireWords.length & 0xffff, false);
    headerPrefix[14] = useAead ? 0x01 : 0x00;

    let bodyBytes = rawWordBytes;
    if (useAead) {
      const secretBytes = typeof masterSecret === "string"
        ? new TextEncoder().encode(masterSecret)
        : (masterSecret || new TextEncoder().encode("btlc-default-dev-key"));
      const saltVal = u32(trailerValues.ROLLING_SALT_32 ?? trailerValues.NONCE_32 ?? 0);
      const nonceVal = u32(trailerValues.NONCE_32 ?? 0x13579bdf);
      const nonce12 = new Uint8Array(12);
      const nView = new DataView(nonce12.buffer);
      nView.setUint32(0, nonceVal, false);
      nView.setUint32(4, saltVal, false);
      nView.setUint32(8, wireWords.length >>> 0, false);

      const saltBuf = new Uint8Array(4);
      new DataView(saltBuf.buffer).setUint32(0, saltVal, false);
      const aeadKey = hkdfSha256(secretBytes, saltBuf, "btlc-aead-v1", 32);

      const aad = new Uint8Array(15 + trailerBytes.length);
      aad.set(headerPrefix);
      aad.set(trailerBytes, 15);

      const { ct, tag } = aes256GcmEncrypt(aeadKey, nonce12, rawWordBytes, aad);
      bodyBytes = new Uint8Array(12 + ct.length + 16);
      bodyBytes.set(nonce12, 0);
      bodyBytes.set(ct, 12);
      bodyBytes.set(tag, 12 + ct.length);
    }

    let modSum = 0;
    for (let i = 0; i < headerPrefix.length; i++) modSum = (modSum + headerPrefix[i]) & 0xff;
    for (let i = 0; i < bodyBytes.length; i++) modSum = (modSum + bodyBytes[i]) & 0xff;
    for (let i = 0; i < trailerBytes.length; i++) modSum = (modSum + trailerBytes[i]) & 0xff;

    const totalLen = 16 + bodyBytes.length + trailerBytes.length + 4;
    const buf = new Uint8Array(totalLen);
    buf.set(headerPrefix, 0);
    buf[15] = modSum;
    buf.set(bodyBytes, 16);
    buf.set(trailerBytes, 16 + bodyBytes.length);

    const cursor = 16 + bodyBytes.length + trailerBytes.length;
    const crc = crc32Bytes(buf.subarray(0, cursor));
    new DataView(buf.buffer).setUint32(cursor, crc, false);
    return `PC1.${bytesToHex(buf)}`;
  }

  static unpack(tokenStr, masterSecret = null) {
    try {
      const cleanHex = tokenStr.trim().replace(/^PC1\./i, "");
      const buf = hexToBytes(cleanHex);
      if (buf.length < 20) return { valid: false, reason: "ENVELOPE_TOO_SHORT" };

      const view = new DataView(buf.buffer);
      const magic = view.getUint16(0, false);
      if (magic !== 0x4152) return { valid: false, reason: "INVALID_MAGIC_0x4152" };

      // 1. Trailing IEEE-802.3 CRC32 check over bytes 0..(length-5)
      const expectedCrc = view.getUint32(buf.length - 4, false);
      const actualCrc = crc32Bytes(buf.subarray(0, buf.length - 4));
      if (expectedCrc !== actualCrc) return { valid: false, reason: "CRC32_CHECKSUM_MISMATCH" };

      // 2. Python parity: MODULO_256 over header_prefix (0..14) + payload_and_trailer (16..length-5)
      let modSum = 0;
      for (let i = 0; i < 15; i++) modSum = (modSum + buf[i]) & 0xff;
      for (let i = 16; i < buf.length - 4; i++) modSum = (modSum + buf[i]) & 0xff;
      if (modSum !== buf[15]) return { valid: false, reason: "MODULO_256_HEADER_MISMATCH" };

      const sizeFlag = buf[2];
      const zones = {
        system_words: buf[3],
        prep_words: buf[4],
        step_count: buf[5],
        provision_words: buf[6],
        usage_words: buf[7],
      };
      const fieldMask = view.getUint32(8, false);
      const wireCount = view.getUint16(12, false);
      const encFlag = buf[14];
      const useAead = (encFlag & 1) !== 0;

      const orderedNames = [];
      for (const [fname, bit] of POLYFIELD_ORDER) {
        if ((fieldMask & bit) !== 0) orderedNames.push(fname);
      }

      const trailerByteLen = orderedNames.length * 4;
      const payloadAndTrailer = buf.subarray(16, buf.length - 4);
      if (payloadAndTrailer.length < trailerByteLen) {
        return { valid: false, reason: "TRUNCATED_TRAILER" };
      }

      const bodyBytes = payloadAndTrailer.subarray(0, payloadAndTrailer.length - trailerByteLen);
      const trailerBytes = payloadAndTrailer.subarray(payloadAndTrailer.length - trailerByteLen);
      const trailerView = new DataView(trailerBytes.buffer, trailerBytes.byteOffset, trailerBytes.byteLength);
      const trailerMap = {};
      orderedNames.forEach((fname, idx) => {
        trailerMap[fname] = trailerView.getUint32(idx * 4, false);
      });

      let plainWordsBytes = bodyBytes;
      if (useAead) {
        if (bodyBytes.length < 28 + wireCount * 4) {
          return { valid: false, reason: "TRUNCATED_AEAD_BODY" };
        }
        const nonce12 = bodyBytes.subarray(0, 12);
        const ct = bodyBytes.subarray(12, bodyBytes.length - 16);
        const tag16 = bodyBytes.subarray(bodyBytes.length - 16);
        const secretBytes = typeof masterSecret === "string"
          ? new TextEncoder().encode(masterSecret)
          : (masterSecret || new TextEncoder().encode("btlc-default-dev-key"));
        const saltVal = u32(trailerMap.ROLLING_SALT_32 ?? trailerMap.NONCE_32 ?? 0);
        const saltBuf = new Uint8Array(4);
        new DataView(saltBuf.buffer).setUint32(0, saltVal, false);
        const aeadKey = hkdfSha256(secretBytes, saltBuf, "btlc-aead-v1", 32);

        const aad = new Uint8Array(15 + trailerBytes.length);
        aad.set(buf.subarray(0, 15));
        aad.set(trailerBytes, 15);
        try {
          plainWordsBytes = aes256GcmDecrypt(aeadKey, nonce12, ct, tag16, aad);
        } catch {
          return { valid: false, reason: "AEAD_TAG_TAMPER" };
        }
      }

      if (plainWordsBytes.length !== wireCount * 4) {
        return { valid: false, reason: "WIRE_WORD_COUNT_MISMATCH" };
      }

      const pwView = new DataView(plainWordsBytes.buffer, plainWordsBytes.byteOffset, plainWordsBytes.byteLength);
      const wireWords = [];
      for (let i = 0; i < wireCount; i++) {
        wireWords.push(pwView.getUint32(i * 4, false));
      }

      return {
        valid: true,
        reason: "OK",
        magic,
        sizeFlag,
        zones,
        fieldMask,
        encFlag,
        encrypted: useAead,
        wireWords,
        trailerMap,
      };
    } catch (err) {
      return { valid: false, reason: err.message };
    }
  }
}


export class BitlifeVM {
  constructor(profile) {
    this.profile = profile;
    this.bank = RegisterBank.fromProfile(profile);
    this.rawContext = new Map();
  }

  compileStepAtomHex(step) {
    const enc = step.atom_encoding || {};
    const buf = new Uint8Array(8);
    const v = new DataView(buf.buffer);
    buf[0] = (enc.b0_op_comp || 0) & 0xff;
    buf[1] = (enc.b1_shift_arith || 0) & 0xff;
    buf[2] = (enc.b2_eval_valid || 0) & 0xff;
    buf[3] = (enc.b3_reg_slice || 0) & 0xff;
    let imm = 0;
    if (step.immediate !== undefined && step.immediate !== null) {
      imm = u32(step.immediate);
    } else if (enc.u32_imm_ref !== undefined && enc.u32_imm_ref !== null) {
      if (typeof enc.u32_imm_ref === "number") {
        imm = u32(enc.u32_imm_ref);
      } else if (this.bank.slots.has(enc.u32_imm_ref)) {
        const val = this.bank.readAlias(enc.u32_imm_ref);
        imm = typeof val === "bigint" ? Number(val & 0xffffffffn) : u32(val);
      }
    }
    v.setUint32(4, imm, false);
    return bytesToHex(buf);
  }

  hydrate(wireWords, trailerMap = {}, liveContext = {}) {
    this.rawContext.clear();
    let wireIdx = 0;
    const seenRegs = new Set();
    for (const slot of this.bank.slots.values()) {
      if (slot.source === "WIRE_PAYLOAD") {
        if (slot.datasize === "QWORD_MERGED" || slot.registerSpan === 2) {
          this.bank.writeReg(slot.registerIndex, wireWords[wireIdx++] ?? 0);
          this.bank.writeReg(slot.registerIndex + 1, wireWords[wireIdx++] ?? 0);
          seenRegs.add(slot.registerIndex);
          seenRegs.add(slot.registerIndex + 1);
        } else if (!seenRegs.has(slot.registerIndex)) {
          this.bank.writeReg(slot.registerIndex, wireWords[wireIdx++] ?? 0);
          seenRegs.add(slot.registerIndex);
        }
      } else if (slot.source === "WIRE_TRAILER") {
        if (slot.pillar === "COUNTER" && "MONOTONIC_COUNTER" in trailerMap) {
          const mc = u32(trailerMap.MONOTONIC_COUNTER);
          if (!seenRegs.has(slot.registerIndex)) {
            this.bank.writeReg(slot.registerIndex, mc);
            seenRegs.add(slot.registerIndex);
          }
        } else if (slot.alias.includes("SALT") && "ROLLING_SALT_32" in trailerMap) {
          this.bank.writeAlias(slot.alias, trailerMap.ROLLING_SALT_32);
        } else if ((slot.alias.includes("TTL") || slot.alias.includes("EXPIR") || slot.alias.includes("LOCK_RELEASE") || slot.alias.includes("EPOCH")) && "EXPIRES_AT_EPOCH" in trailerMap) {
          this.bank.writeAlias(slot.alias, trailerMap.EXPIRES_AT_EPOCH);
        } else if (slot.alias.includes("WINDOW") && "WINDOW_STEP_64S" in trailerMap) {
          this.bank.writeAlias(slot.alias, trailerMap.WINDOW_STEP_64S);
        } else if (slot.alias.includes("CANARY") && "CANARY_VECTOR_32" in trailerMap) {
          this.bank.writeAlias(slot.alias, trailerMap.CANARY_VECTOR_32);
        } else if (slot.alias.includes("UUID") && "METHOD_UUID_32" in trailerMap) {
          this.bank.writeAlias(slot.alias, trailerMap.METHOD_UUID_32);
        } else if ((slot.alias.includes("PRESET") || slot.alias.includes("PROFILE") || slot.alias.includes("TARGET")) && "TARGET_OBJECT_ID" in trailerMap) {
          this.bank.writeAlias(slot.alias, trailerMap.TARGET_OBJECT_ID);
        }
      } else if (slot.source === "LIVE_CONTEXT" && slot.contextKey && slot.contextKey in liveContext && liveContext[slot.contextKey] !== null) {
        const raw = liveContext[slot.contextKey];
        this.rawContext.set(slot.alias, raw);
        if (typeof raw === "string") {
          if (/^0x[0-9a-f]+$/i.test(raw) || /^\d+$/.test(raw)) {
            this.bank.writeAlias(slot.alias, BigInt(raw));
          } else {
            this.bank.writeAlias(slot.alias, sha256Trunc32(raw));
          }
        } else {
          this.bank.writeAlias(slot.alias, raw);
        }
      }
    }
  }

  _applyTransform(transform, operandVal, saltVal, targetVal, step, liveContext) {
    const tf = String(transform || "NONE").toUpperCase().trim();
    const oAlias = step.operand_alias || step.target_alias;
    const rawKey = step.raw_context_key;

    if (tf === "NONE") return operandVal;
    if (tf === "CRC32") {
      const b = new Uint8Array(4);
      new DataView(b.buffer).setUint32(0, u32(operandVal), false);
      return BigInt(crc32U32(b));
    }
    if (tf === "SHA256_TRUNC32") {
      let rawInput;
      if (rawKey && rawKey in liveContext) {
        rawInput = liveContext[rawKey];
      } else if (this.rawContext.has(oAlias) && typeof this.rawContext.get(oAlias) === "string") {
        rawInput = this.rawContext.get(oAlias);
      } else {
        const b = new Uint8Array(4);
        new DataView(b.buffer).setUint32(0, u32(operandVal), false);
        rawInput = b;
      }
      // Python parity: vm.py always passes u32(salt_val) (0 if salt_alias omitted)
      return BigInt(sha256Trunc32(rawInput, u32(saltVal)));
    }
    if (tf === "SHA256_64" || tf === "SHA256_TRUNC64") {
      let rawInput;
      if (rawKey && rawKey in liveContext) {
        rawInput = liveContext[rawKey];
      } else if (this.rawContext.has(oAlias) && typeof this.rawContext.get(oAlias) === "string") {
        rawInput = this.rawContext.get(oAlias);
      } else {
        const b = new Uint8Array(8);
        new DataView(b.buffer).setBigUint64(0, BigInt(operandVal) & 0xffffffffffffffffn, false);
        rawInput = b;
      }
      return sha256Trunc64(rawInput, u32(saltVal));
    }
    if (tf === "HMAC_SHA256_128") {
      if (this.rawContext.has(oAlias) && typeof this.rawContext.get(oAlias) === "string") {
        return sha256Trunc64(this.rawContext.get(oAlias), u32(saltVal));
      }
      const keyBytes = new Uint8Array(4);
      new DataView(keyBytes.buffer).setUint32(0, u32(saltVal), false);
      const msgBytes = new Uint8Array(4);
      new DataView(msgBytes.buffer).setUint32(0, u32(operandVal), false);
      const mac = hmacSha256(keyBytes, msgBytes);
      return BigInt(new DataView(mac.buffer).getUint32(0, false));
    }
    if (tf === "MODULO_256") {
      const val = u32(operandVal);
      return BigInt(((val >>> 24) + ((val >>> 16) & 0xff) + ((val >>> 8) & 0xff) + (val & 0xff)) & 0xff);
    }
    if (tf === "ADD_ONE") return BigInt(u32(u32(operandVal) + 1));
    if (tf === "TOTP_60S") return BigInt(totp60sU32(u32(saltVal), u32(operandVal)));
    if (tf === "CIDR_AND") return BigInt((u32(operandVal) & u32(saltVal)) >>> 0);
    if (tf === "XOR_MASK") return BigInt((u32(operandVal) ^ u32(saltVal)) >>> 0);
    if (tf === "BIT_OR") return BigInt((u32(targetVal) | u32(operandVal)) >>> 0);
    if (tf === "SHL") return BigInt((u32(operandVal) << (u32(saltVal) & 31)) >>> 0);
    if (tf === "SHR") return BigInt((u32(operandVal) >>> (u32(saltVal) & 31)) >>> 0);
    if (tf === "ROTL" || tf === "ROTL32") {
      const v = u32(operandVal);
      const s = u32(saltVal) & 31;
      return BigInt(((v << s) | (v >>> (32 - s))) >>> 0);
    }
    if (tf === "ROTR" || tf === "ROTR32") {
      const v = u32(operandVal);
      const s = u32(saltVal) & 31;
      return BigInt(((v >>> s) | (v << (32 - s))) >>> 0);
    }
    if (tf === "ADD_MOD32") return BigInt(u32(u32(targetVal) + u32(operandVal)));
    if (tf === "SUB_MOD32") return BigInt(u32(u32(targetVal) - u32(operandVal)));
    throw new Error(`Unknown VM transform '${transform}'.`);
  }

  evaluateStep(step, liveContext = {}) {
    const tAlias = step.target_alias;
    const oAlias = step.operand_alias || tAlias;
    const sAlias = step.salt_alias;
    const transform = String(step.transform || "NONE");
    const tfUpper = transform.toUpperCase();
    const lex = step.lexicon || {};

    const targetVal = BigInt(this.bank.readAlias(tAlias));
    const operandVal = BigInt(this.bank.readAlias(oAlias));
    const saltVal = sAlias ? BigInt(this.bank.readAlias(sAlias)) : 0n;

    const aluTransforms = new Set([
      "CIDR_AND", "XOR_MASK", "BIT_OR", "SHL", "SHR",
      "ROTL", "ROTR", "ROTL32", "ROTR32", "ADD_MOD32", "SUB_MOD32", "ADD_ONE",
    ]);
    const hasComparator =
      ("Compares" in lex || "Operators" in lex || "Evaluation" in lex) &&
      !aluTransforms.has(tfUpper);

    if (tfUpper !== "NONE" && !hasComparator) {
      const computed = this._applyTransform(transform, operandVal, saltVal, targetVal, step, liveContext);
      this.bank.writeAlias(tAlias, computed);
      return true;
    }

    const lhs =
      tfUpper !== "NONE"
        ? this._applyTransform(transform, operandVal, saltVal, targetVal, step, liveContext)
        : targetVal;
    const hasImm = "immediate" in step && step.immediate !== undefined && step.immediate !== null;
    const rhs = hasImm ? BigInt(step.immediate) : operandVal;

    const op = lex.Operators || "";
    const cmpOp = lex.Compares || "";
    const evalOp = lex.Evaluation || "";
    const shiftOp = lex.Shifts || "";
    const arithOp = lex.Arithmics || "";

    if (arithOp && !op && !cmpOp) {
      const a = u32(lhs);
      const b = u32(rhs);
      if (arithOp === "ADD") { this.bank.writeAlias(tAlias, u32(a + b)); return true; }
      if (arithOp === "INC" || arithOp === "UP") { this.bank.writeAlias(tAlias, u32(a + 1)); return true; }
      if (arithOp === "SUB") { this.bank.writeAlias(tAlias, u32(a - b)); return true; }
      if (arithOp === "DEC" || arithOp === "DOWN") { this.bank.writeAlias(tAlias, u32(a - 1)); return true; }
      if (arithOp === "MULTIPLY") { this.bank.writeAlias(tAlias, u32(BigInt(a) * BigInt(b))); return true; }
      if (arithOp === "DIVIDE") { if (b === 0) return false; this.bank.writeAlias(tAlias, Math.floor(a / b) >>> 0); return true; }
    }

    if (shiftOp === "AND" && !op && !cmpOp) {
      const masked = (u32(lhs) & u32(rhs)) >>> 0;
      if (evalOp === "ZERO") return masked === 0;
      if (evalOp === "NON") return masked !== 0;
      return masked === u32(rhs);
    }

    if (cmpOp === "NOT_EQUAL" || cmpOp === "APART" || cmpOp === "DIFFERENT" || op === "OUT") return lhs !== rhs;
    if (cmpOp === "GREATER" || evalOp === "HIGHER" || evalOp === "ABOVE") return lhs > rhs;
    if (cmpOp === "LESS" || evalOp === "LOWER" || evalOp === "BELOW") return lhs < rhs;
    if (cmpOp === "GREATER_EQUAL") return lhs >= rhs;
    if (cmpOp === "LESS_EQUAL") return lhs <= rhs;

    if (op === "MIN") return evalOp === "ABOVE" && step.strict ? lhs > rhs : lhs >= rhs;
    if (op === "MAX") return evalOp === "BELOW" && step.strict ? lhs < rhs : lhs <= rhs;
    if (op === "BIGGER") return evalOp === "EQUAL" ? lhs >= rhs : lhs > rhs;
    if (op === "LESSER") return evalOp === "EQUAL" ? lhs <= rhs : lhs < rhs;
    if (op === "INCLUDES") return ((u32(lhs) & u32(rhs)) >>> 0) === u32(rhs);
    if (op === "EXCLUDES") return ((u32(lhs) & u32(rhs)) >>> 0) === 0;
    if (op === "BETWEEN") {
      const hi = sAlias ? saltVal : rhs;
      return lhs >= rhs && lhs <= hi;
    }
    if (evalOp === "ZERO") return lhs === 0n;
    if (evalOp === "NON") return lhs !== 0n;

    return lhs === rhs;
  }

  execute(liveContext = {}) {
    const trace = [];
    const failedBranches = [];
    const pipelines = this.profile.execution_pipelines || [];
    const primaryPipelines = pipelines.filter((p) => (p.group_mode || "CHAIN_ALL") !== "OPTIONAL_FALLBACK");
    const pipelineById = new Map(pipelines.map((p) => [p.pipeline_id, p]));

    for (const pipe of primaryPipelines) {
      const groupMode = pipe.group_mode || "CHAIN_ALL";
      const steps = pipe.steps || [];
      let passedSteps = 0;

      for (const step of steps) {
        const atomHex = this.compileStepAtomHex(step);
        const ok = this.evaluateStep(step, liveContext);
        trace.push({
          pipeline_id: pipe.pipeline_id,
          step_id: step.step_id,
          atom_hex: atomHex,
          transform: step.transform || "NONE",
          passed: ok,
        });
        if (ok) passedSteps++;
        else if (groupMode === "CHAIN_ALL") break;
      }

      const pipeOk =
        groupMode === "CHAIN_ANY"
          ? passedSteps >= 1
          : groupMode === "CHAIN_QUORUM"
            ? passedSteps >= Number(pipe.quorum_min || 1)
            : passedSteps === steps.length;

      if (!pipeOk) {
        failedBranches.push(pipe.on_fail_branch || "DEFAULT_DEFLECT");
      }
    }

    const branches = this.profile.failure_branches || {};
    const ratchet = this.profile.ratchet_and_state || {};

    if (failedBranches.length === 0) {
      this.bank.writeReg(0, 1);
      return {
        valid: true,
        vm_state: "State.FREE",
        polyamoric_state: "GREEN_ALL_CLEAR",
        action_code: "ALLOW",
        triggered_branch: null,
        trace,
        registers: this.bank.dumpHex(),
        aliases: this.bank.dumpAliases(),
      };
    }

    let activeBranchKey =
      failedBranches.length === primaryPipelines.length &&
      primaryPipelines.length > 1 &&
      ratchet.compound_all_fail_branch
        ? ratchet.compound_all_fail_branch
        : failedBranches[0];

    const defaultDeflect = {
      action_code: "HONEY_SNARE",
      vm_state: "State.DEFLECT",
      polyamoric_state: "HONEY_SNARE_DEFLECT",
    };
    let br = branches[activeBranchKey] || branches.DEFAULT_DEFLECT || defaultDeflect;

    // Run OPTIONAL_FALLBACK pipeline if declared by the triggered failure branch
    if (br.fallback_pipeline && pipelineById.has(br.fallback_pipeline)) {
      const fbPipe = pipelineById.get(br.fallback_pipeline);
      const fbSteps = fbPipe.steps || [];
      let fbPassed = 0;
      for (const st of fbSteps) {
        const ok = this.evaluateStep(st, liveContext);
        trace.push({
          pipeline_id: fbPipe.pipeline_id,
          step_id: st.step_id,
          atom_hex: this.compileStepAtomHex(st),
          transform: st.transform || "NONE",
          passed: ok,
        });
        if (ok) fbPassed++;
      }
      const fbOk = fbPassed === fbSteps.length;
      activeBranchKey = fbOk ? (fbPipe.on_pass_action || "Grants.GRANT") : (fbPipe.on_fail_branch || activeBranchKey);
      if (activeBranchKey in branches) {
        br = branches[activeBranchKey] || branches.DEFAULT_DEFLECT || defaultDeflect;
      } else if (fbOk) {
        this.bank.writeReg(0, 1);
        return {
          valid: true,
          vm_state: "State.FREE",
          polyamoric_state: "GREEN_ALL_CLEAR",
          action_code: "ALLOW_FALLBACK",
          triggered_branch: null,
          trace,
          registers: this.bank.dumpHex(),
          aliases: this.bank.dumpAliases(),
        };
      }
    }

    const vmState = br.vm_state || "State.DEFLECT";
    const defaultPoly =
      vmState === "State.DETAINED"
        ? "ORANGE_DRIFT_WARN"
        : vmState === "State.FREE"
          ? "GREEN_ALL_CLEAR"
          : "HONEY_SNARE_DEFLECT";
    this.bank.writeReg(0, 0);

    return {
      valid: false,
      vm_state: vmState,
      polyamoric_state: br.polyamoric_state || defaultPoly,
      action_code: br.action_code || activeBranchKey,
      triggered_branch: activeBranchKey,
      trace,
      registers: this.bank.dumpHex(),
      aliases: this.bank.dumpAliases(),
    };
  }
}




export class PolyAmoric {
  static COLORS = {
    GREEN_ALL_CLEAR: "#198754",
    ORANGE_DRIFT_WARN: "#fd7e14",
    RED_LOCK_BREACH: "#dc3545",
    HONEY_SNARE_DEFLECT: "#6f42c1",
  };

  static evaluateBgpChain({ prevCounter, nextCounter, downCounter, scale, prevAsn, nextAsn }) {
    if (((nextCounter + downCounter) % scale) !== (scale - 1)) {
      return {
        state: "RED_LOCK_BREACH",
        color_hex: this.COLORS.RED_LOCK_BREACH,
        detail: "Mirror counter invariant broken",
      };
    }
    if (nextCounter <= prevCounter) {
      return {
        state: "RED_LOCK_BREACH",
        color_hex: this.COLORS.RED_LOCK_BREACH,
        detail: "Counter reversed or stalled",
      };
    }
    if (u32(nextAsn) === u32(prevAsn + 1)) {
      return {
        state: "GREEN_ALL_CLEAR",
        color_hex: this.COLORS.GREEN_ALL_CLEAR,
        detail: "Counter incremented & next_asn == prev_asn + 1",
      };
    }
    return {
      state: "ORANGE_DRIFT_WARN",
      color_hex: this.COLORS.ORANGE_DRIFT_WARN,
      detail: "Counter valid, ASN chain drifted",
    };
  }
}

export class PolyPerpetual {
  static mutateSalt(baseSalt, contextSeed, counterUp, epochSeconds) {
    const minuteBucket = Math.floor(Number(epochSeconds) / 60);
    return u32((u32(baseSalt) ^ u32(contextSeed) ^ u32(counterUp) ^ u32(minuteBucket)) >>> 0);
  }

  static step(tokenHex, profile, liveContext = {}) {
    const nowEpoch = Math.floor(Number(liveContext.now_epoch ?? Date.now() / 1000));
    const decoded = PolyCrisisEnvelope.unpack(tokenHex);
    if (!decoded.valid) {
      const def = (profile.failure_branches || {}).DEFAULT_DEFLECT || {};
      return {
        valid: false,
        vm_state: def.vm_state || "State.DEFLECT",
        polyamoric_state: def.polyamoric_state || "HONEY_SNARE_DEFLECT",
        action_code: def.action_code || decoded.reason,
        next_token: null,
        registers: {},
        aliases: {},
        trace: [],
      };
    }

    const vm = new BitlifeVM(profile);
    vm.hydrate(decoded.wireWords, decoded.trailerMap, liveContext);
    const res = vm.execute(liveContext);

    if (!res.valid) {
      const branches = profile.failure_branches || {};
      const branch = branches[res.triggered_branch] || branches.DEFAULT_DEFLECT || {};
      const actionStr = String(res.action_code || branch.action_code || res.triggered_branch || "").toUpperCase();
      if (branch.polyamoric_state) {
        res.polyamoric_state = branch.polyamoric_state;
      } else if (actionStr.includes("HONEY") || actionStr.includes("SNARE")) {
        res.polyamoric_state = "HONEY_SNARE_DEFLECT";
      } else if (res.vm_state === "State.DETAINED" || actionStr.includes("DETAIN") || actionStr.includes("DRIFT") || actionStr.includes("REVIEW")) {
        res.polyamoric_state = "ORANGE_DRIFT_WARN";
      }
    }

    const ratchet = profile.ratchet_and_state || {};
    let nextToken = null;

    if (res.valid && ratchet.emit_next_token) {
      const scale = Number(ratchet.counter_scale || 65536);
      const upAlias = ratchet.up_counter_alias;
      const downAlias = ratchet.down_counter_alias;
      const saltAlias = ratchet.salt_alias;

      const curUp = upAlias && vm.bank.slots.has(upAlias) ? Number(vm.bank.readAlias(upAlias)) : 0;
      const nextUp = (curUp + 1) % scale;
      const nextDown = (scale - 1) - nextUp;

      if (upAlias && vm.bank.slots.has(upAlias)) vm.bank.writeAlias(upAlias, nextUp);
      if (downAlias && vm.bank.slots.has(downAlias)) vm.bank.writeAlias(downAlias, nextDown);

      const curSalt =
        saltAlias && vm.bank.slots.has(saltAlias)
          ? Number(vm.bank.readAlias(saltAlias))
          : decoded.trailerMap.ROLLING_SALT_32 || 0;
      const ctxSeed = Object.keys(liveContext).length ? crc32U32(JSON.stringify(liveContext)) : 0xa5a55a5a;
      const nextSalt = this.mutateSalt(curSalt, ctxSeed, nextUp, nowEpoch);
      if (saltAlias && vm.bank.slots.has(saltAlias)) vm.bank.writeAlias(saltAlias, nextSalt);

      const nextTrailer = { ...decoded.trailerMap };
      if ("MONOTONIC_COUNTER" in nextTrailer) {
        nextTrailer.MONOTONIC_COUNTER = ((nextUp & 0xffff) << 16) | (nextDown & 0xffff);
      }
      if ("ROLLING_SALT_32" in nextTrailer) {
        nextTrailer.ROLLING_SALT_32 = nextSalt;
      }
      nextToken = PolyCrisisEnvelope.pack(profile, decoded.wireWords, nextTrailer);
    }

    return { ...res, decoded, next_token: nextToken };
  }
}
