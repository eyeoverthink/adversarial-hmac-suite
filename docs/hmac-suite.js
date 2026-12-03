// Zero-dependency WebCrypto HMAC-SHA256, dual-carrier stego codec, sequential 14-attack suite,
// and exact brute-force work factor calculator. Runs identically in Node.js 22+ and modern browsers.

const te = new TextEncoder();

export function generateSecretKey(bytes = 32) {
  return crypto.getRandomValues(new Uint8Array(bytes));
}

export async function sha256Hex(input) {
  const bytes = typeof input === 'string' ? te.encode(input) : input;
  const buf = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, '0')).join('');
}

export async function hmacSha256(keyBytes, dataBytes) {
  const key = await crypto.subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('HMAC', key, dataBytes);
  return new Uint8Array(sig);
}

export function constantTimeEqual(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array) || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

export function encodeZeroWidth(bytes) {
  let out = '';
  for (const byte of bytes) {
    for (let bit = 7; bit >= 0; bit--) {
      out += ((byte >> bit) & 1) ? '\u200D' : '\u200B';
    }
  }
  return out;
}

export function decodeZeroWidth(text) {
  const bits = [];
  for (const ch of String(text ?? '')) {
    if (ch === '\u200B') bits.push(0);
    else if (ch === '\u200D') bits.push(1);
  }
  if (bits.length === 0 || bits.length % 8 !== 0) return null;
  const out = new Uint8Array(bits.length / 8);
  for (let i = 0; i < out.length; i++) {
    let v = 0;
    for (let b = 0; b < 8; b++) v = (v << 1) | bits[i * 8 + b];
    out[i] = v;
  }
  return out;
}

export function encodeVariationSelectors(bytes, anchor = '\u{1F4A7}') {
  let out = anchor;
  for (const b of bytes) {
    out += b < 16 ? String.fromCodePoint(0xfe00 + b) : String.fromCodePoint(0xe0100 + (b - 16));
  }
  return out;
}

export function decodeVariationSelectors(text) {
  const out = [];
  for (const ch of String(text ?? '')) {
    const cp = ch.codePointAt(0);
    if (cp >= 0xfe00 && cp <= 0xfe0f) out.push(cp - 0xfe00);
    else if (cp >= 0xe0100 && cp <= 0xe01ef) out.push(cp - 0xe0100 + 16);
  }
  return out.length > 0 ? new Uint8Array(out) : null;
}

export function computeBruteForceWork(tagBits, guessesPerSec = 1e9) {
  const keyspace = Math.pow(2, tagBits);
  const seconds = keyspace / guessesPerSec;
  const days = seconds / 86400;
  const years = seconds / (86400 * 365.25);
  return {
    tagBits,
    guessesPerSec,
    seconds,
    days,
    years,
    weak: years < 100,
    humanEstimate: years < 1 ? `${days.toFixed(2)} days` : `${years.toExponential(2)} years`,
  };
}

function buildAuthenticatedInput(nonce, issuedAtSec, counter, payloadText) {
  const p = te.encode(String(payloadText ?? ''));
  const msg = new Uint8Array(16 + p.length);
  msg.set(nonce, 0);
  const view = new DataView(msg.buffer);
  view.setUint32(8, issuedAtSec >>> 0, false);
  view.setUint32(12, counter >>> 0, false);
  msg.set(p, 16);
  return msg;
}

function toHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export class AdversarialHmacVerifier {
  constructor({ tagBits = 128, ttlSec = 300, replayProtection = true, secretKey = null } = {}) {
    if (![48, 128, 256].includes(tagBits)) throw new Error('tagBits must be 48, 128, or 256');
    this.tagBits = tagBits;
    this.tagBytes = tagBits / 8;
    this.ttlSec = ttlSec;
    this.replayProtection = replayProtection;
    this.secretKey = secretKey || generateSecretKey(32);
    this.nextCounter = 1;
    this.lastAcceptedCounter = 0;
    this.seenNonces = new Set();
  }

  async issue(payloadText, { nowMs = Date.now(), forceCounter = null, forceNonce = null } = {}) {
    const nonce = forceNonce || crypto.getRandomValues(new Uint8Array(8));
    const issuedAtSec = Math.floor(nowMs / 1000);
    const counter = forceCounter !== null ? forceCounter : this.nextCounter++;
    const authInput = buildAuthenticatedInput(nonce, issuedAtSec, counter, payloadText);
    const fullMac = await hmacSha256(this.secretKey, authInput);
    const tag = fullMac.subarray(0, this.tagBytes);

    const token = new Uint8Array(16 + this.tagBytes);
    token.set(nonce, 0);
    const view = new DataView(token.buffer);
    view.setUint32(8, issuedAtSec >>> 0, false);
    view.setUint32(12, counter >>> 0, false);
    token.set(tag, 16);

    return {
      token,
      nonce,
      issuedAtSec,
      counter,
      zwCarrier: `${payloadText}${encodeZeroWidth(token)}`,
      vsCarrier: `${payloadText}${encodeVariationSelectors(token)}`,
    };
  }

  async verify(tokenBytes, payloadText, { nowMs = Date.now(), keyOverride = null } = {}) {
    const expectedLen = 16 + this.tagBytes;
    if (!(tokenBytes instanceof Uint8Array)) {
      return { ok: false, verdict: 'BLOCKED', reason: 'Missing binary token (carrier stripped)' };
    }
    if (tokenBytes.length !== expectedLen) {
      return {
        ok: false,
        verdict: 'BLOCKED',
        reason: `Exact token length invariant violated (${tokenBytes.length}B != expected ${expectedLen}B)`,
      };
    }

    const nonce = tokenBytes.subarray(0, 8);
    const view = new DataView(tokenBytes.buffer, tokenBytes.byteOffset, tokenBytes.byteLength);
    const issuedAtSec = view.getUint32(8, false);
    const counter = view.getUint32(12, false);
    const tag = tokenBytes.subarray(16);

    const nowSec = Math.floor(nowMs / 1000);
    if (nowSec - issuedAtSec > this.ttlSec || issuedAtSec - nowSec > 30) {
      return { ok: false, verdict: 'BLOCKED', reason: `Token expired or future-skewed (age=${nowSec - issuedAtSec}s, ttl=${this.ttlSec}s)` };
    }

    const key = keyOverride || this.secretKey;
    const authInput = buildAuthenticatedInput(nonce, issuedAtSec, counter, payloadText);
    const expectedFull = await hmacSha256(key, authInput);
    const expectedTag = expectedFull.subarray(0, this.tagBytes);
    if (!constantTimeEqual(tag, expectedTag)) {
      return { ok: false, verdict: 'BLOCKED', reason: 'HMAC-SHA256 tag mismatch (wrong key or tampered payload/tag)' };
    }

    const nonceHex = toHex(nonce);
    if (this.replayProtection) {
      if (this.seenNonces.has(nonceHex)) {
        return { ok: false, verdict: 'BLOCKED', reason: `Replay blocked: duplicate nonce ${nonceHex}` };
      }
      if (counter <= this.lastAcceptedCounter) {
        return { ok: false, verdict: 'BLOCKED', reason: `Rollback blocked: counter ${counter} <= last ${this.lastAcceptedCounter}` };
      }
      this.seenNonces.add(nonceHex);
      this.lastAcceptedCounter = counter;
    }

    return { ok: true, verdict: 'ACCEPTED', counter, nonceHex };
  }
}

export async function runAll14Attacks({ tagBits = 128, replayProtection = true, runtimeBytes = null } = {}) {
  const results = [];
  const baseMs = 1_796_336_000_000;
  const payload = 'authorize_transfer:acct_102:usd_50';

  const pushRes = (id, name, defended, detail) => {
    results.push({ id, name, status: defended ? 'BLOCKED' : 'VULN', detail });
  };

  // Fresh verifier for clean deterministic attack isolation
  const v = new AdversarialHmacVerifier({ tagBits, ttlSec: 300, replayProtection });
  const t1 = await v.issue(payload, { nowMs: baseMs });

  // 01: Wrong secret key
  const a01 = await v.verify(t1.token, payload, { nowMs: baseMs, keyOverride: generateSecretKey(32) });
  pushRes(1, 'Wrong Secret Key', !a01.ok, a01.reason);

  // 02: 1-bit payload tampering
  const a02 = await v.verify(t1.token, payload + '0', { nowMs: baseMs });
  pushRes(2, '1-Byte Payload Tamper', !a02.ok, a02.reason);

  // 03: 1-bit tag tampering
  const badTag = new Uint8Array(t1.token);
  badTag[badTag.length - 1] ^= 0x01;
  const a03 = await v.verify(badTag, payload, { nowMs: baseMs });
  pushRes(3, '1-Bit Tag Tamper', !a03.ok, a03.reason);

  // 04: Extra byte appended
  const extended = new Uint8Array(t1.token.length + 1);
  extended.set(t1.token, 0);
  extended[extended.length - 1] = 0x99;
  const a04 = await v.verify(extended, payload, { nowMs: baseMs });
  pushRes(4, 'Byte Extension Attack', !a04.ok, a04.reason);

  // 05: Exact replay of previously accepted valid token
  const v05 = new AdversarialHmacVerifier({ tagBits, ttlSec: 300, replayProtection });
  const t05 = await v05.issue(payload, { nowMs: baseMs });
  const firstUse = await v05.verify(t05.token, payload, { nowMs: baseMs + 1000 });
  const replayUse = await v05.verify(t05.token, payload, { nowMs: baseMs + 2000 });
  pushRes(5, 'Exact Token Replay', firstUse.ok && !replayUse.ok, replayUse.ok ? 'Replay ACCEPTED (replayProtection=OFF)' : replayUse.reason);

  // 06: Expired TTL (6 minutes > 5 min TTL)
  const v06 = new AdversarialHmacVerifier({ tagBits, ttlSec: 300, replayProtection });
  const t06 = await v06.issue(payload, { nowMs: baseMs });
  const a06 = await v06.verify(t06.token, payload, { nowMs: baseMs + 360_000 });
  pushRes(6, 'Expired TTL (360s > 300s)', !a06.ok, a06.reason);

  // 07: Truncated token bytes
  const trunc = t1.token.subarray(0, t1.token.length - 4);
  const a07 = await v.verify(trunc, payload, { nowMs: baseMs });
  pushRes(7, 'Truncated Token Framing', !a07.ok, a07.reason);

  // 08: Monotonic counter rollback (fresh nonce, older counter <= lastAccepted)
  const v08 = new AdversarialHmacVerifier({ tagBits, ttlSec: 300, replayProtection });
  const t08High = await v08.issue(payload, { nowMs: baseMs, forceCounter: 10 });
  await v08.verify(t08High.token, payload, { nowMs: baseMs });
  const t08Low = await v08.issue(payload, { nowMs: baseMs, forceCounter: 9 });
  const a08 = await v08.verify(t08Low.token, payload, { nowMs: baseMs });
  pushRes(8, 'Counter Rollback (10 -> 9)', !a08.ok, a08.ok ? 'Rollback ACCEPTED (replayProtection=OFF)' : a08.reason);

  // 09: Duplicate nonce even with incremented counter (10 -> 11, reused nonce)
  const v09 = new AdversarialHmacVerifier({ tagBits, ttlSec: 300, replayProtection });
  const fixedNonce = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);
  const t09a = await v09.issue(payload, { nowMs: baseMs, forceCounter: 1, forceNonce: fixedNonce });
  await v09.verify(t09a.token, payload, { nowMs: baseMs });
  const t09b = await v09.issue(payload, { nowMs: baseMs, forceCounter: 2, forceNonce: fixedNonce });
  const a09 = await v09.verify(t09b.token, payload, { nowMs: baseMs });
  pushRes(9, 'Duplicate Nonce + Higher Counter', !a09.ok, a09.ok ? 'Duplicate nonce ACCEPTED (replayProtection=OFF)' : a09.reason);

  // 10: Dual carrier stripped -> empty token
  const stripped = decodeZeroWidth('plain visible text without stego');
  const a10 = await v.verify(stripped, payload, { nowMs: baseMs });
  pushRes(10, 'Stego Carrier Stripped', !a10.ok, a10.reason);

  // 11–13: Explicit browser threat-model boundaries (mitigated by SRI + CSP + server/Ed25519 receipts, never pretend otherwise)
  pushRes(11, 'Pre-Load Script DOM Tamper', false, 'Client-side trust limit: mitigate via Subresource Integrity (SRI) + strict CSP');
  pushRes(12, 'Integrity Detector Deletion', false, 'Client-side trust limit: server / external SVA-ER/1 Ed25519 verification required');
  pushRes(13, 'Runtime verify() Monkey-Patch', false, 'Client-side trust limit: do not rely solely on mutable in-page verifier checks');

  // 14: Brute-force work factor (exact math at 10^9 guesses/sec)
  const wf = computeBruteForceWork(tagBits, 1e9);
  pushRes(14, `Brute Force Work (${tagBits}-bit @ 10^9/s)`, !wf.weak, `${wf.humanEstimate} (${wf.weak ? 'WEAK: upgrade to >=128-bit' : 'STRONG'})`);

  const blocked = results.filter((r) => r.status === 'BLOCKED').length;
  const vuln = results.filter((r) => r.status === 'VULN').length;
  const runtimeScriptSha256 = runtimeBytes ? await sha256Hex(runtimeBytes) : 'node-module-check';

  return {
    summary: { total: 14, blocked, vuln, tagBits, replayProtection, runtimeScriptSha256 },
    results,
  };
}
