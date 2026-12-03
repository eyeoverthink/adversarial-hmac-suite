import test from 'node:test';
import assert from 'node:assert/strict';
import {
  AdversarialHmacVerifier,
  computeBruteForceWork,
  decodeVariationSelectors,
  decodeZeroWidth,
  generateSecretKey,
  runAll14Attacks,
} from '../src/hmac-suite.js';

test('Dual-carrier Zero-Width & Variation-Selector codecs round-trip exact HMAC tokens and reject wrong key', async () => {
  const v = new AdversarialHmacVerifier({ tagBits: 128, replayProtection: true });
  const msg = 'payload-01';
  const issued = await v.issue(msg);

  const zwBytes = decodeZeroWidth(issued.zwCarrier);
  const vsBytes = decodeVariationSelectors(issued.vsCarrier);
  assert.deepEqual(zwBytes, issued.token);
  assert.deepEqual(vsBytes, issued.token);

  assert.equal((await v.verify(zwBytes, msg, { keyOverride: generateSecretKey(32) })).ok, false);
  assert.equal((await v.verify(zwBytes, msg)).ok, true);
  // Second verification of VS carrier carrying same token must fail replay protection
  assert.equal((await v.verify(vsBytes, msg)).ok, false);
});

test('runAll14Attacks at 128-bit + replayProtection=ON deterministically blocks 11 attacks & honestly flags 3 browser boundaries', async () => {
  const report = await runAll14Attacks({ tagBits: 128, replayProtection: true });
  assert.equal(report.summary.blocked, 11);
  assert.equal(report.summary.vuln, 3);
  for (const id of [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 14]) {
    assert.equal(report.results.find((r) => r.id === id).status, 'BLOCKED', `Attack ${id} should be BLOCKED`);
  }
  for (const id of [11, 12, 13]) {
    assert.equal(report.results.find((r) => r.id === id).status, 'VULN', `Attack ${id} must report honest VULN`);
  }
});

test('Disabling replayProtection cleanly flips Attack 05 & Attack 09 to VULN without stale state', async () => {
  const report = await runAll14Attacks({ tagBits: 128, replayProtection: false });
  assert.equal(report.results.find((r) => r.id === 5).status, 'VULN');
  assert.equal(report.results.find((r) => r.id === 8).status, 'VULN');
  assert.equal(report.results.find((r) => r.id === 9).status, 'VULN');
});

test('48-bit brute-force work factor accurately computes ~3.26 days (VULN) instead of 0.0 years', async () => {
  const wf48 = computeBruteForceWork(48, 1e9);
  assert.equal(wf48.weak, true);
  assert.ok(wf48.days > 3.2 && wf48.days < 3.3);
  const report48 = await runAll14Attacks({ tagBits: 48, replayProtection: true });
  assert.equal(report48.results.find((r) => r.id === 14).status, 'VULN');
  assert.ok(report48.results.find((r) => r.id === 14).detail.includes('days'));
});
