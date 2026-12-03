# Adversarial HMAC-SHA256 Suite (`v1.0.0`)

**Zero-dependency WebCrypto `HMAC-SHA256` dual-carrier stego verifier, sequential 14-attack test lab, and brute-force work factor analyzer.**

- **Live 14-Attack Interactive Lab (GitHub Pages):** https://eyeoverthink.github.io/adversarial-hmac-suite/

## Fixes & Upgrades Over `Fraymus-V2-Adversarial-Security.html` (`GREEN`)

1. **Deterministic Sequential 14-Attack Runner (`runAll14Attacks`):** Eliminates async race conditions across Attacks 01–14; Attacks 05 (`Exact Replay`), 07 (`Truncation`), 08 (`Counter Rollback`), and 09 (`Duplicate Nonce`) enforce exact invariants and flip cleanly when `replayProtection` is toggled.
2. **Exact Attack 14 Work Factor Math:** Fixes the `0.0 years` rounding bug (`48-bit` @ $10^9$/sec accurately reports **`3.26 days` (`VULN`)** vs **`1.08e22 years`** at `128-bit`).
3. **Real Runtime SHA-256 Digest & Honest Threat Model:** Computes WebCrypto SHA-256 over actual fetched `./hmac-suite.js` bytes rather than static simulated filenames, while explicitly preserving `VULN` markers on Attacks 11–13 (client-side pre-load DOM tamper / `verify()` patching mitigated via SRI, CSP, and server/Ed25519 receipts).

## Quick Start

```bash
npm test
```
