# RSA From Scratch

Live demo: https://obitouchiha930.github.io/rsa-from-scratch/

A small, self-contained educational RSA demo built with plain HTML/CSS/JavaScript (native `BigInt`, no crypto libraries). It generates RSA keys, encrypts/decrypts messages, and demonstrates a Pollard rho factorization attack on small keys. The core math is implemented by hand in the browser.

**Live usage:** open `index.html` in a browser (or serve the folder locally and open it).

> **Warning:** This is **educational textbook RSA**. It uses **no padding** and is **NOT secure for real use**. Do not use it to protect real data.

## What's inside

- `index.html` — the full app (UI + RSA math + Pollard rho attack worker)
- `tests/` — test scripts included with the project
- `verify/` — independent verification artifacts/scripts (extracted JS core + cross-check harnesses)

## How it was verified

Independent checks were run against the extracted JS RSA core (copied as-is from `index.html`) and cross-checked with Python:

- **20/20** private-exponent (`d`) cross-checks matched Python (`pow(e, -1, phi)`).
- **140/140** encryption cross-checks matched Python (`pow(m, e, n)`) across the fixed test vectors.
- **Miller-Rabin primality:** known primes accepted; Carmichael numbers **561, 1105, 1729, 2465** rejected.
- **10/10** generated keys (5 × 512-bit, 5 × 1024-bit) passed checks: exact `p/q/n` bit lengths, `gcd(e, phi) == 1`, JS `d == Python pow(e, -1, phi)`, and **200/200** random-message roundtrips matched Python decryption.
- **Attack (Pollard rho):** a 64-bit key was factored in ~**48 ms** (99,582 iterations, extracted JS implementation). A 1024-bit key survived 30 s / 30.7M iterations (did not factor within the time limit).

## How to reproduce the verification

These are the actual scripts in `verify/` (run from the repo root):

```bash
# Cross-check JS RSA math against Python (d, encrypt, Miller-Rabin, roundtrips, m>=n rejection)
python verify/cross_check.py

# Generate 5x512-bit + 5x1024-bit keys with the extracted JS implementation
node verify/key_check.js > verify/key_check_out.json

# Verify generated keys with Python (bit lengths, primality, gcd, d, 20 roundtrips/key)
python verify/check_keys.py
```

Notes:
- `verify/cross_check.py` calls `verify/harness.js` (Node) to exercise the extracted JS core.
- The scripts write/use artifacts in `verify/` (e.g. `rsa_core.js`, `rsa_core_export.js`, `key_check_out.json`).

## Known limitations

- **No OAEP/padding** (textbook RSA is malleable and unsafe).
- **No timing-attack/side-channel protection**.
- **Google Fonts loaded externally** (network dependency for fonts only; no external crypto/scripts).
- Educational/demo code — not audited, not hardened, not for production.
