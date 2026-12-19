# RSA From Scratch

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

## Known limitations

- **No OAEP/padding** (textbook RSA is malleable and unsafe).
- **No timing-attack/side-channel protection**.
- **Google Fonts loaded externally** (network dependency for fonts only; no external crypto/scripts).
- Educational/demo code — not audited, not hardened, not for production.
