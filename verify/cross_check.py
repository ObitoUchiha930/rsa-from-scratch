import subprocess, json, sys, os, random, time

NODE = r"C:\Program Files\nodejs\node.exe" if os.path.exists(r"C:\Program Files\nodejs\node.exe") else "node"
HARNESS = os.path.join("verify", "harness.js")

def node(*args):
    r = subprocess.run([NODE, HARNESS, *map(str,args)], capture_output=True, text=True)
    if r.returncode != 0:
        return {"rc": r.returncode, "out": r.stdout.strip(), "err": r.stderr.strip()}
    return {"rc": 0, "out": r.stdout.strip(), "err": r.stderr.strip()}

def py_d(p,q,e):
    phi = (p-1)*(q-1)
    return pow(e, -1, phi)

def py_enc(n,e,m):
    return pow(m,e,n)

# 20 fixed (p,q,e) triples
triples = [
    (61,53,17),
    (101,113,65537),
    (1009,1013,65537),
    (2003,2011,65537),
    (3001,3011,65537),
    (4001,4003,65537),
    (5003,5009,65537),
    (6007,6011,65537),
    (7001,7013,65537),
    (8009,8011,65537),
    (9001,9007,65537),
    (10007,10009,65537),
    (11003,11027,65537),
    (12007,12011,65537),
    (13001,13003,65537),
    (14009,14011,65537),
    (15013,15017,65537),
    (16001,16007,65537),
    (17011,17021,65537),
    (18013,18041,65537),
]

print("=== D CROSS-CHECK (20 triples) ===")
d_ok = 0
for i,(p,q,e) in enumerate(triples,1):
    expected = py_d(p,q,e)
    res = node('d', p, q, e)
    got = res['out']
    ok = (got == str(expected))
    if ok: d_ok += 1
    print(f"{i:2d}. p={p} q={q} e={e}  py_d={expected}  js_d={got}  {'PASS' if ok else 'FAIL'}")
print(f"D_CHECK: {d_ok}/20 PASS")

print()
print("=== ENCRYPT CROSS-CHECK (same n,e,m) ===")
enc_ok = 0
# use deterministic messages per triple
for i,(p,q,e) in enumerate(triples,1):
    n = p*q
    # pick a few messages
    msgs = [0, 1, 2, 42, n//2, n-2]
    # filter valid
    msgs = [m for m in msgs if 0 <= m < n]
    for m in msgs:
        expected = py_enc(n,e,m)
        res = node('encrypt', n, e, m)
        got = res['out']
        ok = (got == str(expected))
        if ok: enc_ok += 1
        else:
            print(f"  FAIL i={i} m={m} py={expected} js={got} err={res['err']}")
    # also one random-ish but deterministic message
    m = (i * 123456789) % n
    expected = py_enc(n,e,m)
    res = node('encrypt', n, e, m)
    got = res['out']
    ok = (got == str(expected))
    if ok: enc_ok += 1
    else:
        print(f"  FAIL i={i} m={m} py={expected} js={got} err={res['err']}")
print(f"ENC_CHECK: {enc_ok}/{20*7} PASS (7 messages per triple)")

print()
print("=== MILLER-RABIN CHECK ===")
# known primes
primes = [2,3,5,7,11,13,17,97,257,65537, 104729, 1299709, 15485863]
# Carmichael numbers (should be false)
carmichaels = [561, 1105, 1729, 2465]
# some composites
composites = [4,6,9,15,21,25,27,33,91,121,341,561*3]  # note 561 already listed

mr_ok = True
for p in primes:
    res = node('isPrime', p, 40)
    got = res['out']
    ok = (got == 'true')
    print(f"prime {p}: js={got} expected=true {'PASS' if ok else 'FAIL'}")
    if not ok: mr_ok = False

for c in carmichaels:
    res = node('isPrime', c, 40)
    got = res['out']
    ok = (got == 'false')
    print(f"carmichael {c}: js={got} expected=false {'PASS' if ok else 'FAIL'}")
    if not ok: mr_ok = False

extra_composites = [341, 561, 1105, 1729, 2465, 2821, 6601, 8911]
# (some overlap, but explicit)
print(f"MR_OVERALL: {'PASS' if mr_ok else 'FAIL'}")

print()
print("=== ROUNDTRIP 100 MESSAGES ===")
# Use a real generated key from JS? Or fixed key. Fixed is better for reproducibility.
# Use triple 2: p=101,q=113? n=11413 small. Better use a larger key.
# We'll generate a 256-bit key via JS selftest-like approach by calling node inline.
# But easier: use a known 64-bit-ish key pair computed in python.
# Let's construct one.
p = 1000000007
q = 1000000009
# but those are 30-bit primes; n ~ 60-bit. e=65537
e = 65537
phi = (p-1)*(q-1)
from math import gcd
assert gcd(e, phi) == 1
d = pow(e,-1,phi)
n = p*q
print(f"roundtrip key: n={n} ({n.bit_length()} bits) e={e} d={d}")
# 100 deterministic messages in range
msgs = list(range(0,100)) + [n-1, n-2, 123456789012345678, 42, 0, 1]
# filter
msgs = [m for m in msgs if 0 <= m < n]
# ensure at least 100
base = list(range(100))
msgs = base[:100]
okc = 0
for m in msgs:
    c = py_enc(n,e,m)
    res = node('decrypt', n, d, c)  # JS decrypt
    got = res['out']
    # also check JS encrypt matches
    res2 = node('encrypt', n, e, m)
    got2 = res2['out']
    ok = (got == str(m) and got2 == str(c))
    if ok: okc += 1
    else:
        print(f"  FAIL m={m} py_c={c} js_c={got2} js_dec={got}")
print(f"ROUNDTRIP: {okc}/100 PASS")

print()
print("=== M >= N REJECTED ===")
# case 1: m == n
res = node('reject', n, e, n)
print(f"m==n: {res['out']}")
# case 2: m == n+1
res = node('reject', n, e, n+1)
print(f"m==n+1: {res['out']}")
# case 3: m == n-1 (should be accepted / no error) - encrypt returns a number
res = node('encrypt', n, e, n-1)
print(f"m==n-1 encrypt rc={res['rc']} out_prefix={res['out'][:40]}")
# case 4: negative? JS checks
res = node('reject', n, e, -1)
print(f"m==-1: {res['out']}")

print()
print("=== DONE ===")
