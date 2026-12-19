import json, math, os, sys, random

def is_probable_prime(n, rounds=40):
    if n < 2: return False
    small_primes = [2,3,5,7,11,13,17,19,23,29,31,37,41,43,47]
    for p in small_primes:
        if n == p: return True
        if n % p == 0: return False
    d, s = n-1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = random.randrange(2, n-1)
        x = pow(a, d, n)
        if x == 1 or x == n-1:
            continue
        composite = True
        for _i in range(s-1):
            x = pow(x, 2, n)
            if x == n-1:
                composite = False
                break
        if composite:
            return False
    return True

try:
    import sympy
    has_sympy = True
except Exception:
    sympy = None
    has_sympy = False

def py_isprime(n):
    if has_sympy:
        return bool(sympy.isprime(int(n)))
    return is_probable_prime(int(n), 40)

raw = open('verify/key_check_out.json','rb').read()
# handle UTF-16 LE/BE BOM or utf-8
if raw.startswith(b'\xff\xfe'):
    text = raw.decode('utf-16')
elif raw.startswith(b'\xfe\xff'):
    text = raw.decode('utf-16-be')
else:
    text = raw.decode('utf-8-sig')
data = json.loads(text)

print('HAS_SYMPY=', has_sympy)
bad = []
for idx, k in enumerate(data):
    p=int(k['p']); q=int(k['q']); n=int(k['n']); phi=int(k['phi']); e=int(k['e']); d=int(k['d'])
    bits=k['bitsRequested']
    pbits=k['pBits']; qbits=k['qBits']; nbits=k['nBits']
    py_d = pow(e, -1, phi)
    d_ok = (d == py_d)
    gcd_ok = (math.gcd(e, phi) == 1)
    p_prime = py_isprime(p)
    q_prime = py_isprime(q)
    n_ok = (n == p*q)
    phi_ok = (phi == (p-1)*(q-1))
    bit_ok = (pbits == bits//2 and qbits == bits//2 and nbits == bits)
    rt_ok = True
    bad_msgs = []
    for j,mobj in enumerate(k['msgs']):
        m=int(mobj['m']); c=int(mobj['c']); dec_js=int(mobj['dec'])
        js_ok = mobj['ok']
        py_dec = pow(c, d, n)
        py_c = pow(m, e, n)
        ok = js_ok and (dec_js == m) and (py_dec == m) and (py_c == c)
        if not ok:
            rt_ok = False
            bad_msgs.append(j)
    row_ok = d_ok and gcd_ok and p_prime and q_prime and n_ok and phi_ok and bit_ok and rt_ok
    if not row_ok:
        bad.append(idx+1)
    print(f"KEY {idx+1} bits={bits} genMs={k['genMs']} pBits={pbits} qBits={qbits} nBits={nbits} bit_ok={bit_ok} p_prime={p_prime} q_prime={q_prime} gcd(e,phi)==1={gcd_ok} js_d==py_d={d_ok} n==p*q={n_ok} phi_ok={phi_ok} rt20_js_and_py={rt_ok} {'PASS' if row_ok else 'FAIL'}")
    if bad_msgs:
        print('  bad msg indices:', bad_msgs)

print('BAD_KEYS=', bad)
print('TOTAL=', len(data), 'BAD_COUNT=', len(bad))
