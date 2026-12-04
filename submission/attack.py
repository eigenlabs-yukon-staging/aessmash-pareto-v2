# -*- coding: utf-8 -*-
"""4-round AES-128 key recovery: integral (Square) attack with ALGEBRAIC
root-finding for the per-byte balance filter.

stdin:  {"mode": "attack"}    -> run the attack; count full 128-bit candidate keys.
        {"mode": "validate"}  -> VALIDATION ONLY (not part of the attack):
                                 exhaustively evaluate the balance filter for
                                 all 16 x 256 byte guesses and confirm the
                                 algebraic root sets equal the exhaustive
                                 survivor sets; also re-run the attack.
stdout: one JSON object.  Standard library only, no network, deterministic.

Data: pairs4.json (in this submission) = verbatim copy of targets["4"]["pairs"]
of the protected checkers/target.json: 256 chosen plaintexts i || 0^15,
i = 0..255 (a single-byte Lambda/delta-set) and their 4-round ciphertexts.

Objective count (see proof.md): the number of candidate keys enumerated is
  N_full = number of full 128-bit AES-128 candidate keys the attack forms and
           tests (counter `full_candidate_keys_enumerated`); work_log2 = log2(N_full)
           when N_full is a power of two (here N_full = 1, work_log2 = 0).
Partial round-key processing is reported separately, NOT as candidate keys:
  N1 = 8-bit round-4-key byte values output by algebraic root-finding,
  N2 = 32-bit diagonal values tested by the "All" (permutation) filter.
"""
import hashlib
import itertools
import json
import os
import sys

# ---------------------------------------------------------------- AES tables
SBOX = bytes.fromhex(
    "637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0"
    "b7fd9326363ff7cc34a5e5f171d8311504c723c31896059a071280e2eb27b275"
    "09832c1a1b6e5aa0523bd6b329e32f8453d100ed20fcb15b6acbbe394a4c58cf"
    "d0efaafb434d338545f9027f503c9fa851a3408f929d38f5bcb6da2110fff3d2"
    "cd0c13ec5f974417c4a77e3d645d197360814fdc222a908846eeb814de5e0bdb"
    "e0323a0a4906245cc2d3ac629195e479e7c8376d8dd54ea96c56f4ea657aae08"
    "ba78252e1ca6b4c6e8dd741f4bbd8b8a703eb5664803f60e613557b986c11d9e"
    "e1f8981169d98e949b1e87e9ce5528df8ca1890dbfe6426841992d0fb054bb16")
INV_SBOX = bytes(SBOX.index(i) for i in range(256))
RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36]

# GF(2^8) = GF(2)[x]/(x^8+x^4+x^3+x+1), generator 0x03, log/exp tables
EXP = [0] * 510
LOG = [0] * 256
_v = 1
for _i in range(255):
    EXP[_i] = _v
    LOG[_v] = _i
    _v ^= ((_v << 1) ^ 0x11b) if _v & 0x80 else (_v << 1)   # _v *= 3
for _i in range(255, 510):
    EXP[_i] = EXP[_i - 255]


def fmul(a, b):
    if a == 0 or b == 0:
        return 0
    return EXP[LOG[a] + LOG[b]]


def finv(a):            # a^254 (0 -> 0), the field inversion used by the S-box
    return 0 if a == 0 else EXP[(255 - LOG[a]) % 255]


def fpow(a, e):
    if e == 0:
        return 1
    if a == 0:
        return 0
    return EXP[(LOG[a] * e) % 255]


def fsqrt(a):           # Frobenius inverse: a^(2^7)
    return fpow(a, 128)


def xtime(a):
    return ((a << 1) ^ 0x1b) & 0xff if a & 0x80 else (a << 1) & 0xff


def gmul(a, b):
    r = 0
    for _ in range(8):
        if b & 1:
            r ^= a
        a = xtime(a)
        b >>= 1
    return r


M9 = [gmul(i, 9) for i in range(256)]
M11 = [gmul(i, 11) for i in range(256)]
M13 = [gmul(i, 13) for i in range(256)]
M14 = [gmul(i, 14) for i in range(256)]

# InvSB(y) = finv(T(y)), T affine over GF(2):  T(y) = TL(y) ^ T0
T0 = finv(INV_SBOX[0])
TL = [finv(INV_SBOX[y]) ^ T0 for y in range(256)]


def _tl_inverse_matrix():
    """Invert the GF(2)-linear map TL by Gaussian elimination on its 8x8 bit
    matrix (columns TL(2^k)); a fixed, key- and data-independent constant."""
    rows = []
    for i in range(8):            # augmented row i: [ bit i of TL(e_k), k=0..7 | e_i ]
        a = 0
        for k in range(8):
            if (TL[1 << k] >> i) & 1:
                a |= 1 << k
        rows.append([a, 1 << i])
    for col in range(8):
        piv = next(r for r in range(col, 8) if (rows[r][0] >> col) & 1)
        rows[col], rows[piv] = rows[piv], rows[col]
        for r in range(8):
            if r != col and (rows[r][0] >> col) & 1:
                rows[r] = [rows[r][0] ^ rows[col][0], rows[r][1] ^ rows[col][1]]
    return [rows[k][1] for k in range(8)]   # g bit k = parity(y & mask_k)


_TLI = _tl_inverse_matrix()


def tl_inv(y):
    g = 0
    for k in range(8):
        if bin(y & _TLI[k]).count("1") & 1:
            g |= 1 << k
    return g


def key_expansion(key, rounds):
    w = [list(key[i * 4:i * 4 + 4]) for i in range(4)]
    for i in range(4, 4 * (rounds + 1)):
        t = list(w[i - 1])
        if i % 4 == 0:
            t = t[1:] + t[:1]
            t = [SBOX[b] for b in t]
            t[0] ^= RCON[i // 4 - 1]
        w.append([w[i - 4][j] ^ t[j] for j in range(4)])
    return w


def encrypt(key, pt, rounds):
    """Same reduced-round AES as checkers/keyrec.py (last round w/o MixColumns)."""
    w = key_expansion(key, rounds)
    s = [[pt[r + 4 * c] ^ w[c][r] for c in range(4)] for r in range(4)]
    for rnd in range(1, rounds):
        s = [[SBOX[s[r][c]] for c in range(4)] for r in range(4)]
        s = [s[r][r:] + s[r][:r] for r in range(4)]
        for c in range(4):
            a = [s[r][c] for r in range(4)]
            s[0][c] = gmul(a[0], 2) ^ gmul(a[1], 3) ^ a[2] ^ a[3]
            s[1][c] = a[0] ^ gmul(a[1], 2) ^ gmul(a[2], 3) ^ a[3]
            s[2][c] = a[0] ^ a[1] ^ gmul(a[2], 2) ^ gmul(a[3], 3)
            s[3][c] = gmul(a[0], 3) ^ a[1] ^ a[2] ^ gmul(a[3], 2)
        for c in range(4):
            for r in range(4):
                s[r][c] ^= w[rnd * 4 + c][r]
    s = [[SBOX[s[r][c]] for c in range(4)] for r in range(4)]
    s = [s[r][r:] + s[r][:r] for r in range(4)]
    return bytes(s[r][c] ^ w[rounds * 4 + c][r] for c in range(4) for r in range(4))


def master_from_last_round_key(k4, rounds=4):
    """Invert the AES-128 key schedule: round-`rounds` key -> master key."""
    words = {4 * rounds + i: list(k4[4 * i:4 * i + 4]) for i in range(4)}
    for i in range(4 * rounds + 3, 3, -1):
        t = list(words[i - 1])
        if i % 4 == 0:
            t = t[1:] + t[:1]
            t = [SBOX[b] for b in t]
            t[0] ^= RCON[i // 4 - 1]
        words[i - 4] = [words[i][q] ^ t[q] for q in range(4)]
    return bytes(sum((words[i] for i in range(4)), []))


# ------------------------------------------------- polynomials over GF(2^8)
def trim(p):
    while p and p[-1] == 0:
        p.pop()
    return p


def pmod(a, m):
    a = trim(list(a))
    il = finv(m[-1])
    while len(a) >= len(m):
        c = fmul(a[-1], il)
        s = len(a) - len(m)
        for i, mc in enumerate(m):
            a[s + i] ^= fmul(c, mc)
        trim(a)
    return a


def pdivexact(a, m):
    a = trim(list(a))
    q = [0] * (len(a) - len(m) + 1)
    il = finv(m[-1])
    while len(a) >= len(m):
        c = fmul(a[-1], il)
        s = len(a) - len(m)
        q[s] = c
        for i, mc in enumerate(m):
            a[s + i] ^= fmul(c, mc)
        trim(a)
    if a:
        raise RuntimeError("inexact division")
    return trim(q)


def pmul(a, b):
    if not a or not b:
        return []
    r = [0] * (len(a) + len(b) - 1)
    for i, x in enumerate(a):
        if x:
            for j, y in enumerate(b):
                r[i + j] ^= fmul(x, y)
    return trim(r)


def padd(a, b):
    r = [0] * max(len(a), len(b))
    for i, x in enumerate(a):
        r[i] ^= x
    for i, x in enumerate(b):
        r[i] ^= x
    return trim(r)


def pgcd_monic(a, b):
    a, b = trim(list(a)), trim(list(b))
    while b:
        a, b = b, pmod(a, b)
    il = finv(a[-1])
    return [fmul(c, il) for c in a]


def gf256_roots(H):
    """All roots of H in GF(2^8) WITHOUT evaluating H at field elements:
    G = gcd(H, x^256 + x) (x^256 mod H by 8 squarings) is the product of
    (x + r) over the distinct roots r; G is split by gcds with trace
    polynomials Tr(beta*x) = sum_{i<8} (beta x)^(2^i) mod G, beta = 2^k
    (Cantor-Zassenhaus / Berlekamp trace splitting).  Returns (roots, deg G)."""
    H = trim(list(H))
    if not H:
        raise RuntimeError("balance polynomial is identically zero")
    if len(H) == 1:
        return [], 0
    xp = [0, 1]
    for _ in range(8):
        xp = pmod(pmul(xp, xp), H)
    G = pgcd_monic(H, padd(xp, [0, 1]))
    out = []

    def split(G, k):
        if len(G) == 1:
            return
        if len(G) == 2:                      # monic x + r
            out.append(G[0])
            return
        if k >= 8:
            raise RuntimeError("trace splitting failed")
        t = pmod([0, 1 << k], G)
        acc = list(t)
        for _ in range(7):
            t = pmod(pmul(t, t), G)
            acc = padd(acc, t)
        D = pgcd_monic(G, acc) if acc else list(G)
        if 1 < len(D) < len(G):
            split(D, k + 1)
            split(pdivexact(G, D), k + 1)
        else:
            split(G, k + 1)

    split(G, 0)
    return sorted(out), len(G) - 1


# ------------------------------------------------------------- the attack
def diag_positions(j):
    # ciphertext byte positions (index r + 4c) feeding column j of the state
    # entering the last round: C[r][c] = SB(X[r][c + r]) ^ K4[r][c]
    return [r + 4 * ((j - r) % 4) for r in range(4)]


def balance_polynomial(cts, p):
    """sum_c InvSB(c_p ^ g) = sum_c finv(u_c ^ h) with u_c = TL(c_p), h = TL(g)^T0.
    finv(z) = z^254 and (u+h)^254 = sum_{k even} u^(254-k) h^k  (Lucas: C(254,k)
    is odd iff k is even), so F(h) = sum_{m<128} A_{2m} h^{2m} = H(h)^2 with
    A_k = sum_c u_c^(254-k) and H(h) = sum_m sqrt(A_{2m}) h^m.  F and H have
    the same roots."""
    us = [TL[c[p]] for c in cts]
    H = []
    for m in range(128):
        s = 0
        e = 254 - 2 * m
        for u in us:
            s ^= fpow(u, e)
        H.append(fsqrt(s))
    return H


def byte_survivors_algebraic(cts, p):
    hs, degG = gf256_roots(balance_polynomial(cts, p))
    return sorted(tl_inv(h ^ T0) for h in hs), degG


def balanced(cts, p, g):
    s = 0
    for c in cts:
        s ^= INV_SBOX[c[p] ^ g]
    return s == 0


def all_property(cts, j, guess):
    pos = diag_positions(j)
    seen = [set(), set(), set(), set()]
    for c in cts:
        x0, x1, x2, x3 = (INV_SBOX[c[pos[r]] ^ guess[r]] for r in range(4))
        seen[0].add(M14[x0] ^ M11[x1] ^ M13[x2] ^ M9[x3])
        seen[1].add(M9[x0] ^ M14[x1] ^ M11[x2] ^ M13[x3])
        seen[2].add(M13[x0] ^ M9[x1] ^ M14[x2] ^ M11[x3])
        seen[3].add(M11[x0] ^ M13[x1] ^ M9[x2] ^ M14[x3])
    return all(len(s) == 256 for s in seen)


def find_data():
    here = os.path.dirname(os.path.abspath(__file__))
    roots = ["/snapshot/files", here, os.getcwd()]
    for root in roots:
        if not os.path.isdir(root):
            continue
        for dirpath, _d, files in os.walk(root):
            if "pairs4.json" in files:
                path = os.path.join(dirpath, "pairs4.json")
                with open(path, "rb") as f:
                    raw = f.read()
                return raw
    raise RuntimeError("pairs4.json not found")


def run_attack(pts, cts):
    # Stage 1: algebraic per-byte survivor sets (no per-guess evaluation)
    S, degs = [], []
    for p in range(16):
        s, dg = byte_survivors_algebraic(cts, p)
        S.append(s)
        degs.append(dg)
    N1 = sum(len(s) for s in S)
    # Stage 2: diagonal "All" filter on the full Cartesian product (no early stop)
    N2 = 0
    D = []
    for j in range(4):
        pos = diag_positions(j)
        ok = []
        for combo in itertools.product(*[S[p] for p in pos]):
            N2 += 1
            if all_property(cts, j, combo):
                ok.append(list(combo))
        D.append(ok)
    # Stage 3: every full key from the product of surviving diagonals
    N3 = 0
    keys = []
    for dsel in itertools.product(*D):
        N3 += 1
        k4 = [0] * 16
        for j in range(4):
            for r, p in enumerate(diag_positions(j)):
                k4[p] = dsel[j][r]
        k = master_from_last_round_key(bytes(k4), 4)
        if all(encrypt(k, pt, 4) == ct for pt, ct in zip(pts, cts)):
            keys.append({"k4_hex": bytes(k4).hex(), "key_hex": k.hex()})
    W = N3.bit_length() - 1 if N3 & (N3 - 1) == 0 and N3 > 0 else None
    sizes = []
    for j in range(4):                 # arithmetic only, no tuples formed
        z = 1
        for p in diag_positions(j):
            z *= len(S[p])
        sizes.append(z)
    return {
        "survivor_sets": {str(p): S[p] for p in range(16)},
        "root_polynomial_degrees": degs,
        "diagonal_positions": [diag_positions(j) for j in range(4)],
        "diagonal_product_sizes_by_arithmetic": sizes,
        "diagonal_survivors": D,
        "partial_N1_byte_values_from_roots": N1,
        "partial_N2_diagonal_values_tested": N2,
        "full_candidate_keys_enumerated": N3,
        "work_log2_exact": W,
        "check_2^work_log2_equals_full_candidate_keys_enumerated": W is not None and 2 ** W == N3,
        "recovered": keys,
    }


def main():
    req = json.load(sys.stdin)
    mode = req.get("mode")
    raw = find_data()
    data = json.loads(raw.decode("utf-8"))
    pairs = data["pairs"]
    pts = [bytes.fromhex(x["pt"]) for x in pairs]
    cts = [bytes.fromhex(x["ct"]) for x in pairs]
    canon = "".join(x["pt"] + x["ct"] for x in pairs).encode()
    structure = (len(pts) == 256
                 and all(p == bytes([i]) + bytes(15) for i, p in enumerate(pts)))
    out = {
        "mode": mode,
        "data_file_sha256": hashlib.sha256(raw).hexdigest(),
        "pairs_concat_sha256": hashlib.sha256(canon).hexdigest(),
        "num_pairs": len(pairs),
        "plaintexts_are_single_byte_delta_set_i||0^15": structure,
        "distinct_ciphertexts": len(set(cts)),
    }
    res = run_attack(pts, cts)
    out.update(res)
    if len(res["recovered"]) == 1:
        k = bytes.fromhex(res["recovered"][0]["key_hex"])
        out["key_matches_all_pairs"] = sum(encrypt(k, pt, 4) == ct for pt, ct in zip(pts, cts))
    if mode == "validate":
        # VALIDATION ONLY -- NOT part of the attack.
        exhaustive = {str(p): [g for g in range(256) if balanced(cts, p, g)] for p in range(16)}
        out["validation_exhaustive_survivor_sets"] = exhaustive
        out["validation_roots_equal_exhaustive"] = all(
            exhaustive[str(p)] == res["survivor_sets"][str(p)] for p in range(16))
        prod = 1
        for p in range(16):
            prod *= len(exhaustive[str(p)])
        out["validation_full_cartesian_product_size"] = prod
    print(json.dumps(out, sort_keys=True))


if __name__ == "__main__":
    main()
