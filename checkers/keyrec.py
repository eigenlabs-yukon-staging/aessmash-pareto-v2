# -*- coding: utf-8 -*-
# AES-Smash protected checker (round x work Pareto).
# Reads {"rounds": R, "key_hex": "<32 hex>", "work_log2": W} on stdin.
# Verifies the declared key reproduces the public pairs of the R-round target,
# and reports (rounds, work_log2, bits_lost). stdlib only; no network.
import json
import os
import sys

SBOX = bytes.fromhex(
    "637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0"
    "b7fd9326363ff7cc34a5e5f171d8311504c723c31896059a071280e2eb27b275"
    "09832c1a1b6e5aa0523bd6b329e32f8453d100ed20fcb15b6acbbe394a4c58cf"
    "d0efaafb434d338545f9027f503c9fa851a3408f929d38f5bcb6da2110fff3d2"
    "cd0c13ec5f974417c4a77e3d645d197360814fdc222a908846eeb814de5e0bdb"
    "e0323a0a4906245cc2d3ac629195e479e7c8376d8dd54ea96c56f4ea657aae08"
    "ba78252e1ca6b4c6e8dd741f4bbd8b8a703eb5664803f60e613557b986c11d9e"
    "e1f8981169d98e949b1e87e9ce5528df8ca1890dbfe6426841992d0fb054bb16")
RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36]


def _xtime(a):
    return ((a << 1) ^ 0x1b) & 0xff if a & 0x80 else (a << 1) & 0xff


def _gmul(a, b):
    r = 0
    for _ in range(8):
        if b & 1:
            r ^= a
        a = _xtime(a)
        b >>= 1
    return r & 0xff


def _key_expansion(key):
    w = [list(key[i * 4:i * 4 + 4]) for i in range(4)]
    for i in range(4, 44):
        t = list(w[i - 1])
        if i % 4 == 0:
            t = t[1:] + t[:1]
            t = [SBOX[b] for b in t]
            t[0] ^= RCON[i // 4 - 1]
        w.append([w[i - 4][j] ^ t[j] for j in range(4)])
    return w


def _encrypt_block(key, pt, rounds):
    w = _key_expansion(key)
    s = [[pt[r + 4 * c] for c in range(4)] for r in range(4)]
    for c in range(4):
        for r in range(4):
            s[r][c] ^= w[c][r]
    for rnd in range(1, rounds):
        for r in range(4):
            for c in range(4):
                s[r][c] = SBOX[s[r][c]]
        for r in range(1, 4):
            s[r] = s[r][r:] + s[r][:r]
        for c in range(4):
            a = [s[r][c] for r in range(4)]
            s[0][c] = _gmul(a[0], 2) ^ _gmul(a[1], 3) ^ a[2] ^ a[3]
            s[1][c] = a[0] ^ _gmul(a[1], 2) ^ _gmul(a[2], 3) ^ a[3]
            s[2][c] = a[0] ^ a[1] ^ _gmul(a[2], 2) ^ _gmul(a[3], 3)
            s[3][c] = _gmul(a[0], 3) ^ a[1] ^ a[2] ^ _gmul(a[3], 2)
        for c in range(4):
            for r in range(4):
                s[r][c] ^= w[rnd * 4 + c][r]
    for r in range(4):
        for c in range(4):
            s[r][c] = SBOX[s[r][c]]
    for r in range(1, 4):
        s[r] = s[r][r:] + s[r][:r]
    for c in range(4):
        for r in range(4):
            s[r][c] ^= w[rounds * 4 + c][r]
    return bytes(s[r][c] for c in range(4) for r in range(4))


def _load_target():
    here = os.path.dirname(os.path.abspath(__file__))
    roots = ["/snapshot/files", here, os.path.dirname(here), os.getcwd()]
    seen = set()
    for root in roots:
        if not root or root in seen or not os.path.isdir(root):
            continue
        seen.add(root)
        for dirpath, _dirs, files in os.walk(root):
            if "target.json" in files:
                try:
                    with open(os.path.join(dirpath, "target.json"), "r", encoding="utf-8") as f:
                        return json.load(f)
                except (OSError, ValueError):
                    continue
    return None


def main():
    reference = 128
    fail = {"passed": False, "rounds": 0, "work_log2": reference, "bits_lost": 0,
            "matched_pairs": 0, "total_pairs": 0}
    try:
        data = json.load(sys.stdin)
    except Exception:
        print(json.dumps(fail))
        return
    target = _load_target()
    if target is None:
        print(json.dumps(fail))
        return
    reference = int(target.get("reference_work_log2", 128))
    rounds = data.get("rounds", None)
    key_hex = data.get("key_hex", "")
    claimed = data.get("work_log2", None)

    rounds_ok = isinstance(rounds, int) and not isinstance(rounds, bool) and str(rounds) in target.get("targets", {})
    work_ok = isinstance(claimed, int) and not isinstance(claimed, bool) and 0 <= claimed <= reference
    key_ok = isinstance(key_hex, str) and len(key_hex) == 32
    if key_ok:
        try:
            key = bytes.fromhex(key_hex)
        except ValueError:
            key_ok = False
    matched = 0
    total = 0
    if rounds_ok and key_ok and len(key) == 16:
        pairs = target["targets"][str(rounds)]["pairs"]
        total = len(pairs)
        for pair in pairs:
            if _encrypt_block(key, bytes.fromhex(pair["pt"]), rounds) == bytes.fromhex(pair["ct"]):
                matched += 1
    key_recovered = rounds_ok and key_ok and total > 0 and matched == total
    passed = bool(key_recovered and work_ok)
    out_rounds = int(rounds) if (rounds_ok and passed) else 0
    work_log2 = claimed if (work_ok and passed) else reference
    print(json.dumps({
        "passed": passed,
        "rounds": out_rounds,
        "work_log2": work_log2,
        "bits_lost": (reference - work_log2) if passed else 0,
        "matched_pairs": matched,
        "total_pairs": total,
    }))


if __name__ == "__main__":
    main()
