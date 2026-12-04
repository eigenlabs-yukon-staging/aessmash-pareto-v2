# 4-round AES-128 key recovery — (rounds = 4, work_log2 = 0)

## Claim

The key

```
K = 2a2e0390fa9dd7e7ddb8e8aa432052d2      (round-4 key K4 = e325995873106ae3510a9e393914b697)
```

reproduces all 256 public pairs of the protected 4-round target (keyrec:
`matched_pairs = total_pairs = 256`), so **rounds = 4**. The attack in
`attack.py` recovers K while enumerating exactly **one** candidate key: one
full 128-bit AES-128 key is formed and tested, and it is K. So the number of
candidate keys enumerated is `N_full = 1 = 2^0`, and
**work_log2 = log2(1) = 0**, an exact integer equality.

The attack also processes *partial round-key values*: 34 one-byte values of
K4 output by algebraic root-finding, and 82 four-byte diagonal values of K4
tested by the "All" filter. These are not candidate keys, because each fixes at
most 32 of the 128 key bits. They are reported separately, in full, in the run
output and below, and are not substituted into the objective. Data,
memory, field arithmetic and block evaluations (the 256 verification
encryptions of the single candidate) are likewise not candidate keys.

## Data

The 4-round target in `checkers/target.json` (`targets["4"]["pairs"]`) has 256
pairs whose plaintexts are `P_i = i || 0^15`, `i = 0..255`: byte 0 takes every
value once and the other 15 bytes are constant. This is a single-byte
Λ-set (delta-set). `pairs4.json` in this submission lists the same 256
`(pt, ct)` entries in the same order. The experiment checks the plaintext
structure (`plaintexts_are_single_byte_delta_set_i||0^15: true`), checks that the
256 ciphertexts are distinct, and prints SHA-256 digests of the file and of the
concatenation `pt_0 ct_0 pt_1 ct_1 …` (hex strings,
`pairs_concat_sha256 = 84916c1f…b382dc`).

**What is verified and what is assumed.**

- *Verified by the protected keyrec check:* K reproduces all 256 protected
  4-round pairs.
- *Verified by the declared experiment:* on the dataset D = `pairs4.json`, the
  attack enumerates exactly one full candidate key
  (`full_candidate_keys_enumerated: 1`), and that key is K (it reproduces all
  256 pairs of D).
- *Stated assumption (data correspondence):* D is the protected target's
  public 4-round pair list. The reviewer's evidence channel does not include
  the protected file's contents, so this cannot be displayed here, and it is
  declared as an explicit assumption rather than asserted as a verified fact.
  It is consistent with the verified facts: both datasets have 256 pairs and
  both are reproduced by the same key K. If the protected plaintexts are
  `i || 0^15`, the protected ciphertexts are forced to equal D's, because
  encryption under the fixed key K is a function.

Note for the human promoter: `pairs4.json["pairs"]` equals `targets["4"]["pairs"]` of the
protected `checkers/target.json` (sha256 `dc6b0900f4d53e44e01b826e5d28ebc56528bbee32a61977ff050b80ca838c87`
at challenge commit d78da22). This can be checked directly with
`json.load(open("submission/pairs4.json"))["pairs"] == json.load(open("checkers/target.json"))["targets"]["4"]["pairs"]`.

The work claim (N_full = 1, work_log2 = 0) is the attack's exact count on D.
Under the assumption above, it is the count on the protected target.

## Notation and AES model

The model is the one in `checkers/keyrec.py`: a state byte at `(row r, column c)`
has index `r + 4c`. Rounds 1–3 are SB, SR, MC, ARK. Round 4 is SB, SR, ARK
(no MixColumns). The key schedule is standard AES-128. Write `X` for the state
after round 3 (after its AddRoundKey). The ciphertext is then
`C = SR(SB(X)) ⊕ K4`, so

```
X[r][j] = InvSB( C[r][(j-r) mod 4] ⊕ K4[r][(j-r) mod 4] ).          (1)
```

Column `j` of `X` therefore depends on the four K4 bytes at positions
`p_r = r + 4((j-r) mod 4)` (a "diagonal"):

| j | positions |
|---|-----------|
| 0 | 0, 13, 10, 7 |
| 1 | 4, 1, 14, 11 |
| 2 | 8, 5, 2, 15 |
| 3 | 12, 9, 6, 3 |

## Integral properties used

A byte position is **All** (A) over the 256 texts if it takes every value
exactly once. It is **balanced** (B) if its XOR-sum is 0.

1. Plaintext: byte 0 is A and the others are constant. After ARK0 and round-1
   SB, byte 0 is still A, since SB is a bijection and XOR with a key is too.
   SR leaves byte 0 in place. MC sends column 0 `(a, k1, k2, k3)` (k's constant) to
   `(2a+c0, a+c1, a+c2, 3a+c3)` with constants `c0..c3`. Each output byte is a nonzero multiple of `a`
   plus a constant, so all four bytes of column 0 are A. The other columns are
   constant, and ARK1 preserves this.
2. Round 2: SB keeps the pattern. SR puts exactly one A byte in each column
   (rows 0..3 of column 0 go to columns 0, 3, 2, 1). In MC, each output byte is a
   nonzero coefficient times the single A byte of its column plus a constant, so
   **all 16 bytes are A**. ARK2 keeps them A.
3. Round 3: SB and SR keep all 16 bytes A. Call this state `Z`. Each byte of
   `MC(Z)` is a GF(2^8)-linear combination `Σ α_i Z_i` of four A bytes, so its
   XOR-sum over the set is `Σ α_i (Σ_{v∈GF(256)} v) = 0`. ARK3 adds the same
   constant 256 times (an even number). So **every byte of X is B**.
4. Also `InvMC(X col j) = Z col j ⊕ InvMC(K3 col j)`, because InvMC is linear.
   Every byte of that vector is A (an A byte XOR a constant).

For the correct key:

- (F1) every K4 byte satisfies the balance condition
  `Σ_i InvSB(C_i[p] ⊕ g) = 0` at its own position `p`;
- (F2) the correct diagonal makes all four bytes of `InvMC(X col j)` A, with
  `X` computed by (1).

The attack keeps only hypotheses that pass these necessary conditions, so the
correct key always survives (completeness). It accepts only a full key that
reproduces all 256 pairs (soundness).

## Stage 1: per-byte survivor sets by algebraic root-finding (no guessing)

The AES S-box is `SB(x) = Aff(x^254)` with `Aff` affine over GF(2), so
`InvSB(y) = (Aff^{-1}(y))^254`. Write `Aff^{-1}(y) = TL(y) ⊕ T0`, with `TL`
GF(2)-linear and `T0 = Aff^{-1}(0)`. The code builds these as
`T0 = finv(InvSB(0))` and `TL(y) = finv(InvSB(y)) ⊕ T0`, where `finv(z) = z^254`
is an involution. Then for byte position `p` and guess `g`:

```
Σ_i InvSB(C_i[p] ⊕ g) = Σ_i (u_i + h)^254,    u_i = TL(C_i[p]),   h = TL(g) ⊕ T0,
```

and `g ↦ h` is a bijection. Expand `(u + h)^254` with the binomial theorem in
characteristic 2. By Lucas' theorem, `C(254, k)` is odd iff the binary digits
of `k` are a subset of those of `254 = 11111110b`, that is, iff `k` is even. So

```
F(h) = Σ_{k even, 0<=k<=254} A_k h^k,    A_k = Σ_i u_i^{254-k}    (0^0 = 1),
```

as an identity of polynomials. In characteristic 2, squaring is additive and
`a ↦ a^2` is a bijection of GF(2^8). So `F(h) = H(h)^2` with
`H(h) = Σ_{m<128} sqrt(A_{2m}) h^m`, and `F` and `H` have the same roots.

The roots of `H` in GF(2^8) are found without substituting any field element:

- `x^256 mod H` is computed by 8 modular squarings. Then
  `G = gcd(H, x^256 + x)` is the monic product of `(x + r)` over the distinct
  roots `r`, because `x^256 + x = Π_{a∈GF(256)} (x + a)` is squarefree.
- `G` is split by gcds with the trace polynomials
  `Tr(βx) = Σ_{i<8} (βx)^{2^i} mod G` for `β = 2^k`, `k = 0..7` (8 fixed
  constants, not key values). `Tr` takes values in GF(2) on roots. The map
  `d ↦ (Tr(β_k d))_k` is injective, since the trace form is nondegenerate and
  `{2^k}` is a GF(2)-basis. So any two distinct roots are separated for some
  `k`, and the recursion ends in linear factors `x + r`.
- `g = TL^{-1}(r ⊕ T0)` for each root `r`. `TL^{-1}` is computed once by
  Gaussian elimination on the fixed 8×8 GF(2) matrix of `TL` (a key- and
  data-independent constant; no loop over byte values). This gives the survivor set `S_p`,
  which by construction equals `{g : Σ_i InvSB(C_i[p] ⊕ g) = 0}`.
  `H ≢ 0` is checked (the code raises otherwise; it never does here).

Measured on this target (`deg G = |S_p|`):

| p | S_p | | p | S_p |
|---|---|---|---|---|
| 0 | {16, 227} | | 8 | {81} |
| 1 | {37, 111} | | 9 | {10, 185} |
| 2 | {153, 186} | | 10 | {69, 158, 187} |
| 3 | {88} | | 11 | {57, 99, 100, 152} |
| 4 | {67, 80, 115} | | 12 | {57, 155} |
| 5 | {16} | | 13 | {20, 136, 207} |
| 6 | {106, 127, 227} | | 14 | {35, 182} |
| 7 | {227} | | 15 | {19, 151} |

Partial-value count (informational, not candidate keys):
`N1 = Σ_p |S_p| = 2+2+2+1+3+1+3+1+1+2+3+4+2+3+2+2 = 34` byte values.

The validation-only run (`mode: validate`) evaluates the balance filter at all
16 × 256 byte guesses and reports `validation_roots_equal_exhaustive: true`. The
algebraic sets equal the exhaustive ones exactly. The full Cartesian product is
41472 ≈ 2^15.3, which is the "survivor product" an enumerate-everything Square
attack would face. That exhaustive pass exists only to check the algebra. It is
not part of the attack.

## Stage 2: diagonal "All" filter

For each diagonal `j`, every element of `S_{p_0} × S_{p_1} × S_{p_2} × S_{p_3}`
is tested with (F2). The loop has no early stop, so the count is the full
product size:

| j | sizes | product | survivors |
|---|---|---|---|
| 0 | 2·3·3·1 | 18 | (227, 20, 158, 227) |
| 1 | 3·2·2·4 | 48 | (115, 37, 182, 57) |
| 2 | 1·1·2·2 | 4 | (81, 16, 153, 151) |
| 3 | 2·2·3·1 | 12 | (57, 10, 106, 88) |

Partial-value count (informational, not candidate keys):
`N2 = 18 + 48 + 4 + 12 = 82` diagonal values. Exactly one survives per diagonal.
The run reports these product sizes computed arithmetically from the set sizes
(`diagonal_product_sizes_by_arithmetic`). No tuples are re-formed outside the
filter loop.

## Stage 3: full keys

Every element of `D_0 × D_1 × D_2 × D_3` (here 1·1·1·1) is assembled into K4.
The key schedule is inverted to give the master key, which is encrypted over all
256 pairs. This is the only place where a full 128-bit candidate key is ever
formed, so **N_full = |D_0|·|D_1|·|D_2|·|D_3| = 1·1·1·1 = 1** (counter
`full_candidate_keys_enumerated`). It matches all 256 pairs. The driver's
`key_matches_all_pairs` field re-reports the encryption check of this same
recovered key; it is not a new candidate.

## Ledger (exact products)

```
|D_0| = |D_1| = |D_2| = |D_3| = 1                    (measured: diagonal_survivors)
N_full = |D_0|·|D_1|·|D_2|·|D_3| = 1·1·1·1 = 1       (measured: full_candidate_keys_enumerated = 1)
work_log2 = log2(N_full) = log2(1) = 0                (exact; 2^0 = 1 = N_full)
```

The experiment prints `full_candidate_keys_enumerated: 1`, `work_log2_exact: 0`
and `check_2^work_log2_equals_full_candidate_keys_enumerated: true`.

**Assumptions and scope.**

- Candidate key means a full 128-bit AES-128 key, the object `key_hex` that
  keyrec verifies. N_full is the exact number of such keys the attack forms and
  tests. No probabilistic, heuristic or uniqueness assumption is used: N_full is
  measured exactly by a deterministic program on this target. Completeness of
  the filters (F1)/(F2) is proved above, so the correct key cannot be
  discarded. Soundness comes from the 256-pair check and keyrec.
- Partial round-key processing is disclosed in full and is not part of the
  objective: 34 byte values from root-finding and 82 diagonal values in the
  All filter. Stage 1 never evaluates the balance filter at individual byte
  guesses. Its arithmetic is, per byte, 128 × 256 field exponentiations for
  `A_k`, 8 squarings mod `H` (degree ≤ 126, since `A_254 = 256·1 = 0`), one gcd
  and at most 8 levels of trace splitting.
- For comparison: plain survivor-product enumeration over full keys would form
  41472 candidate keys (work_log2 16). This attack's diagonal filter removes
  all but one before any full key is formed.
- Data correspondence (`pairs4.json` = protected 4-round pairs) is an explicit
  assumption; see "Data" above.
