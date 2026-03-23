# Protocol Reference

This document covers the cryptographic protocols implemented in this library. It is intended for developers and auditors who need to understand what the code does mathematically.

## Notation

| Symbol | Meaning |
|--------|---------|
| `G` | Ed25519 basepoint |
| `H` | Second generator for Pedersen commitments (from `monero-generators-mirror`) |
| `Hp(P)` | Hash-to-point: `keccak256(P) → Elligator → ×8` |
| `Hn(x)` | Hash-to-scalar: `keccak256(x) mod l` (curve order) |
| `l` | Ed25519 curve order: `2^252 + 27742317777372353535851937790883648493` |
| `P` | Public spend key (group public key from FROST DKG) |
| `k` | Private spend key (reconstructed via Lagrange, never materialized in threshold mode) |
| `k_v` | View secret key: `Hn(k)` |
| `I` | Key image: `k · Hp(P)` |
| `s_i` | Participant *i*'s secret share of `k` |
| `λ_i` | Lagrange coefficient for participant *i* at evaluation point 0 |

## 1. Distributed Key Generation (DKG)

Uses FROST's 3-round Pedersen DKG from `frost-ed25519`.

### Round 1

Each participant *i* (for *i* = 1, ..., *n*):
1. Samples a random polynomial `f_i(x)` of degree `t-1` where `f_i(0) = a_{i,0}` is their secret
2. Computes commitments `C_{i,j} = a_{i,j} · G` for each coefficient
3. Broadcasts `Round1Package` containing the commitments

### Round 2

Each participant *i*:
1. Evaluates their polynomial at every other participant's ID: `f_i(j)` for all `j ≠ i`
2. Sends `Round2Package { from: i, to: j, share: f_i(j) }` privately to participant *j*

### Finalize

Each participant *j*:
1. Verifies received shares against round 1 commitments
2. Computes their secret share: `s_j = Σ_i f_i(j)` (sum of all shares sent to them)
3. Derives the group public key: `P = Σ_i C_{i,0}` (sum of constant-term commitments)

**Result**: Each participant holds `s_j` such that `P = (Σ_i λ_i · s_i) · G` for any *t*-subset.

### View Key Derivation

The view key requires the full spend key, which no single participant holds:

```
k = Σ_i (λ_i · s_i)          # Lagrange reconstruction (conceptual)
k_v = Hn(k)                   # Monero's view key derivation
K_v = k_v · G                 # View public key
```

In practice, the shares are combined, `Hn()` is computed, and the intermediate spend key is immediately zeroized.

### Monero Address

```
address = Base58(prefix || P || K_v || checksum)

prefix:    1 byte (18=mainnet, 53=testnet, 24=stagenet)
P:         32 bytes (spend public key)
K_v:       32 bytes (view public key)
checksum:  4 bytes (first 4 bytes of keccak256(prefix || P || K_v))
total:     69 bytes → 95 Base58 characters
```

## 2. Key Images

Monero uses key images to prevent double-spending without revealing which output is being spent.

### Full Key Image

```
Hp = hash_to_point(P)         # Deterministic point from public key
I = k · Hp                    # Key image — same k, same I regardless of ring
```

### Threshold Key Image

No participant knows `k`. Instead, each active signer *i* in subset *S* computes:

```
Hp = hash_to_point(P)
I_i = λ_i · s_i · Hp          # Partial key image (Lagrange-weighted)
I = Σ_i I_i                   # Aggregated key image = k · Hp
```

This works because `Σ_i (λ_i · s_i) = k` by the Lagrange interpolation property.

### Commitment Key Image (D)

For CLSAG, a second key image is needed for the commitment blinding factor:

```
z = mask_input - mask_pseudo   # Adjusted blinding factor
D = z · Hp(P)                 # Commitment key image (full)
D/8 = divide_by_eight(D)      # Stored form (divided by cofactor)
```

In threshold mode, `z` is the same for all signers (it's derived from the coordinator's commitment masks, not from the secret shares). Each signer computes `D_i = λ_i · z · Hp(P)`, and `Σ D_i = z · Hp(P) = D` because `Σ λ_i = 1`.

## 3. CLSAG Ring Signatures

CLSAG (Concise Linkable Spontaneous Anonymous Group) proves knowledge of the signing key at one position in a ring of public keys, while linking signatures by the same key via the key image.

### Ring Setup

A ring of *n* members, each with a public key `P_j` and a commitment `C_j`. The real signer is at index *l*.

```
Ring: [(P_0, C_0), (P_1, C_1), ..., (P_{n-1}, C_{n-1})]
Real: (P_l, C_l) where P_l = k · G, C_l = mask_input · G + amount · H
Pseudo output: C' = mask_pseudo · G + amount · H    (same amount, different mask)
C_offset = C'
```

### Aggregation Coefficients

Two coefficients weight the spend key and commitment components:

```
μ_P = Hn("CLSAG_agg_0" || P_0 || ... || P_{n-1} || I || D/8 || C_offset)
μ_C = Hn("CLSAG_agg_1" || P_0 || ... || P_{n-1} || I || D/8 || C_offset)
```

Note: D/8 (the stored/divided form) is used here, not D.

### Nonce Generation

Each active signer generates four random scalars (nonce secrets):

```
d_G, d_H, e_G, e_H ← random scalars

Commitments:
  D_G = d_G · G,  D_H = d_H · Hp(P)
  E_G = e_G · G,  E_H = e_H · Hp(P)
```

Published as a 130-byte `NonceCommitment`: `[participant_id: 2][D_G: 32][D_H: 32][E_G: 32][E_H: 32]`.

### Nonce Aggregation

Nonce commitments from all signers are additively combined (NOT Lagrange-interpolated):

```
D_G_agg = Σ_i D_G_i,  D_H_agg = Σ_i D_H_i
E_G_agg = Σ_i E_G_i,  E_H_agg = Σ_i E_H_i
```

### Binding Coefficient

Prevents a malicious signer from manipulating the nonce sum:

```
ρ = Hn(D_G_agg || D_H_agg || E_G_agg || E_H_agg || message)
```

### Combined Nonces

```
α_G = D_G_agg + ρ · E_G_agg      # Combined nonce on G
α_H = D_H_agg + ρ · E_H_agg      # Combined nonce on Hp(P)
```

### Challenge Chain

Starting from the real signer's position *l*, compute challenges around the ring:

1. Compute the initial hash at position *l*:
```
c_{l+1} = Hn("CLSAG_round" || P_all || C_all || C_offset || message ||
              α_G || α_H || μ_P · I + μ_C · D)
```

2. For each decoy position *j* (going around the ring from *l+1* back to *l*), generate random `s_j` and compute:
```
L_j = s_j · G + c_j · (μ_P · P_j + μ_C · (C_j - C_offset))
R_j = s_j · Hp(P_j) + c_j · (μ_P · I + μ_C · D)
c_{j+1} = Hn("CLSAG_round" || ... || L_j || R_j || μ_P · I + μ_C · D)
```

3. After wrapping around, `c_1` is the first challenge (included in the signature), and `c_l` is the challenge at the real index (used for the real response).

Note: Full `D` (not D/8) is used in the challenge chain L/R computation.

### Partial Response (Threshold)

Each active signer *i* computes:

```
α_i = d_{G,i} + ρ · e_{G,i}                           # Their combined nonce scalar
r_i = α_i - c_l · λ_i · (μ_P · s_i + μ_C · z)         # Partial response
```

Where:
- `λ_i` = Lagrange coefficient for participant *i* in the active set
- `s_i` = participant's spend key share
- `z` = commitment blinding difference (same for all signers)

### Response Aggregation

```
s_l = Σ_i r_i    # Sum of partial responses = real response at position l
```

### Signature

```
σ = (s_0, s_1, ..., s_{n-1}, c_1, D/8)
```

Where:
- `s_l` is the aggregated real response
- `s_j` (j ≠ l) are the random decoy responses from the challenge chain
- `c_1` is the first challenge
- `D/8` is the commitment key image divided by 8

The key image `I` is NOT part of the signature — Monero carries it in the transaction input structure.

### Verification

Given `σ = (s[], c_1, D/8)`, key image `I`, message `m`, ring `[(P_j, C_j)]`, and `C_offset`:

1. Compute `μ_P`, `μ_C` from the ring, `I`, `D/8`, and `C_offset`
2. Recover `D = 8 · (D/8)`
3. For each ring position *j* starting from 1:
```
L_j = s_j · G + c_j · (μ_P · P_j + μ_C · (C_j - C_offset))
R_j = s_j · Hp(P_j) + c_j · (μ_P · I + μ_C · D)
c_{j+1} = Hn("CLSAG_round" || ... || L_j || R_j || ...)
```
4. After wrapping around, check `c_1 == c_1'` (recomputed). If equal, the signature is valid.

## 4. Pedersen Commitments

Hide transaction amounts while allowing balance verification.

```
C = x · G + a · H

x: blinding factor (random scalar, secret)
a: amount (public to the prover, hidden from verifiers)
G: Ed25519 basepoint
H: second generator (no known discrete log relation to G)
```

### Balance Verification

For a transaction to be valid, commitments must balance:

```
Σ C_input - Σ C_output - fee · H = 0
```

This works because amounts cancel (`Σ a_input = Σ a_output + fee`) and blinding factors are constructed to cancel (`Σ x_input = Σ x_output`).

### Pseudo Output Commitments

The real input commitment `C = x · G + a · H` uses the blinding factor stored with the output. The pseudo output `C' = x' · G + a · H` uses a fresh blinding factor `x'`. The CLSAG signature proves `C - C'` has a known discrete log without revealing the blinding factors.

```
z = x - x'        # Adjusted secret (commitment blinding difference)
C - C' = z · G    # Verifiable without knowing x or x'
```

## 5. Monero-Specific Hashing

### Keccak256 (NOT SHA3-256)

Monero uses the original Keccak submission to NIST, not the standardized SHA3. The difference is the domain separation byte: Keccak uses `0x01`, SHA3 uses `0x06`. Using the wrong hash will produce incorrect results that pass no Monero validation.

### Hash to Point (hash_to_ec)

Monero's deterministic point derivation:

1. `h = keccak256(compressed_point_bytes)`
2. Map `h` to an Ed25519 point using the Elligator 2 map
3. Multiply by 8 (cofactor clearing) to ensure prime-order subgroup membership

The cofactor multiplication is essential — without it, key images could be manipulated to double-spend.

### Hash to Scalar (Hn)

```
Hn(data) = keccak256(data) mod l
```

Where `l` is the Ed25519 curve order. Implemented as `Scalar::from_bytes_mod_order(keccak256(data))`.

## References

- [CLSAG paper](https://eprint.iacr.org/2019/654) — Goodell et al., "Concise Linkable Ring Signatures and Forgery Against Adversarial Keys"
- [FROST paper](https://eprint.iacr.org/2020/852) — Komlo and Goldberg, "FROST: Flexible Round-Optimized Schnorr Threshold Signatures"
- [Monero documentation](https://www.getmonero.org/resources/research-lab/) — Zero to Monero (2nd edition)
- [frost-ed25519 crate](https://docs.rs/frost-ed25519) — FROST implementation used by this library
