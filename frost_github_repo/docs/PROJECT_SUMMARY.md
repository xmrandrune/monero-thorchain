# frost-monero-threshold — Technical Summary

## Purpose

Rust library enabling **threshold CLSAG signatures** for Monero. Allows t-of-n participants to collaboratively sign transactions without any single party holding the full private key.

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    frost-monero-threshold                   │
├─────────────────────────────────────────────────────────────┤
│  keygen/       DKG wrapper (frost-ed25519)                 │
│  monero/       Key derivation, addresses                    │
│  frost/        Lagrange interpolation                       │
│  crypto/       Hash-to-point (Hp)                          │
│  clsag/        Threshold ring signatures                    │
│  commitment/   Pedersen commitments                         │
│  ffi/          C-compatible interface (23 functions)        │
├─────────────────────────────────────────────────────────────┤
│  Dependencies: frost-ed25519, curve25519-dalek, sha3       │
└─────────────────────────────────────────────────────────────┘
```

## Cryptographic Primitives

### Distributed Key Generation (FROST DKG)

3-round protocol producing secret shares without trusted dealer:

```
Round 1: Generate commitment, broadcast
Round 2: Generate shares for each participant, send privately
Round 3: Verify and derive group public key
```

Each participant holds:
- Secret share (never leaves their device)
- Group public key (shared)
- Other participants' verifying shares

### Key Images

Monero uses key images to prevent double-spending without revealing which output is spent.

**Threshold computation**:
```
I = Σ (λ_i · x_i · Hp(P))  for i in signing set
D = Σ (λ_i · z_i · Hp(P))  for commitment key image
```

Where λ_i are Lagrange coefficients computed at zero.

### CLSAG Ring Signatures

Compact Linkable Spontaneous Anonymous Group signatures. The library computes:

1. **Aggregation coefficients**: μ_P, μ_C from context
2. **Challenge chain**: c_1, c_2, ..., c_n cycling through ring
3. **Partial responses**: Each signer contributes s_i
4. **Final signature**: s[0..n] || c_1 || D

### Pedersen Commitments

```
C = x·G + a·H
```

Where x is blinding factor, a is amount, H is alternate generator.

## API Overview

### DKG (3 functions)

```rust
dkg_round1(id, threshold, n, entropy) → (state, package)
dkg_round2(state, packages) → (state, packages)
dkg_finalize(state, r1_pkgs, r2_pkgs) → DkgResult
```

### Key Images (6 functions)

```rust
compute_hp(pubkey) → point
partial_key_image(share, id, all_ids, pubkey) → partial
aggregate_key_images(partials, ids) → key_image
partial_commitment_key_image(z, id, all_ids, pubkey) → partial
aggregate_commitment_key_images(partials, ids) → D
divide_by_eight(point) → point
```

### CLSAG Signing (10 functions)

```rust
nonce_generate(id, pubkey, entropy) → (handle, commitment)
nonce_aggregate(commitments) → aggregated
nonce_free(handle)
compute_binding_coefficient(agg_nonce, message) → rho
compute_aggregation_coefficients(ctx, I, D_8) → (μ_P, μ_C)
compute_challenge_chain(ctx, nonces, coeffs, ...) → chain
compute_partial_response(nonce, challenge, secrets, ...) → response
aggregate_responses(partials, ids) → s_real
assemble_signature(s_real, decoys, c1, D, I, ...) → signature
clsag_verify(signature, key_image, message, ring, ...) → bool
```

### Commitments (4 functions)

```rust
commitment_create(blinding, amount) → commitment
commitment_compute_z(input_blind, pseudo_blind) → z
commitment_h_generator() → H
commitment_verify_balance(inputs, outputs, fee) → bool
```

## Security Properties

### What This Library Provides

| Property | Guarantee |
|----------|-----------|
| Threshold security | t-of-n required to sign |
| No trusted dealer | DKG is fully distributed |
| Unlinkability | Ring signatures hide real signer |
| Linkability | Same key image = double spend |
| Constant-time ops | Via curve25519-dalek |

### What Integrators Must Ensure

| Concern | Requirement |
|---------|-------------|
| Entropy | Cryptographically secure RNG |
| Key storage | Encrypt secret shares at rest |
| Transport | Secure channels for DKG packages |
| Nonce handling | Never reuse (library enforces single-use handles) |
| Decoy selection | Proper gamma distribution per Monero protocol |

## Test Coverage

```
Unit tests:           170+
Integration tests:     36+
Total:                223+
All passing:          Yes
```

Coverage includes:
- DKG: various thresholds, serialization, error cases
- Key images: partial, aggregate, commitment key images
- CLSAG: single-party baseline, threshold signing, verification
- Commitments: creation, balance verification

## Building

```bash
cargo build --release
cargo test
```

Output: `target/release/libfrost_monero_threshold.so`

## Go Bindings

Located in `go/frost/`:

```bash
export LD_LIBRARY_PATH=/path/to/target/release:$LD_LIBRARY_PATH
cd go/frost
go test -v
```

## References

- Komlo & Goldberg, "FROST: Flexible Round-Optimized Schnorr Threshold Signatures" (2020)
- Noether et al., "Compact Linkable Ring Signatures and Applications" (2019)
- "Zero to Monero" v2.0 — Comprehensive Monero internals
- Monero source: `rctSigs.cpp`, `crypto.cpp`

## License

MIT OR Apache-2.0
