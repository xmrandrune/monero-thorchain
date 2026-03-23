# Architecture

This document explains how the code is organized, how modules relate to each other, and the design decisions behind the architecture.

## Layer Model

The codebase has four layers, each building on the one below:

```
┌─────────────────────────────────────────────────────────┐
│  FFI Layer (src/ffi/)                                   │
│  23 extern "C" functions — Go/cgo boundary              │
├─────────────────────────────────────────────────────────┤
│  Protocol Layer                                         │
│  ┌──────────────┐ ┌────────────┐ ┌───────────────────┐  │
│  │ DKG (keygen/) │ │ CLSAG      │ │ Commitments       │  │
│  │ 3-round FROST │ │ (clsag/)   │ │ (commitment/)     │  │
│  │ key generation│ │ threshold  │ │ Pedersen C=xG+aH  │  │
│  └──────────────┘ │ ring sigs  │ └───────────────────┘  │
│                   └────────────┘                        │
├─────────────────────────────────────────────────────────┤
│  Crypto Primitives                                      │
│  ┌──────────────┐ ┌────────────┐ ┌───────────────────┐  │
│  │ Monero       │ │ Crypto     │ │ FROST              │  │
│  │ (monero/)    │ │ (crypto/)  │ │ (frost/)           │  │
│  │ types, hash, │ │ hash_to_   │ │ Lagrange           │  │
│  │ keys, base58,│ │ point,     │ │ coefficients       │  │
│  │ address      │ │ key_image  │ │                    │  │
│  └──────────────┘ └────────────┘ └───────────────────┘  │
├─────────────────────────────────────────────────────────┤
│  External Crates                                        │
│  frost-ed25519, curve25519-dalek, sha3, zeroize,        │
│  monero-generators-mirror                               │
└─────────────────────────────────────────────────────────┘
```

## Module Reference

### `monero/` — Monero Primitives

Everything specific to Monero's cryptographic conventions.

| File | Types / Functions | Purpose |
|------|-------------------|---------|
| `types.rs` | `MoneroPublicKey`, `ViewSecretKey`, `Network`, `MoneroAddress` | Core Monero type wrappers |
| `hash.rs` | `keccak256()`, `hash_to_scalar()` | Monero's hash functions (NOT SHA3-256) |
| `keys.rs` | `frost_to_monero_pubkey()`, `derive_view_key_from_shares()` | FROST ↔ Monero key conversion, threshold view key |
| `base58.rs` | `encode()`, `decode()` | Monero's custom Base58 (NOT Bitcoin Base58Check) |
| `address.rs` | `generate_address()`, `parse_address()` | Standard Monero address format (95 chars) |

**Key distinction**: Monero uses Keccak256, not SHA3-256. They differ in padding (Keccak uses `0x01`, SHA3 uses `0x06`). Monero's Base58 also differs from Bitcoin's — it processes 8-byte blocks into 11-character strings with a different alphabet.

### `frost/` — FROST Utilities

| File | Types / Functions | Purpose |
|------|-------------------|---------|
| `lagrange.rs` | `ParticipantId`, `lagrange_coefficient_at_zero()` | Scalar-field Lagrange interpolation at x=0 |

`ParticipantId(u16)` is the project's participant identifier, distinct from FROST's internal `Identifier`. Conversion between them happens in the keygen module.

### `crypto/` — Cryptographic Building Blocks

| File | Types / Functions | Purpose |
|------|-------------------|---------|
| `hash_to_point.rs` | `hash_to_point()` | Monero's `hash_to_ec`: keccak256 → Elligator map → ×8 cofactor clear |
| `key_image.rs` | `partial_key_image()`, `aggregate_key_images()`, `divide_by_eight()` | Threshold key image computation |

**Cofactor clearing**: Monero multiplies hash-to-point results by 8 (the Ed25519 cofactor) to ensure the result is in the prime-order subgroup. This is critical for key image unlinkability.

### `clsag/` — CLSAG Ring Signatures

The heart of the library. Seven files implement the full CLSAG protocol:

```
                    ┌─────────────┐
                    │  types.rs   │ ClsagSignature, ClsagContext,
                    │             │ RingMember, domain separators
                    └──────┬──────┘
                           │
              ┌────────────┼────────────┐
              ▼            ▼            ▼
      ┌──────────────┐ ┌────────┐ ┌──────────┐
      │aggregation.rs│ │nonce.rs│ │single.rs │
      │ μ_P, μ_C     │ │ nonce  │ │ reference│
      │ computation  │ │ commit │ │ sign +   │
      └──────┬───────┘ │ agg    │ │ verify   │
             │         └───┬────┘ └──────────┘
             ▼             ▼
      ┌─────────────┐ ┌──────────┐
      │challenge.rs │ │response.rs│
      │ challenge   │ │ partial  │
      │ chain       │ │ response │
      │ computation │ │ aggregate│
      └──────┬──────┘ └─────┬────┘
             │              │
             ▼              ▼
         ┌──────────────────────┐
         │       sign.rs        │
         │ assemble_signature   │
         │ verify_structure     │
         └──────────────────────┘
```

| File | Responsibility |
|------|---------------|
| `types.rs` | Data structures: `ClsagSignature` (s[], c1, I, D), `ClsagContext` (message, ring, real_index, C_offset), `RingMember` (pubkey + commitment). Domain separator constants for hashing. |
| `aggregation.rs` | Computes `μ_P` and `μ_C` — the aggregation coefficients that combine the spend key and commitment key contributions. Hash: `CLSAG_agg_0` for μ_P, `CLSAG_agg_1` for μ_C. |
| `nonce.rs` | `NonceSecrets` (zeroized on drop): four random scalars (d, e for G and H basepoints). `NonceCommitment`: public commitments to nonces. `AggregatedNonceCommitment`: combined nonces from all signers, plus binding coefficient computation. |
| `challenge.rs` | Computes the ring of challenges `c[0], c[1], ..., c[n-1]`. Starts from the real signer's position, generates random responses for decoys, and chains hashes around the ring until it wraps back. |
| `response.rs` | `compute_partial_response()`: each signer computes `r_i = α_i - c · λ_i · (μ_P · s_i + μ_C · z_i)` where α is the combined nonce, λ is the Lagrange coefficient, s is the spend share, and z is the commitment blinding difference. `aggregate_responses()` sums partials. |
| `sign.rs` | `assemble_signature()`: places the aggregated real response and decoy responses into the correct ring positions. `verify_signature_structure()`: checks lengths and non-zero values. |
| `single.rs` | Non-threshold reference implementation: `clsag_sign_single()` and `clsag_verify()`. The verifier is used by both single and threshold paths — a threshold signature passes the same verification as a single-signer one. |

### `commitment/` — Pedersen Commitments

Monero hides transaction amounts using Pedersen commitments: `C = x·G + a·H` where `x` is a blinding factor, `a` is the amount, `G` is the standard basepoint, and `H` is a second generator.

| Function | Purpose |
|----------|---------|
| `commit_amount(blinding, amount)` | Create commitment to a specific amount |
| `compute_z(input_blinding, pseudo_blinding)` | Compute the adjusted secret for CLSAG signing |
| `generate_output_blindings(n, rng)` | Generate random blinding factors for outputs |
| `generate_pseudo_outputs(...)` | Create pseudo output commitments (last blinding balances the equation) |
| `commitment_verify_balance(inputs, outputs, fee)` | Verify `Σ inputs - Σ outputs - fee·H = 0` |

The module also exports 4 `extern "C"` functions directly (these predate the FFI module and are kept for backward compatibility).

### `keygen/` — Distributed Key Generation

Wraps `frost-ed25519`'s 3-round DKG protocol:

```
Round 1: part1(id, threshold, n, rng) → (Round1State, Round1Package)
Round 2: part2(state, other_r1_packages) → (Round2State, Vec<Round2Package>)
Finalize: part3(state, other_r1_packages, my_r2_packages) → DkgResult
```

Key design decisions:
- **Self-filtering**: Round 2 and finalize accept ALL packages from ALL participants. The wrapper filters `if pkg.to_participant != my_id { continue; }` internally. This simplifies the caller's job — just broadcast everything.
- **Package serialization**: `Round1Package` and `Round2Package` have `to_bytes()`/`from_bytes()` for network transport. Round 2 packages include `from_participant` and `to_participant` fields.
- **Type conversion**: FROST's internal `Identifier` ↔ project's `ParticipantId`. FROST's `VerifyingKey` → bytes → `CompressedEdwardsY` → decompress → `MoneroPublicKey`.

### `wallet/` — Wallet State Serialization

| Type | Format | Contains Secrets? |
|------|--------|-------------------|
| `WalletConfig` | JSON + bincode | No — public keys, threshold, participant list |
| `ParticipantSecrets` | Manual binary (34 bytes) | Yes — participant ID + secret share |

`WalletConfig` is safe to store on disk or transmit. `ParticipantSecrets` implements `Zeroize + ZeroizeOnDrop` and uses manual serialization (never serde/JSON) to prevent accidental exposure.

### `ffi/` — Foreign Function Interface

Translates between Rust types and C-compatible byte arrays:

| File | Functions | Purpose |
|------|-----------|---------|
| `error.rs` | Error code constants | `FFI_OK` through `FFI_ERR_THRESHOLD_NOT_MET` |
| `handles.rs` | `HandleTable<T>` | Generic map for opaque state (DKG round states, nonce secrets) |
| `dkg.rs` | 3 functions | DKG round1/round2/finalize with length-prefixed package I/O |
| `key_image.rs` | 6 functions | All key image operations |
| `clsag.rs` | 10 functions + helpers | Full signing pipeline, binding coefficient, verification |

**Handle lifecycle**: Handles are single-use. `ffi_dkg_round1` returns a handle consumed by `ffi_dkg_round2`. `ffi_nonce_generate` returns a handle consumed by `ffi_compute_partial_response`. Using a consumed handle returns `FFI_ERR_HANDLE_NOT_FOUND`. This prevents misuse like nonce reuse.

**Thread safety**: Handle tables use `LazyLock<Mutex<HandleTable<T>>>` — safe for concurrent access from multiple goroutines.

## Data Flow: Signing a Transaction

Here is how data flows through the modules when two participants sign a Monero transaction:

```
                           ┌──────────────────────────┐
                           │     Transaction data     │
                           │  message, ring, amounts  │
                           └────────────┬─────────────┘
                                        │
                ┌───────────────────────┼───────────────────────┐
                ▼                       ▼                       ▼
         ┌──────────────┐    ┌───────────────────┐    ┌──────────────────┐
         │  commitment/ │    │     crypto/       │    │     clsag/       │
         │              │    │                   │    │                  │
         │ Create input │    │ hash_to_point(P)  │    │ NonceSecrets::   │
         │ + pseudo     │    │ → Hp(P)           │    │   generate()     │
         │ commitments  │    │                   │    │ → commitment     │
         │              │    │ partial_key_image  │    │                  │
         │ compute_z()  │    │ → partial I       │    │ aggregate nonces │
         └──────┬───────┘    │                   │    │                  │
                │            │ aggregate → I     │    │ binding_coeff    │
                │            └────────┬──────────┘    │                  │
                │                     │               │ AggregationCoeff │
                │                     │               │ → μ_P, μ_C       │
                │                     ▼               │                  │
                │              ┌──────────────┐       │ challenge_chain  │
                │              │ D = z·Hp(P)  │       │ → c1, c_l,      │
                │              │ D/8 (stored) │       │   decoy s[]      │
                │              └──────┬───────┘       │                  │
                │                     │               │ partial_response │
                └─────────────────────┼───────────────│ per signer       │
                                      │               │                  │
                                      │               │ aggregate →      │
                                      │               │   s[real]        │
                                      │               │                  │
                                      │               │ assemble →       │
                                      │               │   signature      │
                                      │               │                  │
                                      │               │ clsag_verify()   │
                                      │               └──────────────────┘
                                      │                        │
                                      ▼                        ▼
                              ┌─────────────────────────────────────┐
                              │  ClsagSignature { s[], c1, I, D }  │
                              │  Serialized: s[] || c1 || D        │
                              │  (I carried separately in tx input)│
                              └─────────────────────────────────────┘
```

## Design Decisions

### Why not use monero-rs?

The `monero-rs` crate provides Monero transaction parsing and serialization, but we need low-level control over individual cryptographic operations (hash_to_point, CLSAG challenge chain internals). Implementing these directly gives us:
1. Exact control over the threshold signing protocol
2. No dependency on monero-rs's internal type system
3. Ability to verify each step against Monero's C++ reference

### Why FROST ed25519 specifically?

Monero uses Ed25519 (the same curve as standard EdDSA, but with different signature schemes). FROST on Ed25519 gives us compatible key shares — the group public key is a standard Ed25519 point that maps directly to a Monero public spend key.

### Why separate single.rs and the threshold path?

`clsag_sign_single` serves as a reference implementation. The threshold path produces signatures that pass the same `clsag_verify` function. If the threshold path produces a signature that fails verification, you can compare against single-signer output to isolate the bug.

### Why cdylib + rlib?

`rlib` for Rust tests and potential Rust consumers. `cdylib` for the shared library loaded by Go via cgo. Both are built from the same source.

### Why opaque handles instead of passing state as bytes?

DKG round states and nonce secrets contain internal FROST types that can't be safely serialized to bytes and back. Handles keep these in Rust memory, referenced by a `u64` ID. This also prevents callers from accidentally inspecting or copying secret nonce material.

## Adding New Functionality

### Adding a new FFI function

1. Implement the Rust logic in the appropriate module (e.g., `clsag/`, `crypto/`)
2. Add the `extern "C"` wrapper in `src/ffi/` with null checks, point validation, and error codes
3. Add the `extern` declaration in the cgo preamble of `go/frost/frost.go`
4. Add the Go wrapper function with proper memory handling
5. Add tests at both layers
6. Run `cargo test` (Rust) and `go test -v` (Go)

### Adding a new module

1. Create `src/newmod/mod.rs`
2. Add `pub mod newmod;` to `src/lib.rs`
3. Keep the module self-contained — expose types via `pub use` in mod.rs
4. Add unit tests within the module, integration tests in `tests/`
