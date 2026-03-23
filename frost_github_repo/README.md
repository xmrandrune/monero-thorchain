# frost-monero-threshold

## Threshold CLSAG Signatures for Monero

Enables *t*-of-*n* participants to collaboratively sign Monero transactions without any single party holding the full private key.

## Status

- 223 Rust tests passing
- 3 Go integration tests passing
- **SECURITY REVIEW REQUESTED** — Community audit welcome
- License: MIT OR Apache-2.0

## What This Is

Monero's CLSAG ring signatures are made threshold-aware. Multiple parties hold key shares, cooperate to sign, and produce signatures indistinguishable from single-signer CLSAG.

## Architecture

```
DKG (3-round distributed key gen)
    ↓
Key Image Computation (threshold-aware)
    ↓
CLSAG Signing (collaborative ring signatures)
    ↓
Verification (standard Monero crypto)
```

## Components

- `src/clsag/` — Threshold ring signatures
- `src/frost/` — FROST protocol primitives
- `src/monero/` — Monero primitives (keys, addresses, base58)
- `src/ffi/` — C-compatible interface (23 functions)
- `go/frost/` — Go bindings
- `tests/` — 223+ passing tests

## Build

```bash
cargo build --release
cargo test
```

## Security Review

This implementation is **not audited**. If you're a Monero or ThorChain developer reviewing this:

- Check `docs/SECURITY_REVIEW_CHECKLIST.md`
- Review `docs/ARCHITECTURE.md` for full details
- Contact: [PGP key will be added]

## Protocol

FROST (Flexible Round-Optimized Schnorr Threshold) signatures on ed25519, adapted for Monero's CLSAG.

Key papers:
- Komlo & Goldberg, "FROST" (2020)
- Noether et al., "Compact Linkable Ring Signatures" (2019)
- "Zero to Monero" v2.0

## License

Dual-licensed: MIT OR Apache-2.0

---

**Request**: If you're a core developer, please review and provide feedback. This could enable new privacy-preserving coordination primitives for Monero and potentially ThorChain interoperability.
