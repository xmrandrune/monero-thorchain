# Security Review Checklist

Areas requiring scrutiny before production use.

---

## Cryptographic Implementation

### CLSAG Correctness

- [ ] Challenge chain matches Monero's `rctSigs.cpp` implementation
- [ ] Aggregation coefficients (μ_P, μ_C) use correct domain separators
- [ ] Domain separators: `CLSAG_agg_0`, `CLSAG_agg_1`, `CLSAG_round`
- [ ] Key image: I = x · Hp(P), not x · G
- [ ] Commitment key image: D = z · Hp(P)
- [ ] D/8 used for aggregation coefficients, D full for challenge chain
- [ ] Signature format: s[0..n] || c1 || D (key image I separate)

### FROST Integration

- [ ] Lagrange interpolation evaluates at zero
- [ ] Participant IDs are NonZeroU16 (1-indexed, not 0)
- [ ] Binding coefficient includes all signer identities
- [ ] Nonce commitment format matches FROST spec
- [ ] Partial responses correctly weighted by Lagrange coefficients

### Threshold Security

- [ ] Any t participants can sign (not fixed subset)
- [ ] Fewer than t participants learn nothing about key
- [ ] Rogue key attacks prevented by DKG commitment proofs
- [ ] Nonce reuse impossible (single-use handles)
- [ ] No key leakage from partial signatures

---

## Implementation Safety

### Memory Safety

- [ ] No use-after-free (handles consumed on use)
- [ ] No buffer overflows (all lengths validated before access)
- [ ] No null pointer dereferences (all pointers checked)
- [ ] Secrets zeroized on drop where applicable

### Error Handling

- [ ] All FFI functions return error codes (never panic across FFI)
- [ ] Invalid curve points rejected (decompression verified)
- [ ] Malformed inputs produce errors, not undefined behavior
- [ ] Handle table operations are atomic

### Thread Safety

- [ ] Handle tables protected by mutexes
- [ ] No data races on concurrent FFI calls
- [ ] LazyLock initialization is thread-safe

---

## Comparison Points

### Against FROST Paper (eprint 2020/852)

- [ ] DKG rounds match Section 3
- [ ] Signing rounds match Section 4
- [ ] Binding coefficient computation matches Section 4.3
- [ ] Aggregation matches Section 4.5

### Against CLSAG Paper (eprint 2019/654)

- [ ] Ring signature structure matches Section 3
- [ ] Challenge computation matches Section 3.2
- [ ] Key image computation matches Section 2.3
- [ ] Verification equation matches Section 3.3

### Against Monero Source

- [ ] `genRctSimple` flow (rctSigs.cpp)
- [ ] `verRctCLSAGSimple` verification
- [ ] `hash_to_p3` / Hp implementation (crypto.cpp)
- [ ] Domain separator strings exact match

---

## Edge Cases to Test

### DKG

- [ ] Threshold = 1 (degenerates to single-party)
- [x] Threshold = n (all parties required) — test_dkg_threshold_equals_n
- [ ] Duplicate participant IDs rejected
- [x] Invalid threshold (t > n) rejected — test_dkg_invalid_threshold_exceeds_n
- [x] Participant ID = 0 rejected — test_dkg_invalid_participant_id_zero

### Signing

- [x] Ring size = 1 — integration_3::test_threshold_clsag_ring_size_1
- [x] Ring size = 11 — integration_3::test_threshold_clsag_ring_size_11
- [x] Ring size = 16 — test_ring_size_16_monero_max
- [x] Real index at boundaries (0, n-1) — test_real_index_boundaries
- [x] All-zero message — test_all_zero_message
- [ ] Identity point in ring (should reject)

### Key Images

- [x] Partial aggregation with wrong participant set — test_key_image_wrong_participant_set
- [ ] Duplicate partials in aggregation
- [ ] Zero partial contribution

---

## FFI Boundary

### Input Validation

- [ ] Null pointer checks on all pointer params
- [ ] Length validation before slice creation
- [ ] Point decompression checked (reject invalid points)
- [ ] Scalar range not explicitly checked (curve25519-dalek handles)

### Output Safety

- [ ] Buffer sizes validated before writes
- [ ] Output lengths written to out-params
- [ ] Handles properly inserted/removed from tables

---

## Attack Vectors

### Cryptographic Attacks

- [ ] Rogue key attack (mitigated by DKG proofs)
- [ ] Nonce reuse attack (mitigated by single-use handles)
- [ ] Related-key attack (review key derivation)
- [ ] Small subgroup attack (use of cofactor multiplication)

### Implementation Attacks

- [ ] Timing side channels (constant-time deps help)
- [ ] Memory disclosure (zeroization)
- [ ] Integer overflow (Rust prevents, but check unsafe blocks)

---

## Test Gaps

### Missing Tests

- [ ] Cross-implementation verification (sign here, verify in Monero)
- [x] Malicious participant simulation — test_adversarial
- [x] Partial DKG completion — test_adversarial
- [x] Maximum ring size stress test — test_adversarial
- [x] Concurrent signing sessions — test_adversarial

### Recommended Additions

- [ ] Fuzzing with cargo-fuzz
- [x] Property testing (manual) — test_adversarial
- [ ] Formal verification of core algorithms

---

## External Audit Scope

Priority areas for professional review:

1. **src/clsag/** — Ring signature implementation (highest risk)
2. **src/keygen/** — DKG wrapper correctness
3. **src/ffi/** — Memory safety at boundary
4. **go/frost/** — CGO memory management

Estimated audit duration: 4-6 weeks for thorough review.

---

## Sign-Off Criteria

Before production use:

- [ ] All checklist items reviewed
- [ ] No critical issues outstanding
- [ ] External audit complete
- [ ] Audit findings addressed
- [ ] Community review period (30+ days)
- [ ] Cross-implementation testing passed
