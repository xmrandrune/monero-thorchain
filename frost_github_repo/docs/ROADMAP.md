# Integration Roadmap

This library provides the cryptographic foundation. Here's what's needed to integrate with a Monero-supporting system.

---

## What This Library Does

```
Threshold DKG (key generation without trusted dealer)
Threshold key images (I and D computation)
Threshold CLSAG signing (ring signatures)
Pedersen commitment operations
FFI layer (C-compatible, 23 functions)
Go bindings
```

## What This Library Does NOT Do

```
Monero blockchain interaction (RPC, scanning)
Transaction construction (inputs, outputs, fees)
Decoy selection (ring member sampling)
Bulletproofs/Bulletproofs+ (range proofs)
Wallet functionality (balance, history)
Network communication (P2P, coordinator)
```

---

## Integration Components Needed

### 1. Blockchain Client

Interface with `monerod`:

```
- Get blocks and transactions
- Submit raw transactions
- Query output distribution (for decoy selection)
- Get current fee estimates
```

### 2. Block Scanner

Detect incoming transactions:

```
- Derive one-time addresses for vault
- Try decrypting outputs with view key
- Extract amounts from commitments
- Track confirmations
```

### 3. Transaction Builder

Construct valid Monero transactions:

```
- Select decoys using gamma distribution
- Build transaction structure (inputs, outputs, extra)
- Generate Bulletproofs+ range proofs
- Compute pseudo output commitments
- Prepare signing context for threshold CLSAG
```

### 4. Coordinator

Orchestrate threshold operations:

```
- Manage DKG rounds between participants
- Collect and distribute nonce commitments
- Aggregate partial signatures
- Verify before broadcast
```

### 5. State Management

Track vault state:

```
- Unspent outputs (UTXOs)
- Pending transactions
- Key shares (encrypted storage)
- Vault migrations
```

---

## Signing Flow

```
1. Coordinator: "We need to sign transaction X"

2. Each signer:
   - Compute partial key image
   - Generate nonce, broadcast commitment

3. Coordinator:
   - Aggregate key images -> I, D
   - Aggregate nonces
   - Build ring with decoys
   - Compute challenge chain
   - Distribute binding coefficient + challenge

4. Each signer:
   - Compute partial response
   - Send to coordinator

5. Coordinator:
   - Aggregate responses -> s[real_index]
   - Assemble signature
   - Verify locally
   - Broadcast transaction
```

---

## Dependencies for Full Integration

| Component | Options |
|-----------|---------|
| Monero RPC | Custom client or existing library |
| Bulletproofs+ | monero-rs, or FFI to Monero C++ |
| Key storage | Platform-specific secure storage |
| Coordinator | Custom protocol or existing TSS framework |

---

## Testing Phases

### Phase 1: Unit Tests
- Test each component in isolation
- Mock blockchain interactions

### Phase 2: Integration Tests
- End-to-end with local monerod
- Testnet/stagenet transactions

### Phase 3: Security Review
- External audit of cryptographic code
- Penetration testing of integration

### Phase 4: Production
- Mainnet with conservative limits
- Gradual increase after confidence

---

## Resources

### Monero Documentation
- [Zero to Monero v2](https://www.getmonero.org/library/Zero-to-Monero-2-0-0.pdf)
- [Monero Source](https://github.com/monero-project/monero)

### Related Libraries
- [monero-rs](https://github.com/monero-rs/monero-rs) — Rust Monero library
- [monero-rpc-rs](https://github.com/monero-rs/monero-rpc-rs) — RPC client

### Papers
- FROST: https://eprint.iacr.org/2020/852
- CLSAG: https://eprint.iacr.org/2019/654
