//! CLSAG challenge chain computation
//!
//! Computes the ring of challenges for CLSAG signatures.

#![allow(non_snake_case)]

use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::IsIdentity;
use rand_core::{CryptoRng, RngCore};

use crate::clsag::types::{domain_separator, CLSAG_ROUND, ClsagContext};
use crate::clsag::aggregation::AggregationCoefficients;
use crate::crypto::hash_to_point::hash_to_point;
use crate::monero::hash_to_scalar;

/// Challenge chain state
#[derive(Clone, Debug, PartialEq)]
pub struct ChallengeChain {
    /// First challenge (c1) - stored in signature
    pub c1: Scalar,

    /// Challenge at the real index (c[l])
    pub c_l: Scalar,

    /// Response scalars for decoys (s[i] for i != l)
    pub decoy_responses: Vec<(usize, Scalar)>,
}

/// Error during challenge chain computation
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChallengeChainError {
    /// Ring is empty
    EmptyRing,
    /// Real index out of bounds
    InvalidRealIndex { real_index: usize, ring_size: usize },
    /// Key image I is identity point
    IdentityKeyImage,
    /// Commitment key image D is identity point
    IdentityCommitmentKeyImage,
}

/// Compute a single challenge hash
///
/// c = Hn("CLSAG_round" || P || C_nonzero || C_offset || message || L || R)
///
/// Note: Uses raw C_nonzero (not adjusted) in the hash input
fn compute_challenge(
    ctx: &ClsagContext,
    L: &EdwardsPoint,
    R: &EdwardsPoint,
) -> Scalar {
    let n = ctx.ring_size();

    // Build hash input: domain || P[0..n] || C_nonzero[0..n] || C_offset || message || L || R
    let mut input = Vec::with_capacity((2 * n + 5) * 32);

    // Domain separator
    input.extend_from_slice(&domain_separator(CLSAG_ROUND));

    // Public keys P[0..n]
    for member in &ctx.ring {
        input.extend_from_slice(member.public_key.compress().as_bytes());
    }

    // Commitments C_nonzero[0..n] (raw, NOT adjusted)
    for member in &ctx.ring {
        input.extend_from_slice(member.commitment.compress().as_bytes());
    }

    // C_offset
    input.extend_from_slice(ctx.C_offset.compress().as_bytes());

    // Message
    input.extend_from_slice(&ctx.message);

    // L and R
    input.extend_from_slice(L.compress().as_bytes());
    input.extend_from_slice(R.compress().as_bytes());

    hash_to_scalar(&input)
}

/// Compute L and R for a decoy index
///
/// L = s·G + (c·mu_P)·P[i] + (c·mu_C)·C_adjusted[i]
/// R = s·Hp(P[i]) + (c·mu_P)·I + (c·mu_C)·D
///
/// CRITICAL: C_adjusted = C_nonzero - C_offset (pre-computed by caller)
fn compute_decoy_LR(
    s: &Scalar,
    c: &Scalar,
    coeffs: &AggregationCoefficients,
    P_i: &EdwardsPoint,
    C_adjusted_i: &EdwardsPoint,
    I: &EdwardsPoint,
    D: &EdwardsPoint,
) -> (EdwardsPoint, EdwardsPoint) {
    use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;

    let c_mu_P = c * coeffs.mu_P;
    let c_mu_C = c * coeffs.mu_C;

    // L = s·G + c_mu_P·P[i] + c_mu_C·C_adjusted[i]
    let L = ED25519_BASEPOINT_POINT * s + P_i * c_mu_P + C_adjusted_i * c_mu_C;

    // Hp(P[i])
    let H_i = hash_to_point(P_i.compress().to_bytes());

    // R = s·Hp(P[i]) + c_mu_P·I + c_mu_C·D
    let R = H_i * s + I * c_mu_P + D * c_mu_C;

    (L, R)
}

/// Compute the full challenge chain
///
/// # Arguments
/// * `ctx` - CLSAG signing context
/// * `aG` - Combined nonce commitment on G
/// * `aH` - Combined nonce commitment on H
/// * `I` - Key image (must not be identity)
/// * `D` - Commitment key image, full D not D/8 (must not be identity)
/// * `coeffs` - Aggregation coefficients
/// * `rng` - Random number generator for decoy responses
///
/// # Errors
/// - `EmptyRing` if ring has no members
/// - `InvalidRealIndex` if real_index >= ring size
/// - `IdentityKeyImage` if I is identity point
/// - `IdentityCommitmentKeyImage` if D is identity point
///
/// # Returns
/// The challenge chain with c1, c_l, and decoy responses
pub fn compute_challenge_chain<R: RngCore + CryptoRng>(
    ctx: &ClsagContext,
    aG: &EdwardsPoint,
    aH: &EdwardsPoint,
    I: &EdwardsPoint,
    D: &EdwardsPoint,
    coeffs: &AggregationCoefficients,
    rng: &mut R,
) -> Result<ChallengeChain, ChallengeChainError> {
    let n = ctx.ring_size();
    let l = ctx.real_index;

    // Validate inputs
    if n == 0 {
        return Err(ChallengeChainError::EmptyRing);
    }
    if l >= n {
        return Err(ChallengeChainError::InvalidRealIndex { real_index: l, ring_size: n });
    }
    if I.is_identity() {
        return Err(ChallengeChainError::IdentityKeyImage);
    }
    if D.is_identity() {
        return Err(ChallengeChainError::IdentityCommitmentKeyImage);
    }

    // Pre-compute adjusted commitments: C_adjusted[i] = C_nonzero[i] - C_offset
    let C_adjusted: Vec<EdwardsPoint> = ctx.ring.iter()
        .map(|m| m.commitment - ctx.C_offset)
        .collect();

    // Start at l+1
    let mut i = (l + 1) % n;

    // Initial challenge from aG, aH
    let mut c = compute_challenge(ctx, aG, aH);

    // Store c1 if we're starting at index 0
    let mut c1 = if i == 0 { c } else { Scalar::ZERO };

    // Decoy responses
    let mut decoy_responses = Vec::with_capacity(n.saturating_sub(1));

    // Loop around the ring until we get back to l
    while i != l {
        // Generate random response for this decoy
        // Note: decoy responses are PUBLIC (stored in signature), no zeroization needed
        let mut s_bytes = [0u8; 64];
        rng.fill_bytes(&mut s_bytes);
        let s_i = Scalar::from_bytes_mod_order_wide(&s_bytes);
        decoy_responses.push((i, s_i));

        // Get ring member
        let P_i = ctx.ring[i].public_key;
        let C_adj_i = C_adjusted[i];

        // Compute L, R for this decoy
        let (L, R) = compute_decoy_LR(&s_i, &c, coeffs, &P_i, &C_adj_i, I, D);

        // Next challenge
        c = compute_challenge(ctx, &L, &R);

        // Move to next index
        i = (i + 1) % n;

        // Store c1 when we wrap to 0
        if i == 0 {
            c1 = c;
        }
    }

    // c is now c[l]
    Ok(ChallengeChain {
        c1,
        c_l: c,
        decoy_responses,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clsag::types::{ClsagContext, RingMember};
    use crate::clsag::aggregation::AggregationCoefficients;
    use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
    use curve25519_dalek::Scalar;
    use rand::rngs::OsRng;

    fn make_test_context(ring_size: usize, real_index: usize) -> ClsagContext {
        let G = ED25519_BASEPOINT_POINT;

        let ring: Vec<RingMember> = (0..ring_size)
            .map(|i| RingMember {
                public_key: G * Scalar::from((i + 1) as u64),
                commitment: G * Scalar::from((i + 100) as u64),
            })
            .collect();

        ClsagContext {
            message: [0xAB; 32],
            ring,
            real_index,
            C_offset: G * Scalar::from(50u64),
        }
    }

    #[test]
    fn test_compute_challenge_deterministic() {
        let ctx = make_test_context(3, 1);
        let G = ED25519_BASEPOINT_POINT;
        let L = G * Scalar::from(10u64);
        let R = G * Scalar::from(20u64);

        let c1 = compute_challenge(&ctx, &L, &R);
        let c2 = compute_challenge(&ctx, &L, &R);

        assert_eq!(c1, c2);
    }

    #[test]
    fn test_compute_challenge_changes_with_input() {
        let ctx = make_test_context(3, 1);
        let G = ED25519_BASEPOINT_POINT;

        let L1 = G * Scalar::from(10u64);
        let R1 = G * Scalar::from(20u64);
        let c1 = compute_challenge(&ctx, &L1, &R1);

        let L2 = G * Scalar::from(11u64);
        let c2 = compute_challenge(&ctx, &L2, &R1);

        assert_ne!(c1, c2);
    }

    #[test]
    fn test_challenge_chain_produces_correct_count() {
        let ctx = make_test_context(5, 2);
        let G = ED25519_BASEPOINT_POINT;

        let aG = G * Scalar::from(100u64);
        let aH = G * Scalar::from(200u64);
        let I = G * Scalar::from(300u64);
        let D = G * Scalar::from(400u64);

        let coeffs = AggregationCoefficients {
            mu_P: Scalar::from(2u64),
            mu_C: Scalar::from(3u64),
        };

        let chain = compute_challenge_chain(&ctx, &aG, &aH, &I, &D, &coeffs, &mut OsRng).unwrap();

        // Should have n-1 decoy responses
        assert_eq!(chain.decoy_responses.len(), 4);

        // Decoy indices should not include real index
        for (idx, _) in &chain.decoy_responses {
            assert_ne!(*idx, 2);
        }
    }

    #[test]
    fn test_challenge_chain_c1_is_set() {
        let ctx = make_test_context(4, 1);
        let G = ED25519_BASEPOINT_POINT;

        let aG = G * Scalar::from(100u64);
        let aH = G * Scalar::from(200u64);
        let I = G * Scalar::from(300u64);
        let D = G * Scalar::from(400u64);

        let coeffs = AggregationCoefficients {
            mu_P: Scalar::from(2u64),
            mu_C: Scalar::from(3u64),
        };

        let chain = compute_challenge_chain(&ctx, &aG, &aH, &I, &D, &coeffs, &mut OsRng).unwrap();

        assert_ne!(chain.c1, Scalar::ZERO);
        assert_ne!(chain.c_l, Scalar::ZERO);
    }

    #[test]
    fn test_challenge_chain_deterministic_with_seeded_rng() {
        use rand::SeedableRng;
        use rand_chacha::ChaCha20Rng;

        let ctx = make_test_context(3, 0);
        let G = ED25519_BASEPOINT_POINT;

        let aG = G * Scalar::from(50u64);
        let aH = G * Scalar::from(60u64);
        let I = G * Scalar::from(70u64);
        let D = G * Scalar::from(80u64);

        let coeffs = AggregationCoefficients {
            mu_P: Scalar::from(2u64),
            mu_C: Scalar::from(3u64),
        };

        let mut rng1 = ChaCha20Rng::seed_from_u64(12345);
        let mut rng2 = ChaCha20Rng::seed_from_u64(12345);

        let chain1 = compute_challenge_chain(&ctx, &aG, &aH, &I, &D, &coeffs, &mut rng1).unwrap();
        let chain2 = compute_challenge_chain(&ctx, &aG, &aH, &I, &D, &coeffs, &mut rng2).unwrap();

        assert_eq!(chain1, chain2);
    }

    #[test]
    fn test_challenge_chain_ring_size_1() {
        let ctx = make_test_context(1, 0);
        let G = ED25519_BASEPOINT_POINT;

        let aG = G * Scalar::from(100u64);
        let aH = G * Scalar::from(200u64);
        let I = G * Scalar::from(300u64);
        let D = G * Scalar::from(400u64);

        let coeffs = AggregationCoefficients {
            mu_P: Scalar::from(2u64),
            mu_C: Scalar::from(3u64),
        };

        let chain = compute_challenge_chain(&ctx, &aG, &aH, &I, &D, &coeffs, &mut OsRng).unwrap();

        assert_eq!(chain.decoy_responses.len(), 0);
        assert_eq!(chain.c1, chain.c_l);
        assert_ne!(chain.c1, Scalar::ZERO);
    }

    #[test]
    fn test_challenge_chain_real_index_last() {
        let ctx = make_test_context(4, 3);
        let G = ED25519_BASEPOINT_POINT;

        let aG = G * Scalar::from(100u64);
        let aH = G * Scalar::from(200u64);
        let I = G * Scalar::from(300u64);
        let D = G * Scalar::from(400u64);

        let coeffs = AggregationCoefficients {
            mu_P: Scalar::from(2u64),
            mu_C: Scalar::from(3u64),
        };

        let chain = compute_challenge_chain(&ctx, &aG, &aH, &I, &D, &coeffs, &mut OsRng).unwrap();

        assert_eq!(chain.decoy_responses.len(), 3);
        assert_ne!(chain.c1, Scalar::ZERO);

        let indices: Vec<usize> = chain.decoy_responses.iter().map(|(i, _)| *i).collect();
        assert_eq!(indices, vec![0, 1, 2]);
    }

    #[test]
    fn test_challenge_chain_rejects_empty_ring() {
        let ctx = ClsagContext {
            message: [0xAB; 32],
            ring: vec![],
            real_index: 0,
            C_offset: ED25519_BASEPOINT_POINT,
        };
        let G = ED25519_BASEPOINT_POINT;

        let coeffs = AggregationCoefficients {
            mu_P: Scalar::from(2u64),
            mu_C: Scalar::from(3u64),
        };

        let result = compute_challenge_chain(
            &ctx, &G, &G, &G, &G, &coeffs, &mut OsRng
        );

        assert_eq!(result, Err(ChallengeChainError::EmptyRing));
    }

    #[test]
    fn test_challenge_chain_rejects_invalid_real_index() {
        let ctx = make_test_context(3, 5);
        let G = ED25519_BASEPOINT_POINT;

        let coeffs = AggregationCoefficients {
            mu_P: Scalar::from(2u64),
            mu_C: Scalar::from(3u64),
        };

        let result = compute_challenge_chain(
            &ctx, &G, &G, &G, &G, &coeffs, &mut OsRng
        );

        assert_eq!(result, Err(ChallengeChainError::InvalidRealIndex {
            real_index: 5,
            ring_size: 3
        }));
    }

    #[test]
    fn test_challenge_chain_rejects_identity_key_image() {
        let ctx = make_test_context(3, 1);
        let G = ED25519_BASEPOINT_POINT;
        let identity = EdwardsPoint::default();

        let coeffs = AggregationCoefficients {
            mu_P: Scalar::from(2u64),
            mu_C: Scalar::from(3u64),
        };

        let result = compute_challenge_chain(
            &ctx, &G, &G, &identity, &G, &coeffs, &mut OsRng
        );

        assert_eq!(result, Err(ChallengeChainError::IdentityKeyImage));
    }

    #[test]
    fn test_challenge_chain_rejects_identity_commitment_key_image() {
        let ctx = make_test_context(3, 1);
        let G = ED25519_BASEPOINT_POINT;
        let identity = EdwardsPoint::default();

        let coeffs = AggregationCoefficients {
            mu_P: Scalar::from(2u64),
            mu_C: Scalar::from(3u64),
        };

        let result = compute_challenge_chain(
            &ctx, &G, &G, &G, &identity, &coeffs, &mut OsRng
        );

        assert_eq!(result, Err(ChallengeChainError::IdentityCommitmentKeyImage));
    }

    #[test]
    fn test_c_adjusted_vs_raw_matters() {
        let G = ED25519_BASEPOINT_POINT;

        let C_nonzero = G * Scalar::from(100u64);
        let C_offset = G * Scalar::from(30u64);
        let C_adjusted = C_nonzero - C_offset;

        assert_ne!(C_nonzero, C_adjusted);
        assert_eq!(C_nonzero - C_adjusted, C_offset);
    }
}
