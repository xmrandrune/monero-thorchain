//! CLSAG aggregation coefficients
//!
//! Computes mu_P and mu_C used to combine the key image and commitment
//! components into a single verification equation.
//!
//! mu_P = Hn("CLSAG_agg_0" || P || C_nonzero || I || D/8 || C_offset)
//! mu_C = Hn("CLSAG_agg_1" || P || C_nonzero || I || D/8 || C_offset)

#![allow(non_snake_case)]

use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::scalar::Scalar;

use crate::clsag::types::{domain_separator, CLSAG_AGG_0, CLSAG_AGG_1, ClsagContext};
use crate::monero::hash_to_scalar;

/// Aggregation coefficients for CLSAG
#[derive(Clone, Debug)]
pub struct AggregationCoefficients {
    /// Coefficient for key image component
    pub mu_P: Scalar,

    /// Coefficient for commitment component
    pub mu_C: Scalar,
}

/// Compute the hash input shared by both mu_P and mu_C
///
/// Layout: domain(32) || P[0..n](n*32) || C_nonzero[0..n](n*32) || I(32) || D_8(32) || C_offset(32)
///
/// Total: (2n + 4) * 32 bytes
fn aggregation_hash_input(
    domain: &[u8],
    ctx: &ClsagContext,
    I: &EdwardsPoint,
    D_8: &EdwardsPoint,
) -> Vec<u8> {
    let n = ctx.ring_size();
    let mut input = Vec::with_capacity((2 * n + 4) * 32);

    // Domain separator (zero-padded to 32 bytes)
    input.extend_from_slice(&domain_separator(domain));

    // Public keys P[0..n]
    for member in &ctx.ring {
        input.extend_from_slice(member.public_key.compress().as_bytes());
    }

    // Commitments C_nonzero[0..n] (raw, NOT adjusted)
    for member in &ctx.ring {
        input.extend_from_slice(member.commitment.compress().as_bytes());
    }

    // Key image I
    input.extend_from_slice(I.compress().as_bytes());

    // Commitment key image D/8 (stored form, NOT full D)
    input.extend_from_slice(D_8.compress().as_bytes());

    // Pseudo output commitment C_offset
    input.extend_from_slice(ctx.C_offset.compress().as_bytes());

    input
}

impl AggregationCoefficients {
    /// Compute aggregation coefficients from signing context
    ///
    /// # Arguments
    /// * `ctx` - CLSAG signing context (ring, message, C_offset)
    /// * `I` - Key image
    /// * `D_8` - Commitment key image divided by 8 (as stored in signature)
    ///
    /// # Important
    /// `D_8` must be D/8, NOT the full D. Monero computes `sig.D = D * INV_EIGHT`
    /// before hashing. Using full D here would produce wrong coefficients.
    pub fn compute(
        ctx: &ClsagContext,
        I: &EdwardsPoint,
        D_8: &EdwardsPoint,
    ) -> Self {
        let mu_P_input = aggregation_hash_input(CLSAG_AGG_0, ctx, I, D_8);
        let mu_C_input = aggregation_hash_input(CLSAG_AGG_1, ctx, I, D_8);

        Self {
            mu_P: hash_to_scalar(&mu_P_input),
            mu_C: hash_to_scalar(&mu_C_input),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clsag::types::RingMember;
    use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;

    fn make_test_context(ring_size: usize) -> ClsagContext {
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
            real_index: 0,
            C_offset: G * Scalar::from(50u64),
        }
    }

    #[test]
    fn test_coefficients_deterministic() {
        let ctx = make_test_context(3);
        let G = ED25519_BASEPOINT_POINT;
        let I = G * Scalar::from(42u64);
        let D_8 = G * Scalar::from(7u64);

        let c1 = AggregationCoefficients::compute(&ctx, &I, &D_8);
        let c2 = AggregationCoefficients::compute(&ctx, &I, &D_8);

        assert_eq!(c1.mu_P, c2.mu_P);
        assert_eq!(c1.mu_C, c2.mu_C);
    }

    #[test]
    fn test_mu_p_and_mu_c_differ() {
        let ctx = make_test_context(3);
        let G = ED25519_BASEPOINT_POINT;
        let I = G * Scalar::from(42u64);
        let D_8 = G * Scalar::from(7u64);

        let coeffs = AggregationCoefficients::compute(&ctx, &I, &D_8);

        // Different domain separators should produce different coefficients
        assert_ne!(coeffs.mu_P, coeffs.mu_C);
    }

    #[test]
    fn test_coefficients_change_with_key_image() {
        let ctx = make_test_context(3);
        let G = ED25519_BASEPOINT_POINT;
        let D_8 = G * Scalar::from(7u64);

        let I1 = G * Scalar::from(42u64);
        let I2 = G * Scalar::from(43u64);

        let c1 = AggregationCoefficients::compute(&ctx, &I1, &D_8);
        let c2 = AggregationCoefficients::compute(&ctx, &I2, &D_8);

        assert_ne!(c1.mu_P, c2.mu_P);
        assert_ne!(c1.mu_C, c2.mu_C);
    }

    #[test]
    fn test_coefficients_change_with_ring() {
        let G = ED25519_BASEPOINT_POINT;
        let I = G * Scalar::from(42u64);
        let D_8 = G * Scalar::from(7u64);

        let ctx1 = make_test_context(3);
        let ctx2 = make_test_context(4);

        let c1 = AggregationCoefficients::compute(&ctx1, &I, &D_8);
        let c2 = AggregationCoefficients::compute(&ctx2, &I, &D_8);

        assert_ne!(c1.mu_P, c2.mu_P);
    }

    #[test]
    fn test_coefficients_nonzero() {
        let ctx = make_test_context(3);
        let G = ED25519_BASEPOINT_POINT;
        let I = G * Scalar::from(42u64);
        let D_8 = G * Scalar::from(7u64);

        let coeffs = AggregationCoefficients::compute(&ctx, &I, &D_8);

        assert_ne!(coeffs.mu_P, Scalar::ZERO);
        assert_ne!(coeffs.mu_C, Scalar::ZERO);
    }

    #[test]
    fn test_hash_input_size() {
        let ctx = make_test_context(5);
        let G = ED25519_BASEPOINT_POINT;
        let I = G * Scalar::from(1u64);
        let D_8 = G * Scalar::from(2u64);

        let input = aggregation_hash_input(CLSAG_AGG_0, &ctx, &I, &D_8);

        // (2*5 + 4) * 32 = 14 * 32 = 448
        assert_eq!(input.len(), (2 * 5 + 4) * 32);
    }

    #[test]
    fn test_uses_d8_not_full_d() {
        // Verify that different D_8 values produce different coefficients
        // This confirms D_8 is actually used in the hash
        let ctx = make_test_context(3);
        let G = ED25519_BASEPOINT_POINT;
        let I = G * Scalar::from(42u64);

        let D_8_a = G * Scalar::from(7u64);
        let D_8_b = G * Scalar::from(8u64);

        let ca = AggregationCoefficients::compute(&ctx, &I, &D_8_a);
        let cb = AggregationCoefficients::compute(&ctx, &I, &D_8_b);

        assert_ne!(ca.mu_P, cb.mu_P);
    }
}
