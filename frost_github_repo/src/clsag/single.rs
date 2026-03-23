//! Single-party CLSAG signing and verification
//!
//! Used for testing and as a reference implementation.

#![allow(non_snake_case)]

use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::scalar::Scalar;
use rand_core::{CryptoRng, RngCore};

use crate::clsag::aggregation::AggregationCoefficients;
use crate::clsag::types::{domain_separator, ClsagContext, ClsagSignature, CLSAG_ROUND};
use crate::crypto::hash_to_point::hash_to_point;
use crate::crypto::key_image::divide_by_eight;
use crate::monero::hash_to_scalar;

/// Compute Hp(P) for a public key point
fn compute_hp_point(P: &EdwardsPoint) -> EdwardsPoint {
    hash_to_point(P.compress().to_bytes())
}

/// Single-party CLSAG signing
///
/// This is the non-threshold version for testing.
///
/// # Arguments
/// * `ctx` - Signing context (ring, message, C_offset)
/// * `spend_key` - Private spend key (secret for P[l])
/// * `z` - Adjusted commitment secret: z = mask_input - mask_offset
///   such that C_nonzero[l] - C_offset = z * G
/// * `rng` - Random number generator
pub fn clsag_sign_single<R: RngCore + CryptoRng>(
    ctx: &ClsagContext,
    spend_key: &Scalar,
    z: &Scalar,
    rng: &mut R,
) -> ClsagSignature {
    let n = ctx.ring_size();
    let l = ctx.real_index;
    let G = ED25519_BASEPOINT_POINT;

    // Get real public key and compute Hp
    let real_pk = ctx.ring[l].public_key;
    let H = compute_hp_point(&real_pk);

    // Compute key images
    let I = H * spend_key;
    let D_full = H * z;
    let D_8 = divide_by_eight(&D_full);

    // Compute aggregation coefficients
    // IMPORTANT: Aggregation hashes use D/8 (stored form), NOT full D
    let coeffs = AggregationCoefficients::compute(ctx, &I, &D_8);

    // Pre-compute C_adjusted for all ring members
    // CRITICAL: L uses C_adjusted = C - C_offset, NOT raw C
    let C_adjusted: Vec<EdwardsPoint> = ctx.ring.iter()
        .map(|m| m.commitment - ctx.C_offset)
        .collect();

    // Generate nonce
    let mut a_bytes = [0u8; 64];
    rng.fill_bytes(&mut a_bytes);
    let a = Scalar::from_bytes_mod_order_wide(&a_bytes);

    // Nonce commitments
    let aG = G * a;
    let aH = H * a;

    // Initial challenge
    let mut c = compute_challenge_single(ctx, &aG, &aH);

    // Store c1 if needed
    let start_i = (l + 1) % n;
    let mut c1 = if start_i == 0 { c } else { Scalar::ZERO };

    // Response scalars
    let mut s = vec![Scalar::ZERO; n];

    // Loop around ring for decoys
    let mut i = start_i;
    while i != l {
        // Random response for decoy
        let mut s_bytes = [0u8; 64];
        rng.fill_bytes(&mut s_bytes);
        s[i] = Scalar::from_bytes_mod_order_wide(&s_bytes);

        // Compute L, R for this decoy
        // L/R use D_full (full commitment key image) for correct cancelation
        let (L, R) = compute_LR(
            &s[i],
            &c,
            &coeffs.mu_P,
            &coeffs.mu_C,
            &ctx.ring[i].public_key,
            &C_adjusted[i],
            &I,
            &D_full,
        );

        // Next challenge
        c = compute_challenge_single(ctx, &L, &R);

        // Move to next
        i = (i + 1) % n;

        if i == 0 {
            c1 = c;
        }
    }

    // Real response: s[l] = a - c * (mu_P * p + mu_C * z)
    let combined = coeffs.mu_P * spend_key + coeffs.mu_C * z;
    s[l] = a - c * combined;

    // Signature stores D/8
    ClsagSignature { s, c1, I, D: D_8 }
}

/// Compute challenge hash
///
/// Note: Uses raw C_nonzero in hash input (not C_adjusted)
fn compute_challenge_single(
    ctx: &ClsagContext,
    L: &EdwardsPoint,
    R: &EdwardsPoint,
) -> Scalar {
    let n = ctx.ring_size();
    let mut input = Vec::with_capacity((2 * n + 5) * 32);

    input.extend_from_slice(&domain_separator(CLSAG_ROUND));

    // P[0..n]
    for member in &ctx.ring {
        input.extend_from_slice(member.public_key.compress().as_bytes());
    }
    // C_nonzero[0..n] (raw, NOT adjusted)
    for member in &ctx.ring {
        input.extend_from_slice(member.commitment.compress().as_bytes());
    }

    input.extend_from_slice(ctx.C_offset.compress().as_bytes());
    input.extend_from_slice(&ctx.message);
    input.extend_from_slice(L.compress().as_bytes());
    input.extend_from_slice(R.compress().as_bytes());

    hash_to_scalar(&input)
}

/// Compute L and R values
///
/// L = s·G + c·mu_P·P + c·mu_C·C_adjusted
/// R = s·Hp(P) + c·mu_P·I + c·mu_C·D_full
///
/// CRITICAL: C_adjusted = C_nonzero - C_offset must be passed, not raw C
/// D must be the full D (not D/8) for correct algebraic cancelation
fn compute_LR(
    s: &Scalar,
    c: &Scalar,
    mu_P: &Scalar,
    mu_C: &Scalar,
    P: &EdwardsPoint,
    C_adjusted: &EdwardsPoint,
    I: &EdwardsPoint,
    D_full: &EdwardsPoint,
) -> (EdwardsPoint, EdwardsPoint) {
    let G = ED25519_BASEPOINT_POINT;

    let c_mu_P = c * mu_P;
    let c_mu_C = c * mu_C;

    // L = s*G + c*mu_P*P + c*mu_C*C_adjusted
    let L = G * s + P * c_mu_P + C_adjusted * c_mu_C;

    // R = s*Hp(P) + c*mu_P*I + c*mu_C*D_full
    let H_P = compute_hp_point(P);
    let R = H_P * s + I * c_mu_P + D_full * c_mu_C;

    (L, R)
}

/// Verify a CLSAG signature
pub fn clsag_verify(
    ctx: &ClsagContext,
    sig: &ClsagSignature,
) -> bool {
    let n = ctx.ring_size();

    // Basic checks
    if sig.s.len() != n {
        return false;
    }

    // Recover D_full = D_8 * 8
    let D_full = sig.D * Scalar::from(8u64);

    // Compute aggregation coefficients
    // IMPORTANT: Aggregation hashes use D/8 (sig.D, stored form)
    let coeffs = AggregationCoefficients::compute(ctx, &sig.I, &sig.D);

    // Pre-compute C_adjusted for all ring members
    // CRITICAL: L uses C_adjusted = C - C_offset
    let C_adjusted: Vec<EdwardsPoint> = ctx.ring.iter()
        .map(|m| m.commitment - ctx.C_offset)
        .collect();

    // Verify challenge chain
    let mut c = sig.c1;

    for i in 0..n {
        // L/R use D_full (recovered full D)
        let (L, R) = compute_LR(
            &sig.s[i],
            &c,
            &coeffs.mu_P,
            &coeffs.mu_C,
            &ctx.ring[i].public_key,
            &C_adjusted[i],
            &sig.I,
            &D_full,
        );

        c = compute_challenge_single(ctx, &L, &R);
    }

    // c should equal c1 after going around the ring
    c == sig.c1
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clsag::types::RingMember;
    use curve25519_dalek::Scalar;
    use rand::rngs::OsRng;

    /// Test ring context with known scalars.
    ///
    /// Returns (ctx, z_adjusted) where:
    /// - C_nonzero[real_index] = commitment_mask * G
    /// - C_offset = pseudo_output_mask * G
    /// - z_adjusted = commitment_mask - pseudo_output_mask
    ///
    /// This ensures C_nonzero[l] - C_offset = z_adjusted * G,
    /// which is required for the CLSAG signing equation to verify.
    fn make_test_ring(
        n: usize,
        real_index: usize,
        spend_key: &Scalar,
        commitment_mask: &Scalar,
        pseudo_output_mask: &Scalar,
    ) -> (ClsagContext, Scalar) {
        let G = ED25519_BASEPOINT_POINT;

        let mut ring = Vec::with_capacity(n);
        for i in 0..n {
            if i == real_index {
                ring.push(RingMember {
                    public_key: G * spend_key,
                    commitment: G * commitment_mask,
                });
            } else {
                let mut pk_bytes = [0u8; 64];
                let mut ck_bytes = [0u8; 64];
                OsRng.fill_bytes(&mut pk_bytes);
                OsRng.fill_bytes(&mut ck_bytes);
                let pk_scalar = Scalar::from_bytes_mod_order_wide(&pk_bytes);
                let ck_scalar = Scalar::from_bytes_mod_order_wide(&ck_bytes);

                ring.push(RingMember {
                    public_key: G * pk_scalar,
                    commitment: G * ck_scalar,
                });
            }
        }

        let z_adjusted = commitment_mask - pseudo_output_mask;

        let ctx = ClsagContext {
            message: [0xAB; 32],
            ring,
            real_index,
            C_offset: G * pseudo_output_mask,
        };

        (ctx, z_adjusted)
    }

    #[test]
    fn test_sign_verify_ring_size_1() {
        let spend_key = Scalar::from(12345u64);
        let commitment_mask = Scalar::from(67890u64);
        let pseudo_output_mask = Scalar::from(11111u64);

        let (ctx, z) = make_test_ring(1, 0, &spend_key, &commitment_mask, &pseudo_output_mask);

        let sig = clsag_sign_single(&ctx, &spend_key, &z, &mut OsRng);

        assert!(clsag_verify(&ctx, &sig), "Verification failed for ring size 1");
    }

    #[test]
    fn test_sign_verify_ring_size_3() {
        let spend_key = Scalar::from(11111u64);
        let commitment_mask = Scalar::from(22222u64);
        let pseudo_output_mask = Scalar::from(33333u64);

        let (ctx, z) = make_test_ring(3, 1, &spend_key, &commitment_mask, &pseudo_output_mask);

        let sig = clsag_sign_single(&ctx, &spend_key, &z, &mut OsRng);

        assert!(clsag_verify(&ctx, &sig), "Verification failed for ring size 3");
    }

    #[test]
    fn test_sign_verify_ring_size_11() {
        let spend_key = Scalar::from(33333u64);
        let commitment_mask = Scalar::from(44444u64);
        let pseudo_output_mask = Scalar::from(55555u64);

        let (ctx, z) = make_test_ring(11, 5, &spend_key, &commitment_mask, &pseudo_output_mask);

        let sig = clsag_sign_single(&ctx, &spend_key, &z, &mut OsRng);

        assert!(clsag_verify(&ctx, &sig), "Verification failed for ring size 11");
    }

    #[test]
    fn test_verify_rejects_wrong_message() {
        let spend_key = Scalar::from(55555u64);
        let commitment_mask = Scalar::from(66666u64);
        let pseudo_output_mask = Scalar::from(77777u64);

        let (mut ctx, z) = make_test_ring(3, 0, &spend_key, &commitment_mask, &pseudo_output_mask);

        let sig = clsag_sign_single(&ctx, &spend_key, &z, &mut OsRng);

        ctx.message = [0xCD; 32];

        assert!(!clsag_verify(&ctx, &sig), "Should reject wrong message");
    }

    #[test]
    fn test_verify_rejects_wrong_key() {
        let spend_key = Scalar::from(77777u64);
        let commitment_mask = Scalar::from(88888u64);
        let pseudo_output_mask = Scalar::from(99999u64);

        let (ctx, z) = make_test_ring(3, 1, &spend_key, &commitment_mask, &pseudo_output_mask);

        let wrong_key = Scalar::from(12345u64);
        let sig = clsag_sign_single(&ctx, &wrong_key, &z, &mut OsRng);

        assert!(!clsag_verify(&ctx, &sig), "Should reject signature from wrong key");
    }

    #[test]
    fn test_verify_rejects_tampered_response() {
        let spend_key = Scalar::from(11111u64);
        let commitment_mask = Scalar::from(22222u64);
        let pseudo_output_mask = Scalar::from(33333u64);

        let (ctx, z) = make_test_ring(3, 1, &spend_key, &commitment_mask, &pseudo_output_mask);

        let mut sig = clsag_sign_single(&ctx, &spend_key, &z, &mut OsRng);

        sig.s[0] = sig.s[0] + Scalar::ONE;

        assert!(!clsag_verify(&ctx, &sig), "Should reject tampered response");
    }

    #[test]
    fn test_verify_rejects_tampered_c1() {
        let spend_key = Scalar::from(33333u64);
        let commitment_mask = Scalar::from(44444u64);
        let pseudo_output_mask = Scalar::from(55555u64);

        let (ctx, z) = make_test_ring(3, 1, &spend_key, &commitment_mask, &pseudo_output_mask);

        let mut sig = clsag_sign_single(&ctx, &spend_key, &z, &mut OsRng);

        sig.c1 = sig.c1 + Scalar::ONE;

        assert!(!clsag_verify(&ctx, &sig), "Should reject tampered c1");
    }

    #[test]
    fn test_key_image_prevents_double_spend() {
        let spend_key = Scalar::from(12121u64);

        // Two different transactions with different commitment masks
        let commitment_mask1 = Scalar::from(34343u64);
        let pseudo_output_mask1 = Scalar::from(10000u64);
        let commitment_mask2 = Scalar::from(56565u64);
        let pseudo_output_mask2 = Scalar::from(20000u64);

        let (ctx1, z1) = make_test_ring(3, 0, &spend_key, &commitment_mask1, &pseudo_output_mask1);
        let (ctx2, z2) = make_test_ring(3, 2, &spend_key, &commitment_mask2, &pseudo_output_mask2);

        let sig1 = clsag_sign_single(&ctx1, &spend_key, &z1, &mut OsRng);
        let sig2 = clsag_sign_single(&ctx2, &spend_key, &z2, &mut OsRng);

        assert!(clsag_verify(&ctx1, &sig1));
        assert!(clsag_verify(&ctx2, &sig2));

        // Key images: I = spend_key * Hp(P) where P = spend_key * G
        // Same spend_key → same P → same I
        assert_eq!(sig1.I, sig2.I, "Key images should match for same spend key");
    }

    #[test]
    fn test_different_real_indices() {
        let spend_key = Scalar::from(13579u64);
        let commitment_mask = Scalar::from(24680u64);
        let pseudo_output_mask = Scalar::from(13000u64);

        for real_index in 0..5 {
            let (ctx, z) = make_test_ring(5, real_index, &spend_key, &commitment_mask, &pseudo_output_mask);
            let sig = clsag_sign_single(&ctx, &spend_key, &z, &mut OsRng);

            assert!(
                clsag_verify(&ctx, &sig),
                "Verification failed for real_index = {}",
                real_index
            );
        }
    }

    #[test]
    fn test_c_adjusted_matters() {
        let spend_key = Scalar::from(99999u64);
        let commitment_mask = Scalar::from(88888u64);
        let pseudo_output_mask = Scalar::from(44444u64);

        let (ctx, z) = make_test_ring(3, 1, &spend_key, &commitment_mask, &pseudo_output_mask);

        use curve25519_dalek::traits::IsIdentity;
        assert!(!ctx.C_offset.is_identity(), "C_offset should be non-trivial");

        let sig = clsag_sign_single(&ctx, &spend_key, &z, &mut OsRng);
        assert!(clsag_verify(&ctx, &sig));
    }
}
