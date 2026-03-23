//! Adversarial and robustness tests
//!
//! Tests malicious participants, DKG dropouts, edge cases, and concurrent sessions.

#![allow(non_snake_case)]

use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::Identity;
use rand::rngs::OsRng;
use rand_core::RngCore;

use frost_monero_threshold::clsag::{
    AggregatedNonceCommitment, AggregationCoefficients, ClsagContext, NonceCommitment,
    NonceSecrets, PartialResponse, RingMember, SignatureComponents, SigningSecrets,
    aggregate_responses, assemble_signature, clsag_sign_single, clsag_verify,
    compute_challenge_chain, compute_partial_response,
};
use frost_monero_threshold::crypto::hash_to_point::hash_to_point;
use frost_monero_threshold::crypto::key_image::{
    PartialCommitmentKeyImage, PartialKeyImage, aggregate_commitment_key_images,
    aggregate_key_images, compute_partial_commitment_key_image, compute_partial_key_image,
    divide_by_eight,
};
use frost_monero_threshold::frost::ParticipantId;
use frost_monero_threshold::keygen::*;
use frost_monero_threshold::monero::MoneroPublicKey;

// ============================================================================
// Helpers (same patterns as integration_3)
// ============================================================================

fn compute_hp_point(P: &EdwardsPoint) -> EdwardsPoint {
    hash_to_point(P.compress().to_bytes())
}

fn shamir_shares(secret: Scalar, threshold: usize, n: usize) -> Vec<(ParticipantId, Scalar)> {
    let mut coeffs = vec![secret];
    for i in 1..threshold {
        coeffs.push(Scalar::from((i * 31337 + 12345) as u64));
    }
    let mut shares = Vec::new();
    for i in 1..=n {
        let x = Scalar::from(i as u64);
        let mut y = Scalar::ZERO;
        let mut x_power = Scalar::ONE;
        for coeff in &coeffs {
            y += coeff * x_power;
            x_power *= x;
        }
        shares.push((ParticipantId(i as u16), y));
    }
    shares
}

/// Create a test ring with proper z computation (matches integration_3 pattern)
fn make_test_ring(n: usize, real_index: usize, spend_key: Scalar) -> (ClsagContext, Scalar) {
    let G = ED25519_BASEPOINT_POINT;

    let mut cm_bytes = [0u8; 64];
    let mut po_bytes = [0u8; 64];
    OsRng.fill_bytes(&mut cm_bytes);
    OsRng.fill_bytes(&mut po_bytes);
    let commitment_mask = Scalar::from_bytes_mod_order_wide(&cm_bytes);
    let pseudo_output_mask = Scalar::from_bytes_mod_order_wide(&po_bytes);
    let z = commitment_mask - pseudo_output_mask;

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
            ring.push(RingMember {
                public_key: G * Scalar::from_bytes_mod_order_wide(&pk_bytes),
                commitment: G * Scalar::from_bytes_mod_order_wide(&ck_bytes),
            });
        }
    }

    (
        ClsagContext {
            message: [0xAB; 32],
            ring,
            real_index,
            C_offset: G * pseudo_output_mask,
        },
        z,
    )
}

// ============================================================================
// DKG Dropout / Partial Completion
// ============================================================================

#[test]
fn test_dkg_round2_missing_round1_package() {
    // 2-of-3 DKG but participant 3 drops out — only 2 round1 packages available
    let (_, pkg1) = dkg_round1(ParticipantId(1), 2, 3, &mut OsRng).unwrap();
    let (state2, pkg2) = dkg_round1(ParticipantId(2), 2, 3, &mut OsRng).unwrap();
    // Participant 3 never sends round1 package

    let partial_r1 = vec![pkg1, pkg2]; // Only 2 of 3
    let result = dkg_round2(state2, &partial_r1);
    assert!(
        result.is_err(),
        "round2 should fail with missing round1 package"
    );
}

#[test]
fn test_dkg_finalize_missing_round2_packages() {
    // Full round1, but participant 3 drops out before sending round2 to participant 1
    let (state1, pkg1) = dkg_round1(ParticipantId(1), 2, 3, &mut OsRng).unwrap();
    let (state2, pkg2) = dkg_round1(ParticipantId(2), 2, 3, &mut OsRng).unwrap();
    let (state3, pkg3) = dkg_round1(ParticipantId(3), 2, 3, &mut OsRng).unwrap();

    let all_r1 = vec![pkg1, pkg2, pkg3];

    let (state1_r2, _pkgs1) = dkg_round2(state1, &all_r1).unwrap();
    let (_, pkgs2) = dkg_round2(state2, &all_r1).unwrap();
    let (_, _pkgs3) = dkg_round2(state3, &all_r1).unwrap();

    // Participant 1 only receives round2 packages from participant 2 (not 3)
    let r2_from_2_to_1: Vec<Round2Package> = pkgs2
        .into_iter()
        .filter(|p| p.to_participant == ParticipantId(1))
        .collect();

    let result = dkg_finalize(state1_r2, &all_r1, &r2_from_2_to_1);
    assert!(
        result.is_err(),
        "finalize should fail with missing round2 package"
    );
}

#[test]
fn test_dkg_invalid_threshold_zero() {
    let result = dkg_round1(ParticipantId(1), 0, 3, &mut OsRng);
    assert!(result.is_err(), "threshold=0 should be rejected");
}

#[test]
fn test_dkg_invalid_threshold_exceeds_n() {
    let result = dkg_round1(ParticipantId(1), 4, 3, &mut OsRng);
    assert!(result.is_err(), "threshold > n should be rejected");
}

#[test]
fn test_dkg_invalid_participant_id_zero() {
    let result = dkg_round1(ParticipantId(0), 2, 3, &mut OsRng);
    assert!(result.is_err(), "participant_id=0 should be rejected");
}

#[test]
fn test_dkg_threshold_equals_n() {
    // 3-of-3: all parties required — valid but degenerate
    let (state1, pkg1) = dkg_round1(ParticipantId(1), 3, 3, &mut OsRng).unwrap();
    let (state2, pkg2) = dkg_round1(ParticipantId(2), 3, 3, &mut OsRng).unwrap();
    let (state3, pkg3) = dkg_round1(ParticipantId(3), 3, 3, &mut OsRng).unwrap();

    let all_r1 = vec![pkg1, pkg2, pkg3];

    let (state1_r2, pkgs1) = dkg_round2(state1, &all_r1).unwrap();
    let (state2_r2, pkgs2) = dkg_round2(state2, &all_r1).unwrap();
    let (state3_r2, pkgs3) = dkg_round2(state3, &all_r1).unwrap();

    let all_r2: Vec<Round2Package> = pkgs1
        .into_iter()
        .chain(pkgs2.into_iter())
        .chain(pkgs3.into_iter())
        .collect();

    let result1 = dkg_finalize(state1_r2, &all_r1, &all_r2).unwrap();
    let result2 = dkg_finalize(state2_r2, &all_r1, &all_r2).unwrap();
    let result3 = dkg_finalize(state3_r2, &all_r1, &all_r2).unwrap();

    assert_eq!(result1.group_public_key, result2.group_public_key);
    assert_eq!(result2.group_public_key, result3.group_public_key);
    assert_eq!(result1.threshold, 3);
}

// ============================================================================
// Malicious Participant — Bad Nonce Commitments
// ============================================================================

#[test]
fn test_nonce_identity_commitment_rejected() {
    // A malicious participant sends identity point as nonce commitment
    let identity = EdwardsPoint::identity();
    let bad_commitment = NonceCommitment {
        participant_id: ParticipantId(1),
        D_G: identity, // Malicious: identity point
        D_H: ED25519_BASEPOINT_POINT,
        E_G: ED25519_BASEPOINT_POINT,
        E_H: ED25519_BASEPOINT_POINT,
    };

    assert!(
        !bad_commitment.is_valid(),
        "identity point nonce should be invalid"
    );

    // Good commitment from honest participant
    let secrets = NonceSecrets::generate(&mut OsRng);
    let G = ED25519_BASEPOINT_POINT;
    let hp = hash_to_point(G.compress().to_bytes());
    let good_commitment = secrets.commit(ParticipantId(2), &G, &hp);

    // Aggregation should reject the malicious commitment
    let result = AggregatedNonceCommitment::aggregate(&[bad_commitment, good_commitment]);
    assert!(
        result.is_err(),
        "aggregation should reject identity nonce commitments"
    );
}

#[test]
fn test_nonce_duplicate_participant_rejected() {
    let secrets1 = NonceSecrets::generate(&mut OsRng);
    let secrets2 = NonceSecrets::generate(&mut OsRng);
    let G = ED25519_BASEPOINT_POINT;
    let hp = hash_to_point(G.compress().to_bytes());

    // Both commitments claim to be from participant 1
    let commit1 = secrets1.commit(ParticipantId(1), &G, &hp);
    let commit2 = secrets2.commit(ParticipantId(1), &G, &hp);

    let result = AggregatedNonceCommitment::aggregate(&[commit1, commit2]);
    assert!(
        result.is_err(),
        "duplicate participant IDs should be rejected"
    );
}

// ============================================================================
// Malicious Participant — Wrong Partial Response
// ============================================================================

#[test]
fn test_wrong_partial_response_fails_verification() {
    let G = ED25519_BASEPOINT_POINT;
    let spend_key = Scalar::from(0xDEADBEEF_u64);
    let (ctx, z) = make_test_ring(11, 5, spend_key);

    let real_pk = ctx.ring[ctx.real_index].public_key;
    let real_pk_bytes = MoneroPublicKey(real_pk.compress().to_bytes());
    let H = compute_hp_point(&real_pk);

    // 2-of-3 Shamir shares
    let spend_shares = shamir_shares(spend_key, 2, 3);
    let z_shares = shamir_shares(z, 2, 3);
    let active_ids = vec![ParticipantId(1), ParticipantId(2)];

    // Key images
    let partial_I: Vec<_> = [0, 1]
        .iter()
        .map(|&i| {
            let partial = compute_partial_key_image(
                &spend_shares[i].1,
                spend_shares[i].0,
                &active_ids,
                &real_pk_bytes,
            );
            PartialKeyImage::new(spend_shares[i].0, partial)
        })
        .collect();
    let key_image = aggregate_key_images(&partial_I);
    let I = key_image.to_point().unwrap();

    // Commitment key images
    let partial_D: Vec<_> = [0, 1]
        .iter()
        .map(|&i| {
            let partial = compute_partial_commitment_key_image(
                &z_shares[i].1,
                z_shares[i].0,
                &active_ids,
                &real_pk_bytes,
            );
            PartialCommitmentKeyImage::new(z_shares[i].0, partial)
        })
        .collect();
    let commitment_key_image = aggregate_commitment_key_images(&partial_D).unwrap();
    let D_full = commitment_key_image.to_point().unwrap();
    let D_8 = divide_by_eight(&D_full);

    // Nonces
    let nonce1 = NonceSecrets::generate(&mut OsRng);
    let nonce2 = NonceSecrets::generate(&mut OsRng);
    let commit1 = nonce1.commit(ParticipantId(1), &G, &H);
    let commit2 = nonce2.commit(ParticipantId(2), &G, &H);
    let agg_nonce = AggregatedNonceCommitment::aggregate(&[commit1, commit2]).unwrap();
    let binding = agg_nonce.binding_coefficient(&ctx.message);
    let (aG, aH) = agg_nonce.combined_commitments(&binding);

    let coeffs = AggregationCoefficients::compute(&ctx, &I, &D_8);
    let chain =
        compute_challenge_chain(&ctx, &aG, &aH, &I, &D_full, &coeffs, &mut OsRng).unwrap();

    // Participant 1: honest response
    let secrets1 = SigningSecrets::new(spend_shares[0].1, z_shares[0].1);
    let resp1 = compute_partial_response(
        &nonce1,
        &binding,
        &chain.c_l,
        &coeffs,
        &secrets1,
        ParticipantId(1),
        &active_ids,
    );

    // Participant 2: MALICIOUS — uses wrong scalar instead of real response
    let bad_response = PartialResponse {
        participant_id: ParticipantId(2),
        response: Scalar::from(999999u64),
    };

    let s_real = aggregate_responses(&[resp1, bad_response]).unwrap();

    let components = SignatureComponents {
        challenge_chain: chain,
        real_response: s_real,
        real_index: ctx.real_index,
        ring_size: ctx.ring_size(),
        key_image,
        commitment_key_image,
    };
    let sig = assemble_signature(components).unwrap();

    // Verification should FAIL
    assert!(
        !clsag_verify(&ctx, &sig),
        "signature with malicious partial response must fail"
    );
}

// ============================================================================
// Key Image — Wrong Participant Set
// ============================================================================

#[test]
fn test_key_image_wrong_participant_set() {
    let secret_key = Scalar::from(0x12345678_u64);
    let pubkey = MoneroPublicKey(
        (ED25519_BASEPOINT_POINT * secret_key)
            .compress()
            .to_bytes(),
    );
    let shares = shamir_shares(secret_key, 2, 3);

    // Correct: participants {1,2}
    let active_12 = vec![ParticipantId(1), ParticipantId(2)];
    let partials_12: Vec<_> = [0, 1]
        .iter()
        .map(|&i| {
            let partial =
                compute_partial_key_image(&shares[i].1, shares[i].0, &active_12, &pubkey);
            PartialKeyImage::new(shares[i].0, partial)
        })
        .collect();
    let image_12 = aggregate_key_images(&partials_12);

    // Correct: participants {2,3}
    let active_23 = vec![ParticipantId(2), ParticipantId(3)];
    let partials_23: Vec<_> = [1, 2]
        .iter()
        .map(|&i| {
            let partial =
                compute_partial_key_image(&shares[i].1, shares[i].0, &active_23, &pubkey);
            PartialKeyImage::new(shares[i].0, partial)
        })
        .collect();
    let image_23 = aggregate_key_images(&partials_23);

    // Both subsets must produce the same key image
    assert_eq!(
        image_12, image_23,
        "different subsets must produce identical key images"
    );

    // WRONG: participant 1 uses {1,2} coefficients, participant 2 uses {2,3} coefficients
    let partial_1_wrong =
        compute_partial_key_image(&shares[0].1, shares[0].0, &active_12, &pubkey);
    let partial_2_wrong =
        compute_partial_key_image(&shares[1].1, shares[1].0, &active_23, &pubkey);
    let image_mixed = aggregate_key_images(&[
        PartialKeyImage::new(shares[0].0, partial_1_wrong),
        PartialKeyImage::new(shares[1].0, partial_2_wrong),
    ]);

    // Mixed participant sets produce wrong key image
    assert_ne!(
        image_mixed, image_12,
        "mismatched participant sets must produce wrong key image"
    );
}

// ============================================================================
// Maximum Ring Size
// ============================================================================

#[test]
fn test_ring_size_16_monero_max() {
    // Monero's current maximum ring size is 16
    let spend_key = Scalar::from(0xABCD_u64);
    let (ctx, z) = make_test_ring(16, 11, spend_key);

    let sig = clsag_sign_single(&ctx, &spend_key, &z, &mut OsRng);
    assert!(clsag_verify(&ctx, &sig), "ring-16 signature must verify");
    assert_eq!(sig.s.len(), 16);
}

#[test]
fn test_ring_size_64_stress() {
    // Stress test with large ring (well beyond Monero's max)
    let spend_key = Scalar::from(0xBEEF_u64);
    let (ctx, z) = make_test_ring(64, 37, spend_key);

    let sig = clsag_sign_single(&ctx, &spend_key, &z, &mut OsRng);
    assert!(clsag_verify(&ctx, &sig), "ring-64 signature must verify");
    assert_eq!(sig.s.len(), 64);
}

// ============================================================================
// Edge Cases
// ============================================================================

#[test]
fn test_real_index_boundaries() {
    // Test real index at first and last position
    for real_index in [0, 10] {
        let spend_key = Scalar::from(0xFACE_u64 + real_index as u64);
        let (ctx, z) = make_test_ring(11, real_index, spend_key);

        let sig = clsag_sign_single(&ctx, &spend_key, &z, &mut OsRng);
        assert!(
            clsag_verify(&ctx, &sig),
            "real_index={} must verify",
            real_index
        );
    }
}

#[test]
fn test_all_zero_message() {
    let spend_key = Scalar::from(0xD00D_u64);
    let (mut ctx, z) = make_test_ring(11, 0, spend_key);
    ctx.message = [0u8; 32]; // All zeros

    let sig = clsag_sign_single(&ctx, &spend_key, &z, &mut OsRng);
    assert!(clsag_verify(&ctx, &sig), "all-zero message must work");
}

// ============================================================================
// Concurrent Signing Sessions
// ============================================================================

#[test]
fn test_concurrent_signing_sessions() {
    use std::thread;

    // Run 4 independent signing sessions in parallel
    let handles: Vec<_> = (0..4)
        .map(|session_id: usize| {
            thread::spawn(move || {
                let G = ED25519_BASEPOINT_POINT;
                let spend_key = Scalar::from(100u64 + session_id as u64);
                let commitment_mask = Scalar::from(200u64 + session_id as u64);
                let pseudo_output_mask = Scalar::from(300u64 + session_id as u64);
                let z = commitment_mask - pseudo_output_mask;

                let mut ring = Vec::new();
                for j in 0..11u64 {
                    ring.push(RingMember {
                        public_key: G * Scalar::from(1000u64 * session_id as u64 + j + 1),
                        commitment: G * Scalar::from(j + 500),
                    });
                }
                let real_index = session_id % 11;
                ring[real_index].public_key = G * spend_key;
                ring[real_index].commitment = G * commitment_mask;

                let ctx = ClsagContext {
                    message: [session_id as u8; 32],
                    ring,
                    real_index,
                    C_offset: G * pseudo_output_mask,
                };

                let sig = clsag_sign_single(&ctx, &spend_key, &z, &mut OsRng);
                assert!(
                    clsag_verify(&ctx, &sig),
                    "session {} must verify",
                    session_id
                );
                session_id
            })
        })
        .collect();

    for h in handles {
        let id = h.join().expect("thread panicked");
        assert!(id < 4);
    }
}

// ============================================================================
// Property: Signature Uniqueness
// ============================================================================

#[test]
fn test_different_messages_different_signatures() {
    let spend_key = Scalar::from(0xCAFE_u64);
    let (ctx1, z) = make_test_ring(11, 3, spend_key);

    // Clone ring but change message
    let mut ctx2 = ctx1.clone();
    ctx2.message = [0xFF; 32];

    let sig1 = clsag_sign_single(&ctx1, &spend_key, &z, &mut OsRng);
    let sig2 = clsag_sign_single(&ctx2, &spend_key, &z, &mut OsRng);

    // Both valid
    assert!(clsag_verify(&ctx1, &sig1));
    assert!(clsag_verify(&ctx2, &sig2));

    // Different challenges (different messages)
    assert_ne!(
        sig1.c1, sig2.c1,
        "different messages must produce different c1"
    );

    // Same key image (same key)
    assert_eq!(sig1.I, sig2.I, "same key must produce same key image");

    // Cross-verify must fail
    assert!(
        !clsag_verify(&ctx1, &sig2),
        "signature for msg2 must not verify against msg1"
    );
    assert!(
        !clsag_verify(&ctx2, &sig1),
        "signature for msg1 must not verify against msg2"
    );
}

// ============================================================================
// Property: Key Image Consistency
// ============================================================================

#[test]
fn test_key_image_deterministic() {
    // Same key always produces the same key image regardless of ring
    let spend_key = Scalar::from(0xBEEF_CAFE_u64);
    let spend_pub = ED25519_BASEPOINT_POINT * spend_key;
    let hp = hash_to_point(spend_pub.compress().to_bytes());
    let expected_ki = spend_key * hp;

    // Sign with different ring sizes, same key
    for ring_size in [1, 11, 16] {
        let (ctx, z) = make_test_ring(ring_size, 0, spend_key);
        let sig = clsag_sign_single(&ctx, &spend_key, &z, &mut OsRng);
        assert_eq!(
            sig.I, expected_ki,
            "key image must be deterministic (ring_size={})",
            ring_size
        );
    }
}
