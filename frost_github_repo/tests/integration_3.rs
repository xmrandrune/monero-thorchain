//! Integration test for Phase 3: Threshold CLSAG Signing
//!
//! Verifies that threshold CLSAG produces signatures identical to single-party.

#![allow(non_snake_case)]

use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::scalar::Scalar;
use rand::rngs::OsRng;
use rand_core::RngCore;

use frost_monero_threshold::clsag::{
    ClsagContext, RingMember,
    AggregationCoefficients,
    NonceSecrets, AggregatedNonceCommitment,
    compute_challenge_chain,
    SigningSecrets, compute_partial_response, aggregate_responses,
    SignatureComponents, assemble_signature,
    clsag_sign_single, clsag_verify,
};
use frost_monero_threshold::crypto::hash_to_point::hash_to_point;
use frost_monero_threshold::crypto::key_image::{
    compute_partial_key_image, aggregate_key_images,
    compute_partial_commitment_key_image, aggregate_commitment_key_images,
    PartialKeyImage, PartialCommitmentKeyImage,
    divide_by_eight,
};
use frost_monero_threshold::frost::ParticipantId;
use frost_monero_threshold::monero::MoneroPublicKey;

/// Compute Hp(P) for a public key point
fn compute_hp_point(P: &EdwardsPoint) -> EdwardsPoint {
    hash_to_point(P.compress().to_bytes())
}

/// Simulate Shamir secret sharing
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

/// Test ring setup with proper z computation
struct TestRingSetup {
    ctx: ClsagContext,
    z: Scalar, // commitment_mask - pseudo_output_mask
}

/// Create a test ring with known scalars for proper z computation
fn make_test_ring(n: usize, real_index: usize, spend_key: Scalar) -> TestRingSetup {
    let G = ED25519_BASEPOINT_POINT;

    // Generate commitment_mask and pseudo_output_mask
    let mut cm_bytes = [0u8; 64];
    let mut po_bytes = [0u8; 64];
    OsRng.fill_bytes(&mut cm_bytes);
    OsRng.fill_bytes(&mut po_bytes);
    let commitment_mask = Scalar::from_bytes_mod_order_wide(&cm_bytes);
    let pseudo_output_mask = Scalar::from_bytes_mod_order_wide(&po_bytes);

    // z = commitment_mask - pseudo_output_mask
    // This ensures: C - C_offset = z * G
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
            let pk_scalar = Scalar::from_bytes_mod_order_wide(&pk_bytes);
            let ck_scalar = Scalar::from_bytes_mod_order_wide(&ck_bytes);

            ring.push(RingMember {
                public_key: G * pk_scalar,
                commitment: G * ck_scalar,
            });
        }
    }

    TestRingSetup {
        ctx: ClsagContext {
            message: [0xAB; 32],
            ring,
            real_index,
            C_offset: G * pseudo_output_mask,
        },
        z,
    }
}

#[test]
fn test_threshold_clsag_2_of_3() {
    let G = ED25519_BASEPOINT_POINT;

    // Step 1: Full secrets
    let spend_key = Scalar::from(0xDEADBEEF_u64);

    // Step 2: Create test ring (computes z properly)
    let setup = make_test_ring(5, 2, spend_key);
    let ctx = &setup.ctx;
    let z = setup.z;

    let real_pk = ctx.ring[ctx.real_index].public_key;
    let real_pk_bytes = MoneroPublicKey(real_pk.compress().to_bytes());
    let H = compute_hp_point(&real_pk);

    // Step 3: Create shares of spend_key AND z
    let spend_shares = shamir_shares(spend_key, 2, 3);
    let z_shares = shamir_shares(z, 2, 3); // Share z, NOT commitment_mask

    // Step 4: Active participants (1 and 3)
    let active_ids = vec![ParticipantId(1), ParticipantId(3)];

    // Step 5: Compute partial key images
    let partial_I_1 = compute_partial_key_image(
        &spend_shares[0].1,
        ParticipantId(1),
        &active_ids,
        &real_pk_bytes,
    );
    let partial_I_3 = compute_partial_key_image(
        &spend_shares[2].1,
        ParticipantId(3),
        &active_ids,
        &real_pk_bytes,
    );

    let key_image = aggregate_key_images(&[
        PartialKeyImage::new(ParticipantId(1), partial_I_1),
        PartialKeyImage::new(ParticipantId(3), partial_I_3),
    ]);
    let I = key_image.to_point().expect("valid key image");

    // Step 6: Compute partial commitment key images (using z shares!)
    let partial_D_1 = compute_partial_commitment_key_image(
        &z_shares[0].1, // z share, not commitment_mask share
        ParticipantId(1),
        &active_ids,
        &real_pk_bytes,
    );
    let partial_D_3 = compute_partial_commitment_key_image(
        &z_shares[2].1, // z share
        ParticipantId(3),
        &active_ids,
        &real_pk_bytes,
    );

    let commitment_key_image = aggregate_commitment_key_images(&[
        PartialCommitmentKeyImage::new(ParticipantId(1), partial_D_1),
        PartialCommitmentKeyImage::new(ParticipantId(3), partial_D_3),
    ])
    .expect("commitment key image aggregation failed");

    let D_full = commitment_key_image
        .to_point()
        .expect("valid commitment key image");
    let D_8 = divide_by_eight(&D_full);

    // Step 7: Generate nonces
    let nonce_secrets_1 = NonceSecrets::generate(&mut OsRng);
    let nonce_secrets_3 = NonceSecrets::generate(&mut OsRng);

    // Step 8: Nonce commitments
    let nonce_commit_1 = nonce_secrets_1.commit(ParticipantId(1), &G, &H);
    let nonce_commit_3 = nonce_secrets_3.commit(ParticipantId(3), &G, &H);

    // Step 9: Aggregate nonce commitments
    let agg_nonce = AggregatedNonceCommitment::aggregate(&[nonce_commit_1, nonce_commit_3])
        .expect("nonce aggregation failed");

    // Step 10: Compute binding coefficient (uses stored contributor IDs)
    let binding_coeff = agg_nonce.binding_coefficient(&ctx.message);

    // Step 11: Combined nonce commitments
    let (aG, aH) = agg_nonce.combined_commitments(&binding_coeff);

    // Step 12: Compute aggregation coefficients (uses D/8)
    let coeffs = AggregationCoefficients::compute(ctx, &I, &D_8);

    // Step 13: Compute challenge chain (uses D_full)
    let challenge_chain = compute_challenge_chain(ctx, &aG, &aH, &I, &D_full, &coeffs, &mut OsRng)
        .expect("challenge chain computation failed");

    // Step 14: Compute partial responses (using z shares!)
    let signing_secrets_1 = SigningSecrets::new(spend_shares[0].1, z_shares[0].1);
    let signing_secrets_3 = SigningSecrets::new(spend_shares[2].1, z_shares[2].1);

    let partial_response_1 = compute_partial_response(
        &nonce_secrets_1,
        &binding_coeff,
        &challenge_chain.c_l,
        &coeffs,
        &signing_secrets_1,
        ParticipantId(1),
        &active_ids,
    );

    let partial_response_3 = compute_partial_response(
        &nonce_secrets_3,
        &binding_coeff,
        &challenge_chain.c_l,
        &coeffs,
        &signing_secrets_3,
        ParticipantId(3),
        &active_ids,
    );

    // Step 15: Aggregate responses
    let real_response = aggregate_responses(&[partial_response_1, partial_response_3])
        .expect("response aggregation failed");

    // Step 16: Assemble signature
    let components = SignatureComponents {
        challenge_chain,
        real_response,
        real_index: ctx.real_index,
        ring_size: ctx.ring_size(),
        key_image,
        commitment_key_image,
    };

    let threshold_sig = assemble_signature(components).expect("signature assembly failed");

    // Step 17: Verify!
    assert!(
        clsag_verify(ctx, &threshold_sig),
        "Threshold CLSAG signature should verify!"
    );

    // Step 18: Compare with single-party
    let single_sig = clsag_sign_single(ctx, &spend_key, &z, &mut OsRng);

    // Key images should match
    assert_eq!(
        threshold_sig.I, single_sig.I,
        "Key images should match between threshold and single-party"
    );

    // D values should match (both are D/8)
    assert_eq!(
        threshold_sig.D, single_sig.D,
        "Commitment key images should match"
    );

    // Both should verify
    assert!(
        clsag_verify(ctx, &single_sig),
        "Single-party signature should verify"
    );
}

#[test]
fn test_threshold_clsag_all_subsets() {
    let G = ED25519_BASEPOINT_POINT;

    let spend_key = Scalar::from(0x12345678_u64);
    let setup = make_test_ring(3, 1, spend_key);
    let ctx = &setup.ctx;
    let z = setup.z;

    let real_pk = ctx.ring[ctx.real_index].public_key;
    let real_pk_bytes = MoneroPublicKey(real_pk.compress().to_bytes());
    let H = compute_hp_point(&real_pk);

    // Shares of spend_key and z
    let spend_shares = shamir_shares(spend_key, 2, 3);
    let z_shares = shamir_shares(z, 2, 3);

    // Single-party reference key image and D
    let expected_I = H * spend_key;
    let expected_D = H * z;

    let subsets = vec![
        vec![0, 1], // Participants 1 and 2
        vec![0, 2], // Participants 1 and 3
        vec![1, 2], // Participants 2 and 3
    ];

    for subset in &subsets {
        let active_ids: Vec<ParticipantId> =
            subset.iter().map(|&i| spend_shares[i].0).collect();

        // Compute key images
        let partial_I: Vec<_> = subset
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

        // Key image should match across all subsets
        assert_eq!(I, expected_I, "Key image mismatch for subset {:?}", active_ids);

        // Compute commitment key images (using z shares)
        let partial_D: Vec<_> = subset
            .iter()
            .map(|&i| {
                let partial = compute_partial_commitment_key_image(
                    &z_shares[i].1, // z share!
                    z_shares[i].0,
                    &active_ids,
                    &real_pk_bytes,
                );
                PartialCommitmentKeyImage::new(z_shares[i].0, partial)
            })
            .collect();

        let commitment_key_image = aggregate_commitment_key_images(&partial_D)
            .expect("commitment key image aggregation failed");
        let D_full = commitment_key_image.to_point().unwrap();
        let D_8 = divide_by_eight(&D_full);

        // D should match across all subsets
        assert_eq!(D_full, expected_D, "D mismatch for subset {:?}", active_ids);

        // Generate nonces (each participant generates independently)
        let nonce_secrets: Vec<_> = subset
            .iter()
            .map(|_| NonceSecrets::generate(&mut OsRng))
            .collect();

        // Create nonce commitments
        let nonce_commits: Vec<_> = subset
            .iter()
            .enumerate()
            .map(|(j, &i)| nonce_secrets[j].commit(spend_shares[i].0, &G, &H))
            .collect();

        let agg_nonce =
            AggregatedNonceCommitment::aggregate(&nonce_commits).expect("nonce aggregation failed");
        let binding_coeff = agg_nonce.binding_coefficient(&ctx.message);
        let (aG, aH) = agg_nonce.combined_commitments(&binding_coeff);

        // Aggregation coefficients (uses D/8)
        let coeffs = AggregationCoefficients::compute(ctx, &I, &D_8);

        // Challenge chain (uses D_full)
        let challenge_chain =
            compute_challenge_chain(ctx, &aG, &aH, &I, &D_full, &coeffs, &mut OsRng)
                .expect("challenge chain computation failed");

        // Compute partial responses (using z shares)
        let partial_responses: Vec<_> = subset
            .iter()
            .enumerate()
            .map(|(j, &i)| {
                let signing_secrets = SigningSecrets::new(
                    spend_shares[i].1,
                    z_shares[i].1, // z share!
                );
                compute_partial_response(
                    &nonce_secrets[j],
                    &binding_coeff,
                    &challenge_chain.c_l,
                    &coeffs,
                    &signing_secrets,
                    spend_shares[i].0,
                    &active_ids,
                )
            })
            .collect();

        let real_response =
            aggregate_responses(&partial_responses).expect("response aggregation failed");

        let components = SignatureComponents {
            challenge_chain,
            real_response,
            real_index: ctx.real_index,
            ring_size: ctx.ring_size(),
            key_image,
            commitment_key_image,
        };

        let sig = assemble_signature(components).expect("signature assembly failed");

        assert!(
            clsag_verify(ctx, &sig),
            "Signature failed for subset {:?}",
            active_ids
        );
    }
}

#[test]
fn test_threshold_clsag_ring_size_11() {
    let G = ED25519_BASEPOINT_POINT;

    let spend_key = Scalar::from(0xABCDEF01_u64);
    let setup = make_test_ring(11, 7, spend_key);
    let ctx = &setup.ctx;
    let z = setup.z;

    let real_pk = ctx.ring[ctx.real_index].public_key;
    let real_pk_bytes = MoneroPublicKey(real_pk.compress().to_bytes());
    let H = compute_hp_point(&real_pk);

    // 3-of-5 threshold
    let spend_shares = shamir_shares(spend_key, 3, 5);
    let z_shares = shamir_shares(z, 3, 5);

    // Use participants 1, 3, 5
    let active_ids = vec![ParticipantId(1), ParticipantId(3), ParticipantId(5)];
    let subset = vec![0, 2, 4];

    // Key images
    let partial_I: Vec<_> = subset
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

    let partial_D: Vec<_> = subset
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

    let commitment_key_image = aggregate_commitment_key_images(&partial_D)
        .expect("commitment key image aggregation failed");
    let D_full = commitment_key_image.to_point().unwrap();
    let D_8 = divide_by_eight(&D_full);

    // Nonces
    let nonce_secrets: Vec<_> = subset
        .iter()
        .map(|_| NonceSecrets::generate(&mut OsRng))
        .collect();

    let nonce_commits: Vec<_> = subset
        .iter()
        .enumerate()
        .map(|(j, &i)| nonce_secrets[j].commit(spend_shares[i].0, &G, &H))
        .collect();

    let agg_nonce =
        AggregatedNonceCommitment::aggregate(&nonce_commits).expect("nonce aggregation failed");
    let binding_coeff = agg_nonce.binding_coefficient(&ctx.message);
    let (aG, aH) = agg_nonce.combined_commitments(&binding_coeff);

    let coeffs = AggregationCoefficients::compute(ctx, &I, &D_8);

    let challenge_chain =
        compute_challenge_chain(ctx, &aG, &aH, &I, &D_full, &coeffs, &mut OsRng)
            .expect("challenge chain computation failed");

    let partial_responses: Vec<_> = subset
        .iter()
        .enumerate()
        .map(|(j, &i)| {
            let signing_secrets = SigningSecrets::new(spend_shares[i].1, z_shares[i].1);
            compute_partial_response(
                &nonce_secrets[j],
                &binding_coeff,
                &challenge_chain.c_l,
                &coeffs,
                &signing_secrets,
                spend_shares[i].0,
                &active_ids,
            )
        })
        .collect();

    let real_response =
        aggregate_responses(&partial_responses).expect("response aggregation failed");

    let components = SignatureComponents {
        challenge_chain,
        real_response,
        real_index: ctx.real_index,
        ring_size: ctx.ring_size(),
        key_image,
        commitment_key_image,
    };

    let sig = assemble_signature(components).expect("signature assembly failed");

    assert!(
        clsag_verify(ctx, &sig),
        "3-of-5 threshold CLSAG with ring size 11 failed!"
    );

    // Verify key image and D match single-party
    let single_sig = clsag_sign_single(ctx, &spend_key, &z, &mut OsRng);
    assert_eq!(sig.I, single_sig.I, "Key images should match");
    assert_eq!(sig.D, single_sig.D, "Commitment key images should match");
}

/// Run the full threshold signing pipeline and return the signature.
///
/// Factored out to avoid duplicating ~50 lines in each test.
fn threshold_sign(
    ctx: &ClsagContext,
    spend_shares: &[(ParticipantId, Scalar)],
    z_shares: &[(ParticipantId, Scalar)],
    subset: &[usize], // indices into the shares vectors
) -> frost_monero_threshold::clsag::ClsagSignature {
    let G = ED25519_BASEPOINT_POINT;
    let real_pk = ctx.ring[ctx.real_index].public_key;
    let real_pk_bytes = MoneroPublicKey(real_pk.compress().to_bytes());
    let H = compute_hp_point(&real_pk);

    let active_ids: Vec<ParticipantId> = subset.iter().map(|&i| spend_shares[i].0).collect();

    // Key images
    let partial_I: Vec<_> = subset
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
    let partial_D: Vec<_> = subset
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
    let commitment_key_image = aggregate_commitment_key_images(&partial_D)
        .expect("commitment key image aggregation failed");
    let D_full = commitment_key_image.to_point().unwrap();
    let D_8 = divide_by_eight(&D_full);

    // Nonces
    let nonce_secrets: Vec<_> = subset
        .iter()
        .map(|_| NonceSecrets::generate(&mut OsRng))
        .collect();
    let nonce_commits: Vec<_> = subset
        .iter()
        .enumerate()
        .map(|(j, &i)| nonce_secrets[j].commit(spend_shares[i].0, &G, &H))
        .collect();
    let agg_nonce =
        AggregatedNonceCommitment::aggregate(&nonce_commits).expect("nonce aggregation failed");
    let binding_coeff = agg_nonce.binding_coefficient(&ctx.message);
    let (aG, aH) = agg_nonce.combined_commitments(&binding_coeff);

    // Aggregation + challenge chain
    let coeffs = AggregationCoefficients::compute(ctx, &I, &D_8);
    let challenge_chain =
        compute_challenge_chain(ctx, &aG, &aH, &I, &D_full, &coeffs, &mut OsRng)
            .expect("challenge chain computation failed");

    // Partial responses
    let partial_responses: Vec<_> = subset
        .iter()
        .enumerate()
        .map(|(j, &i)| {
            let signing_secrets = SigningSecrets::new(spend_shares[i].1, z_shares[i].1);
            compute_partial_response(
                &nonce_secrets[j],
                &binding_coeff,
                &challenge_chain.c_l,
                &coeffs,
                &signing_secrets,
                spend_shares[i].0,
                &active_ids,
            )
        })
        .collect();
    let real_response =
        aggregate_responses(&partial_responses).expect("response aggregation failed");

    // Assemble
    let components = SignatureComponents {
        challenge_chain,
        real_response,
        real_index: ctx.real_index,
        ring_size: ctx.ring_size(),
        key_image,
        commitment_key_image,
    };
    assemble_signature(components).expect("signature assembly failed")
}

#[test]
fn test_threshold_clsag_ring_size_1() {
    // Edge case: ring with no decoys — challenge chain has no loop iterations.
    let spend_key = Scalar::from(0xBEEF_u64);
    let setup = make_test_ring(1, 0, spend_key);

    let spend_shares = shamir_shares(spend_key, 2, 3);
    let z_shares = shamir_shares(setup.z, 2, 3);

    let sig = threshold_sign(&setup.ctx, &spend_shares, &z_shares, &[0, 2]);

    assert!(clsag_verify(&setup.ctx, &sig), "Ring size 1 threshold should verify");

    // Match single-party
    let single_sig = clsag_sign_single(&setup.ctx, &spend_key, &setup.z, &mut OsRng);
    assert_eq!(sig.I, single_sig.I);
    assert_eq!(sig.D, single_sig.D);
}

#[test]
fn test_d8_cofactor_roundtrip() {
    // Verify the algebraic invariant: sig.D * 8 == z * Hp(P)
    // This is what the verifier relies on to recover D_full.
    let spend_key = Scalar::from(0xCAFE_u64);
    let setup = make_test_ring(3, 1, spend_key);

    let spend_shares = shamir_shares(spend_key, 2, 3);
    let z_shares = shamir_shares(setup.z, 2, 3);

    let sig = threshold_sign(&setup.ctx, &spend_shares, &z_shares, &[0, 1]);

    let real_pk = setup.ctx.ring[setup.ctx.real_index].public_key;
    let H = compute_hp_point(&real_pk);
    let expected_D_full = H * setup.z;

    // sig.D is D/8; multiply by 8 to recover D_full
    let recovered_D_full = sig.D * Scalar::from(8u64);
    assert_eq!(
        recovered_D_full, expected_D_full,
        "sig.D * 8 should equal z * Hp(P)"
    );
}

#[test]
fn test_wrong_z_shares_fail_verification() {
    // If we use wrong z shares, the signature should NOT verify.
    let spend_key = Scalar::from(0xFACE_u64);
    let setup = make_test_ring(3, 0, spend_key);

    let spend_shares = shamir_shares(spend_key, 2, 3);
    // Share a WRONG z value
    let wrong_z = setup.z + Scalar::ONE;
    let wrong_z_shares = shamir_shares(wrong_z, 2, 3);

    let sig = threshold_sign(&setup.ctx, &spend_shares, &wrong_z_shares, &[0, 1]);

    assert!(
        !clsag_verify(&setup.ctx, &sig),
        "Signature with wrong z shares should fail verification"
    );
}

#[test]
fn test_threshold_signature_structure() {
    // Verify the assembled signature has correct structural properties.
    let spend_key = Scalar::from(0xD00D_u64);
    let setup = make_test_ring(5, 3, spend_key);

    let spend_shares = shamir_shares(spend_key, 2, 3);
    let z_shares = shamir_shares(setup.z, 2, 3);

    let sig = threshold_sign(&setup.ctx, &spend_shares, &z_shares, &[1, 2]);

    // Correct number of response scalars
    assert_eq!(sig.s.len(), 5, "Should have one s per ring member");

    // c1 is non-zero
    assert_ne!(sig.c1, Scalar::ZERO, "c1 should be non-zero");

    // Key image is not identity
    use curve25519_dalek::traits::IsIdentity;
    assert!(!sig.I.is_identity(), "Key image should not be identity");

    // D is not identity
    assert!(!sig.D.is_identity(), "D should not be identity");

    // No response scalar should be zero (astronomically unlikely with random nonces)
    for (i, s) in sig.s.iter().enumerate() {
        assert_ne!(*s, Scalar::ZERO, "s[{}] should not be zero", i);
    }
}
