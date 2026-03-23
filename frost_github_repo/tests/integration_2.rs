//! Integration test for Phase 2: Threshold Key Images
//!
//! Verifies that key images computed via threshold protocol match
//! single-party computation.

use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::Scalar;

use frost_monero_threshold::monero::MoneroPublicKey;
use frost_monero_threshold::frost::ParticipantId;
use frost_monero_threshold::crypto::{
    compute_hp,
    compute_partial_key_image,
    compute_key_image_single,
    aggregate_key_images,
    PartialKeyImage,
};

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

fn make_pubkey(secret: &Scalar) -> MoneroPublicKey {
    let point = ED25519_BASEPOINT_POINT * secret;
    MoneroPublicKey(point.compress().to_bytes())
}

#[test]
fn test_2_of_3_threshold_key_image() {
    println!("\n=== Testing 2-of-3 Threshold Key Image ===\n");

    let secret_key = Scalar::from(0xDEADBEEF_CAFEBABE_u64);
    let pubkey = make_pubkey(&secret_key);
    let shares = shamir_shares(secret_key, 2, 3);

    println!("Secret key created, public key: {}", hex::encode(pubkey.0));
    println!("Generated 2-of-3 shares");

    let expected = compute_key_image_single(&secret_key, &pubkey);
    println!("Expected key image: {}", expected.to_hex());

    let active_ids = vec![ParticipantId(1), ParticipantId(2)];

    let mut partials = Vec::new();
    for (id, share) in shares.iter().take(2) {
        let partial = compute_partial_key_image(share, *id, &active_ids, &pubkey);
        println!("Participant {} computed partial", id.0);
        partials.push(PartialKeyImage::new(*id, partial));
    }

    let aggregated = aggregate_key_images(&partials);
    println!("Aggregated key image: {}", aggregated.to_hex());

    assert_eq!(aggregated, expected, "Key image mismatch!");
    println!("\n=== 2-of-3 threshold key image PASSED ===\n");
}

#[test]
fn test_3_of_5_threshold_key_image() {
    println!("\n=== Testing 3-of-5 Threshold Key Image ===\n");

    let secret_key = Scalar::from(0x123456789ABCDEF0_u64);
    let pubkey = make_pubkey(&secret_key);
    let shares = shamir_shares(secret_key, 3, 5);

    let expected = compute_key_image_single(&secret_key, &pubkey);

    // Use participants 2, 3, 5 (non-consecutive IDs)
    let active_ids = vec![ParticipantId(2), ParticipantId(3), ParticipantId(5)];

    let partials: Vec<PartialKeyImage> = [1, 2, 4].iter()
        .map(|&i| {
            let (id, share) = &shares[i];
            let partial = compute_partial_key_image(share, *id, &active_ids, &pubkey);
            PartialKeyImage::new(*id, partial)
        })
        .collect();

    let aggregated = aggregate_key_images(&partials);

    assert_eq!(aggregated, expected, "3-of-5 key image mismatch!");
    println!("=== 3-of-5 threshold key image PASSED ===\n");
}

#[test]
fn test_all_subsets_produce_same_key_image() {
    println!("\n=== Testing All 2-of-4 Subsets ===\n");

    let secret_key = Scalar::from(0xFEDCBA9876543210_u64);
    let pubkey = make_pubkey(&secret_key);
    let shares = shamir_shares(secret_key, 2, 4);

    let expected = compute_key_image_single(&secret_key, &pubkey);

    // All 2-element subsets of {1,2,3,4}: 6 combinations
    let subsets = vec![
        vec![0, 1], vec![0, 2], vec![0, 3],
        vec![1, 2], vec![1, 3], vec![2, 3],
    ];

    for subset in &subsets {
        let active_ids: Vec<ParticipantId> = subset.iter()
            .map(|&i| shares[i].0)
            .collect();

        let partials: Vec<PartialKeyImage> = subset.iter()
            .map(|&i| {
                let (id, share) = &shares[i];
                let partial = compute_partial_key_image(share, *id, &active_ids, &pubkey);
                PartialKeyImage::new(*id, partial)
            })
            .collect();

        let aggregated = aggregate_key_images(&partials);

        assert_eq!(
            aggregated, expected,
            "Subset {:?} produced wrong key image", active_ids
        );
        println!("Subset {:?} correct", active_ids);
    }

    println!("\n=== All 6 subsets produce identical key image ===\n");
}

#[test]
fn test_hp_is_not_generator() {
    let secret_key = Scalar::from(42u64);
    let pubkey = make_pubkey(&secret_key);

    let hp = compute_hp(&pubkey);
    let pubkey_point = ED25519_BASEPOINT_POINT * secret_key;

    assert_ne!(hp, pubkey_point, "Hp(P) should not equal P");
    assert_ne!(hp, ED25519_BASEPOINT_POINT, "Hp(P) should not equal G");

    println!("Hp(P) is independent of P and G");
}

#[test]
fn test_key_image_prevents_double_spend() {
    let secret_key = Scalar::from(0xCAFE_u64);
    let pubkey = make_pubkey(&secret_key);

    let ki1 = compute_key_image_single(&secret_key, &pubkey);
    let ki2 = compute_key_image_single(&secret_key, &pubkey);

    assert_eq!(ki1, ki2, "Same key should always produce same key image");

    let other_secret = Scalar::from(0xBABE_u64);
    let other_pubkey = make_pubkey(&other_secret);
    let ki3 = compute_key_image_single(&other_secret, &other_pubkey);

    assert_ne!(ki1, ki3, "Different keys should produce different key images");

    println!("Key images correctly identify unique keys");
}

#[test]
fn test_stress_many_participants() {
    println!("\n=== Stress Test: 5-of-10 ===\n");

    let secret_key = Scalar::from(0x1234567890ABCDEF_u64);
    let pubkey = make_pubkey(&secret_key);
    let shares = shamir_shares(secret_key, 5, 10);

    let expected = compute_key_image_single(&secret_key, &pubkey);

    // Use participants 2, 4, 6, 8, 10
    let active_indices = vec![1, 3, 5, 7, 9];
    let active_ids: Vec<ParticipantId> = active_indices.iter()
        .map(|&i| shares[i].0)
        .collect();

    let partials: Vec<PartialKeyImage> = active_indices.iter()
        .map(|&i| {
            let (id, share) = &shares[i];
            let partial = compute_partial_key_image(share, *id, &active_ids, &pubkey);
            PartialKeyImage::new(*id, partial)
        })
        .collect();

    let aggregated = aggregate_key_images(&partials);

    assert_eq!(aggregated, expected, "5-of-10 key image mismatch!");
    println!("=== 5-of-10 threshold key image PASSED ===\n");
}
