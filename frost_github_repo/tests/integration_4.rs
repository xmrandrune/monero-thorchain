//! Phase 4 Integration: Commitments with CLSAG

#![allow(non_snake_case)]

use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::scalar::Scalar;
use rand::rngs::OsRng;
use rand::RngCore;

use frost_monero_threshold::clsag::{clsag_sign_single, clsag_verify, ClsagContext, RingMember};
use frost_monero_threshold::commitment::{commit_internal, generate_pseudo_outputs};

#[test]
fn test_commitment_with_clsag() {
    let G = ED25519_BASEPOINT_POINT;

    // Setup: 1 input, 1 output transaction
    let spend_key = Scalar::from(0xDEADBEEF_u64);
    let input_blinding = Scalar::from(12345u64);
    let amount = 1_000_000u64;

    // Input commitment (on blockchain)
    let C_input = commit_internal(&input_blinding, amount);

    // For single input, pseudo = output blinding
    // Use same blinding for simplicity (real tx would differ)
    let pseudo_blinding = input_blinding;
    let C_pseudo = commit_internal(&pseudo_blinding, amount);

    // z for CLSAG
    let z = input_blinding - pseudo_blinding;

    // Verify: C_input - C_pseudo = z·G (amounts cancel)
    assert_eq!(C_input - C_pseudo, G * z);

    // Build ring
    let ring = vec![
        RingMember {
            public_key: G * Scalar::from(111u64),
            commitment: G * Scalar::from(222u64),
        },
        RingMember {
            public_key: G * spend_key,
            commitment: C_input,
        },
        RingMember {
            public_key: G * Scalar::from(333u64),
            commitment: G * Scalar::from(444u64),
        },
    ];

    let ctx = ClsagContext {
        message: [0xAB; 32],
        ring,
        real_index: 1,
        C_offset: C_pseudo,
    };

    // Sign and verify
    let sig = clsag_sign_single(&ctx, &spend_key, &z, &mut OsRng);
    assert!(clsag_verify(&ctx, &sig));
}

#[test]
fn test_multi_input_pseudo_outputs() {
    let G = ED25519_BASEPOINT_POINT;

    // 2 inputs
    let input_blindings = [
        Scalar::from(1000u64).to_bytes(),
        Scalar::from(2000u64).to_bytes(),
    ];
    let output_sum = Scalar::from(3000u64).to_bytes();

    let mut entropy = [0u8; 32];
    OsRng.fill_bytes(&mut entropy);

    let (pseudo, z_vals) = generate_pseudo_outputs(&input_blindings, &output_sum, &entropy);

    // Sign CLSAG for each input
    for i in 0..2 {
        let spend_key = Scalar::from((i + 1) as u64 * 12345);
        let input_bf = Scalar::from_bytes_mod_order(input_blindings[i]);
        let pseudo_bf = Scalar::from_bytes_mod_order(pseudo[i]);
        let z = Scalar::from_bytes_mod_order(z_vals[i]);

        let amount = 1_000_000u64;
        let C_input = commit_internal(&input_bf, amount);
        let C_pseudo = commit_internal(&pseudo_bf, amount);

        // Verify z
        assert_eq!(z, input_bf - pseudo_bf);
        assert_eq!(C_input - C_pseudo, G * z);

        // Build minimal ring
        let ring = vec![RingMember {
            public_key: G * spend_key,
            commitment: C_input,
        }];

        let ctx = ClsagContext {
            message: [0xCD; 32],
            ring,
            real_index: 0,
            C_offset: C_pseudo,
        };

        let sig = clsag_sign_single(&ctx, &spend_key, &z, &mut OsRng);
        assert!(clsag_verify(&ctx, &sig), "Input {} failed", i);
    }
}
