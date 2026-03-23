//! Integration test for Phase 1b: Monero Key Derivation
//!
//! This test simulates what will happen when FROST DKG completes:
//! - We get a group public key (spend pubkey)
//! - We get secret shares for each participant
//! - We derive the view key from shares
//! - We generate a valid Monero address

use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::Scalar;

use frost_monero_threshold::monero::{
    Network,
    keccak256, hash_to_scalar,
    frost_to_monero_pubkey, is_valid_pubkey,
    derive_view_key_single, derive_view_key_from_shares, view_pubkey_from_secret,
    generate_address, parse_address, is_valid_address,
};
use frost_monero_threshold::frost::ParticipantId;

/// Simulate Shamir secret sharing for a scalar
/// Creates shares for a polynomial f(x) = secret + a1*x + a2*x^2 + ...
fn simulate_shamir_shares(
    secret: &Scalar,
    threshold: usize,
    num_participants: usize,
) -> Vec<(ParticipantId, Scalar)> {
    // Generate random coefficients for polynomial
    let mut coefficients = vec![*secret];
    for _ in 1..threshold {
        coefficients.push(Scalar::from(rand::random::<u64>()));
    }

    // Evaluate polynomial at each participant's x value
    let mut shares = Vec::new();
    for i in 1..=num_participants {
        let x = Scalar::from(i as u64);
        let mut y = Scalar::ZERO;
        let mut x_power = Scalar::ONE;

        for coeff in &coefficients {
            y += coeff * x_power;
            x_power *= x;
        }

        shares.push((ParticipantId(i as u16), y));
    }

    shares
}

#[test]
fn test_full_keygen_to_address_flow() {
    // === Step 1: Simulate FROST DKG output ===
    let spend_key = Scalar::from(0xDEADBEEFu64);

    // Group public key (this IS public)
    let spend_pubkey_point = ED25519_BASEPOINT_POINT * spend_key;
    let spend_pubkey = frost_to_monero_pubkey(&spend_pubkey_point);

    // Create 2-of-3 threshold shares
    let shares = simulate_shamir_shares(&spend_key, 2, 3);

    println!("Generated 2-of-3 shares for spend key");

    // === Step 2: Derive view key from shares ===
    let threshold_shares = vec![shares[0].clone(), shares[1].clone()];
    let view_secret = derive_view_key_from_shares(&threshold_shares);

    // Verify it matches single-party derivation
    let expected_view = derive_view_key_single(&spend_key);
    assert_eq!(view_secret.0, expected_view.0, "View key derivation mismatch!");

    println!("View key derived from threshold shares");

    // === Step 3: Compute view public key ===
    let view_pubkey = view_pubkey_from_secret(&view_secret);
    assert!(is_valid_pubkey(&view_pubkey), "View pubkey is not valid!");

    println!("View public key computed");

    // === Step 4: Generate Monero address ===
    let address = generate_address(&spend_pubkey, &view_pubkey, Network::Testnet);

    println!("Generated address: {}", address.0);
    assert_eq!(address.0.len(), 95, "Address should be 95 characters");

    // === Step 5: Verify address is valid and parseable ===
    assert!(is_valid_address(&address.0), "Generated address is not valid!");

    let (parsed_spend, parsed_view, parsed_network) = parse_address(&address).unwrap();
    assert_eq!(parsed_spend, spend_pubkey);
    assert_eq!(parsed_view, view_pubkey);
    assert_eq!(parsed_network, Network::Testnet);

    println!("Address parsed and verified");

    // === Step 6: Verify different share subsets produce same result ===
    let alt_shares = vec![shares[1].clone(), shares[2].clone()];
    let alt_view_secret = derive_view_key_from_shares(&alt_shares);
    assert_eq!(
        view_secret.0, alt_view_secret.0,
        "Different share subsets should produce same view key!"
    );

    println!("Alternative share subset produces same view key");
    println!("\n=== Phase 1b Integration Test PASSED ===");
}

#[test]
fn test_all_networks() {
    // Use valid Ed25519 curve points
    let spend_point = ED25519_BASEPOINT_POINT * Scalar::from(42u64);
    let view_point = ED25519_BASEPOINT_POINT * Scalar::from(43u64);
    let spend = frost_to_monero_pubkey(&spend_point);
    let view = frost_to_monero_pubkey(&view_point);

    // Mainnet
    let mainnet_addr = generate_address(&spend, &view, Network::Mainnet);
    assert!(
        mainnet_addr.0.starts_with('4'),
        "Mainnet should start with '4'"
    );
    let (_, _, net) = parse_address(&mainnet_addr).unwrap();
    assert_eq!(net, Network::Mainnet);

    // Testnet
    let testnet_addr = generate_address(&spend, &view, Network::Testnet);
    let first = testnet_addr.0.chars().next().unwrap();
    assert!(
        first == '9' || first == 'A',
        "Testnet should start with '9' or 'A'"
    );
    let (_, _, net) = parse_address(&testnet_addr).unwrap();
    assert_eq!(net, Network::Testnet);

    // Stagenet
    let stagenet_addr = generate_address(&spend, &view, Network::Stagenet);
    let (_, _, net) = parse_address(&stagenet_addr).unwrap();
    assert_eq!(net, Network::Stagenet);

    println!("All networks produce valid addresses");
}

#[test]
fn test_hash_functions_consistency() {
    // Keccak256 of empty should be known value
    let empty_hash = keccak256(&[]);
    assert_eq!(
        hex::encode(empty_hash),
        "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    );

    // hash_to_scalar should produce valid scalars
    for i in 0..10u8 {
        let scalar = hash_to_scalar(&[i; 32]);
        let bytes = scalar.to_bytes();
        let canonical: Option<Scalar> = Scalar::from_canonical_bytes(bytes).into();
        assert!(canonical.is_some());
    }

    println!("Hash functions consistent");
}
