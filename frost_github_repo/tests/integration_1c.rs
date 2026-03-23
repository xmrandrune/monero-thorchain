//! Integration test for Phase 1c: Serialization
//!
//! Verifies that wallet state can be serialized and restored correctly.

use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::Scalar;

use frost_monero_threshold::monero::{
    MoneroPublicKey, MoneroAddress, Network,
    frost_to_monero_pubkey,
    derive_view_key_from_shares, view_pubkey_from_secret,
    generate_address,
};
use frost_monero_threshold::frost::ParticipantId;
use frost_monero_threshold::wallet::{WalletConfig, ParticipantSecrets};

/// Simulate Shamir secret sharing
fn simulate_shamir_shares(
    secret: &Scalar,
    threshold: usize,
    num_participants: usize,
) -> Vec<(ParticipantId, Scalar)> {
    let mut coefficients = vec![*secret];
    for i in 1..threshold {
        coefficients.push(Scalar::from((i * 12345) as u64));
    }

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
fn test_full_serialization_flow() {
    // === Step 1: Simulate keygen ===
    let spend_key = Scalar::from(0x123456789u64);
    let spend_pubkey_point = ED25519_BASEPOINT_POINT * spend_key;
    let spend_pubkey = frost_to_monero_pubkey(&spend_pubkey_point);

    let shares = simulate_shamir_shares(&spend_key, 2, 3);

    let view_secret = derive_view_key_from_shares(&shares[0..2].to_vec());
    let view_pubkey = view_pubkey_from_secret(&view_secret);

    let address = generate_address(&spend_pubkey, &view_pubkey, Network::Testnet);

    println!("Generated wallet with address: {}", address.0);

    // === Step 2: Create WalletConfig ===
    let config = WalletConfig::new(
        2,
        3,
        vec![ParticipantId(1), ParticipantId(2), ParticipantId(3)],
        spend_pubkey,
        view_pubkey,
        address.clone(),
        Network::Testnet,
    );

    config.validate().expect("config should be valid");

    // === Step 3: Serialize WalletConfig ===
    let config_json = config.to_json();
    let config_bytes = config.to_bytes();

    println!("WalletConfig JSON length: {} bytes", config_json.len());
    println!("WalletConfig binary length: {} bytes", config_bytes.len());

    // === Step 4: Create ParticipantSecrets for each participant ===
    let mut all_secrets = Vec::new();
    for (id, share) in &shares {
        let secrets = ParticipantSecrets::new(*id, share.to_bytes());
        all_secrets.push(secrets);
    }

    // === Step 5: Serialize each participant's secrets ===
    let secrets_bytes: Vec<_> = all_secrets.iter().map(|s| s.to_bytes()).collect();

    for (i, bytes) in secrets_bytes.iter().enumerate() {
        assert_eq!(bytes.len(), 34, "ParticipantSecrets should be 34 bytes");
        println!("Participant {} secrets: {} bytes", i + 1, bytes.len());
    }

    // === Step 6: Deserialize everything ===
    let restored_config_json =
        WalletConfig::from_json(&config_json).expect("JSON deserialization failed");
    let restored_config_bytes =
        WalletConfig::from_bytes(&config_bytes).expect("binary deserialization failed");

    assert_eq!(config, restored_config_json);
    assert_eq!(config, restored_config_bytes);

    let restored_secrets: Vec<ParticipantSecrets> = secrets_bytes
        .iter()
        .map(|b| ParticipantSecrets::from_bytes(b).expect("secrets deserialization failed"))
        .collect();

    // === Step 7: Verify restored data ===
    for (original, restored) in all_secrets.iter().zip(restored_secrets.iter()) {
        assert_eq!(original.id, restored.id);
        assert_eq!(original.secret_share, restored.secret_share);
    }

    assert_eq!(restored_config_json.address, address);

    println!("\n=== Phase 1c Integration Test PASSED ===");
}

#[test]
fn test_config_json_is_human_readable() {
    let config = WalletConfig::new(
        2,
        3,
        vec![ParticipantId(1), ParticipantId(2), ParticipantId(3)],
        MoneroPublicKey([0xAA; 32]),
        MoneroPublicKey([0xBB; 32]),
        MoneroAddress(
            "9u9j6xG1GNu4ghrdUL35m5PQcJV69YF8731DSTDoh7pDgkBWz2LWNzncq7M5s1ARjPRhvGPX4dBUeC3xNj4wzfrjV6SY3e9"
                .to_string(),
        ),
        Network::Testnet,
    );

    let json = config.to_json();

    assert!(json.contains("\"threshold\""));
    assert!(json.contains("\"total_participants\""));
    assert!(json.contains("\"network\""));
    assert!(json.contains("\"Testnet\""));

    // Should be multi-line (pretty printed)
    assert!(json.contains('\n'));

    println!("Human-readable JSON:\n{}", json);
}

#[test]
fn test_binary_is_compact() {
    let config = WalletConfig::new(
        2,
        3,
        vec![ParticipantId(1), ParticipantId(2), ParticipantId(3)],
        MoneroPublicKey([0xAA; 32]),
        MoneroPublicKey([0xBB; 32]),
        MoneroAddress(
            "4AdUndXHHZ6cfufTMvppY6JwXNouMBzSkbLYfpAV5Usx3skxNgYeYTRj5UzqtReoS44qo9mtmXCqY45DJ852K5Jv2684Rge"
                .to_string(),
        ),
        Network::Mainnet,
    );

    let json = config.to_json();
    let bytes = config.to_bytes();

    assert!(
        bytes.len() < json.len(),
        "binary ({}) should be smaller than JSON ({})",
        bytes.len(),
        json.len()
    );

    println!("JSON: {} bytes, Binary: {} bytes", json.len(), bytes.len());
}

#[test]
fn test_secrets_not_in_config() {
    let config = WalletConfig::new(
        2,
        3,
        vec![ParticipantId(1), ParticipantId(2), ParticipantId(3)],
        MoneroPublicKey([0x11; 32]),
        MoneroPublicKey([0x22; 32]),
        MoneroAddress("test".to_string()),
        Network::Testnet,
    );

    let json = config.to_json();

    assert!(!json.contains("secret"));
    assert!(!json.contains("share"));
    assert!(!json.contains("private"));
}
