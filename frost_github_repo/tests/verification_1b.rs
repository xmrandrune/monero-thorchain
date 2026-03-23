//! Verification tests against real Monero test vectors
//! These tests ensure our implementation matches Monero's actual behavior

use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::Scalar;

use frost_monero_threshold::monero::{
    keccak256, hash_to_scalar,
    derive_view_key_single, derive_view_key_from_shares,
    frost_to_monero_pubkey,
    generate_address, parse_address,
    base58_encode, base58_decode,
    MoneroPublicKey, MoneroAddress, Network,
};
use frost_monero_threshold::frost::ParticipantId;

fn simulate_shamir_shares(
    secret: &Scalar,
    threshold: usize,
    num_participants: usize,
) -> Vec<(ParticipantId, Scalar)> {
    let mut coefficients = vec![*secret];
    for i in 1..threshold {
        coefficients.push(Scalar::from((i * 7777) as u64));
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
fn test_keccak256_known_vectors() {
    // These MUST match - they're consensus-critical

    // Empty
    assert_eq!(
        hex::encode(keccak256(&[])),
        "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    );

    // "abc"
    assert_eq!(
        hex::encode(keccak256(b"abc")),
        "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
    );

    // 32 zeros
    assert_eq!(
        hex::encode(keccak256(&[0u8; 32])),
        "290decd9548b62a8d60345a988386fc84ba6bc95484008f6362f93160ef3e563"
    );
}

#[test]
fn test_base58_address_length() {
    // Monero address is ALWAYS 95 characters
    let mut data = vec![18u8]; // mainnet
    data.extend([0u8; 64]);
    let hash = keccak256(&data);
    data.extend(&hash[0..4]);

    let encoded = base58_encode(&data);
    assert_eq!(
        encoded.len(),
        95,
        "Monero address must be 95 chars, got {}",
        encoded.len()
    );
}

#[test]
fn test_base58_roundtrip_all_patterns() {
    let patterns: Vec<Vec<u8>> = vec![
        vec![0u8; 69],
        vec![0xFFu8; 69],
        (0..69).map(|i| i as u8).collect(),
        vec![18u8; 69],
    ];

    for pattern in patterns {
        let encoded = base58_encode(&pattern);
        let decoded = base58_decode(&encoded).expect("decode failed");
        assert_eq!(pattern, decoded, "Base58 roundtrip failed for pattern");
    }
}

#[test]
fn test_address_checksum_validation() {
    let spend_point = ED25519_BASEPOINT_POINT * Scalar::from(42u64);
    let view_point = ED25519_BASEPOINT_POINT * Scalar::from(43u64);
    let spend = frost_to_monero_pubkey(&spend_point);
    let view = frost_to_monero_pubkey(&view_point);

    let addr = generate_address(&spend, &view, Network::Mainnet);

    // Original should parse
    assert!(parse_address(&addr).is_ok());

    // Corrupt one character - should fail checksum
    let chars: Vec<char> = addr.0.chars().collect();
    let mut new_chars = chars.clone();
    new_chars[50] = if chars[50] == 'A' { 'B' } else { 'A' };
    let corrupted: String = new_chars.into_iter().collect();

    let result = parse_address(&MoneroAddress(corrupted));
    assert!(result.is_err(), "Corrupted address should fail validation");
}

#[test]
fn test_view_key_derivation_consistency() {
    let spend = Scalar::from(0xABCDEF123u64);

    let view1 = derive_view_key_single(&spend);
    let view2 = derive_view_key_single(&spend);

    assert_eq!(view1.0, view2.0);
}

#[test]
fn test_threshold_view_key_all_combinations() {
    // For 2-of-3, test all three possible pairs
    let spend = Scalar::from(0x999999u64);
    let shares = simulate_shamir_shares(&spend, 2, 3);
    let expected = derive_view_key_single(&spend);

    // Pair 1,2
    let v12 = derive_view_key_from_shares(&vec![shares[0].clone(), shares[1].clone()]);
    assert_eq!(v12.0, expected.0, "Shares 1,2 failed");

    // Pair 1,3
    let v13 = derive_view_key_from_shares(&vec![shares[0].clone(), shares[2].clone()]);
    assert_eq!(v13.0, expected.0, "Shares 1,3 failed");

    // Pair 2,3
    let v23 = derive_view_key_from_shares(&vec![shares[1].clone(), shares[2].clone()]);
    assert_eq!(v23.0, expected.0, "Shares 2,3 failed");
}

#[test]
fn test_address_network_prefixes_exact() {
    let spend = MoneroPublicKey([0x11; 32]);
    let view = MoneroPublicKey([0x22; 32]);

    // Decode and check raw prefix byte
    let mainnet = generate_address(&spend, &view, Network::Mainnet);
    let mainnet_bytes = base58_decode(&mainnet.0).unwrap();
    assert_eq!(mainnet_bytes[0], 18, "Mainnet prefix must be 18");

    let testnet = generate_address(&spend, &view, Network::Testnet);
    let testnet_bytes = base58_decode(&testnet.0).unwrap();
    assert_eq!(testnet_bytes[0], 53, "Testnet prefix must be 53");

    let stagenet = generate_address(&spend, &view, Network::Stagenet);
    let stagenet_bytes = base58_decode(&stagenet.0).unwrap();
    assert_eq!(stagenet_bytes[0], 24, "Stagenet prefix must be 24");
}

#[test]
fn test_scalar_reduction_is_canonical() {
    // All hash_to_scalar outputs must be canonical (< curve order)
    for i in 0u8..=255 {
        let input = [i; 32];
        let scalar = hash_to_scalar(&input);
        let bytes = scalar.to_bytes();

        let canonical: Option<Scalar> = Scalar::from_canonical_bytes(bytes).into();
        assert!(
            canonical.is_some(),
            "hash_to_scalar produced non-canonical scalar for input [{}; 32]",
            i
        );
    }
}

#[test]
fn test_parse_real_testnet_address() {
    let address = "9u9j6xG1GNu4ghrdUL35m5PQcJV69YF8731DSTDoh7pDgkBWz2LWNzncq7M5s1ARjPRhvGPX4dBUeC3xNj4wzfrjV6SY3e9";

    let result = parse_address(&MoneroAddress(address.to_string()));
    assert!(
        result.is_ok(),
        "Failed to parse real testnet address: {:?}",
        result
    );

    let (spend, view, network) = result.unwrap();
    assert_eq!(network, Network::Testnet);

    // Verify we can regenerate the same address
    let regenerated = generate_address(&spend, &view, Network::Testnet);
    assert_eq!(regenerated.0, address);
}

#[test]
fn test_parse_real_mainnet_address() {
    let address = "4AdUndXHHZ6cfufTMvppY6JwXNouMBzSkbLYfpAV5Usx3skxNgYeYTRj5UzqtReoS44qo9mtmXCqY45DJ852K5Jv2684Rge";

    let result = parse_address(&MoneroAddress(address.to_string()));
    assert!(
        result.is_ok(),
        "Failed to parse real mainnet address: {:?}",
        result
    );

    let (spend, view, network) = result.unwrap();
    assert_eq!(network, Network::Mainnet);

    // Verify roundtrip
    let regenerated = generate_address(&spend, &view, Network::Mainnet);
    assert_eq!(regenerated.0, address);
}

#[test]
fn test_view_key_known_derivation() {
    // view key = Hn(spend_key_bytes) = sc_reduce32(keccak256(spend_key_bytes))
    let spend_bytes = [0x01u8; 32];
    let spend_key = Scalar::from_bytes_mod_order(spend_bytes);

    let view_key = derive_view_key_single(&spend_key);

    // Manual: Hn([0x01; 32])
    let expected_hash = keccak256(&spend_bytes);
    let expected_scalar = Scalar::from_bytes_mod_order(expected_hash);

    assert_eq!(view_key.0, expected_scalar.to_bytes());
}
