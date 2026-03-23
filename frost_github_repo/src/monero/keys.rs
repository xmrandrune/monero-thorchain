use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::traits::IsIdentity;
use curve25519_dalek::Scalar;
use zeroize::Zeroize;

use crate::monero::hash::hash_to_scalar;
use crate::monero::types::{MoneroPublicKey, ViewSecretKey};
use crate::frost::lagrange::{ParticipantId, lagrange_coefficient_at_zero};

/// Convert FROST group public key to Monero spend public key
///
/// FROST uses curve25519-dalek EdwardsPoint.
/// Monero uses identical 32-byte compressed Edwards Y encoding.
pub fn frost_to_monero_pubkey(frost_point: &EdwardsPoint) -> MoneroPublicKey {
    MoneroPublicKey(frost_point.compress().to_bytes())
}

/// Convert Monero public key back to EdwardsPoint
///
/// Returns None if the bytes don't represent a valid curve point.
pub fn monero_to_edwards_point(key: &MoneroPublicKey) -> Option<EdwardsPoint> {
    CompressedEdwardsY::from_slice(&key.0)
        .ok()?
        .decompress()
}

/// Validate that bytes represent a valid Ed25519 point
///
/// Rejects:
/// - Bytes that don't decompress to a valid point
/// - The identity point (0, 1)
/// - Small-order (torsion) points
pub fn is_valid_pubkey(key: &MoneroPublicKey) -> bool {
    match monero_to_edwards_point(key) {
        None => false,
        Some(point) => {
            // Reject identity
            if point.is_identity() {
                return false;
            }

            // Reject small-order points (torsion)
            // A point has small order if 8*point = identity
            // (since Ed25519 cofactor is 8)
            if point.mul_by_cofactor().is_identity() {
                return false;
            }

            true
        }
    }
}

/// Derive view key from a single spend key (for testing)
pub fn derive_view_key_single(spend_key: &Scalar) -> ViewSecretKey {
    let mut spend_bytes = spend_key.to_bytes();
    let mut view_scalar = hash_to_scalar(&spend_bytes);
    spend_bytes.zeroize();
    let result = ViewSecretKey(view_scalar.to_bytes());
    view_scalar.zeroize();
    result
}

/// Derive view key from threshold spend key shares
///
/// This temporarily reconstructs the spend key to compute Hn(k_spend).
/// The spend key and intermediate values are zeroized immediately after.
pub fn derive_view_key_from_shares(
    shares: &[(ParticipantId, Scalar)],
) -> ViewSecretKey {
    assert!(!shares.is_empty(), "shares cannot be empty");

    let ids: Vec<ParticipantId> = shares.iter().map(|(id, _)| *id).collect();

    // Reconstruct: k_s = sum(lambda_i * s_i)
    let mut spend_key = Scalar::ZERO;
    for (id, share) in shares {
        let lambda = lagrange_coefficient_at_zero(*id, &ids)
            .expect("invalid participant IDs for Lagrange interpolation");
        spend_key += lambda * share;
    }

    // Derive: k_v = Hn(k_s)
    let mut spend_bytes = spend_key.to_bytes();
    spend_key.zeroize();

    let mut view_scalar = hash_to_scalar(&spend_bytes);
    spend_bytes.zeroize();

    let result = ViewSecretKey(view_scalar.to_bytes());
    view_scalar.zeroize();

    result
}

/// Compute view public key: K_v = k_v * G
pub fn view_pubkey_from_secret(view_secret: &ViewSecretKey) -> MoneroPublicKey {
    let scalar = Scalar::from_bytes_mod_order(view_secret.0);
    let point = ED25519_BASEPOINT_POINT * scalar;
    MoneroPublicKey(point.compress().to_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_frost_to_monero_basepoint() {
        let g = ED25519_BASEPOINT_POINT;
        let monero_key = frost_to_monero_pubkey(&g);

        assert_eq!(
            hex::encode(monero_key.0),
            "5866666666666666666666666666666666666666666666666666666666666666"
        );
    }

    #[test]
    fn test_roundtrip_conversion() {
        let scalar = Scalar::from(42u64);
        let point = ED25519_BASEPOINT_POINT * scalar;

        let monero_key = frost_to_monero_pubkey(&point);
        let recovered = monero_to_edwards_point(&monero_key).unwrap();

        assert_eq!(point, recovered);
    }

    #[test]
    fn test_is_valid_pubkey_valid() {
        let point = ED25519_BASEPOINT_POINT * Scalar::from(123u64);
        let key = frost_to_monero_pubkey(&point);

        assert!(is_valid_pubkey(&key));
    }

    #[test]
    fn test_is_valid_pubkey_invalid_non_residue() {
        let mut bytes = [0u8; 32];
        bytes[0] = 0x02;
        let invalid = MoneroPublicKey(bytes);
        assert!(!is_valid_pubkey(&invalid));
    }

    #[test]
    fn test_is_valid_pubkey_invalid_second() {
        let mut bytes = [0u8; 32];
        bytes[0] = 0x07;
        let invalid = MoneroPublicKey(bytes);
        assert!(!is_valid_pubkey(&invalid));
    }

    #[test]
    fn test_monero_to_edwards_invalid_returns_none() {
        let mut bytes = [0u8; 32];
        bytes[0] = 0x02;
        let invalid = MoneroPublicKey(bytes);
        assert!(monero_to_edwards_point(&invalid).is_none());
    }

    #[test]
    fn test_derive_view_key_single() {
        let spend_key = Scalar::from(12345u64);
        let view_key = derive_view_key_single(&spend_key);

        // View key should be valid scalar bytes
        let view_scalar = Scalar::from_bytes_mod_order(view_key.0);
        assert_ne!(view_scalar, Scalar::ZERO);
    }

    #[test]
    fn test_derive_view_key_from_shares_matches_single() {
        // Create a known spend key
        let spend_key = Scalar::from(99999u64);

        // Expected view key from single derivation
        let expected = derive_view_key_single(&spend_key);

        // Create 2-of-3 shares manually:
        // f(x) = spend_key + r*x  (degree 1 polynomial)
        let r = Scalar::from(7777u64);
        let share_1 = spend_key + r * Scalar::from(1u64);  // f(1)
        let share_2 = spend_key + r * Scalar::from(2u64);  // f(2)
        let share_3 = spend_key + r * Scalar::from(3u64);  // f(3)

        // Use shares 1 and 2 to derive view key
        let shares = vec![
            (ParticipantId(1), share_1),
            (ParticipantId(2), share_2),
        ];
        let derived = derive_view_key_from_shares(&shares);

        assert_eq!(derived.0, expected.0);

        // Also try shares 2 and 3
        let shares_alt = vec![
            (ParticipantId(2), share_2),
            (ParticipantId(3), share_3),
        ];
        let derived_alt = derive_view_key_from_shares(&shares_alt);

        assert_eq!(derived_alt.0, expected.0);
    }

    #[test]
    fn test_view_pubkey_from_secret() {
        let spend_key = Scalar::from(42u64);
        let view_secret = derive_view_key_single(&spend_key);
        let view_pubkey = view_pubkey_from_secret(&view_secret);

        // Should be valid point
        assert!(is_valid_pubkey(&view_pubkey));

        // Manual verification: K_v = k_v * G
        let k_v = Scalar::from_bytes_mod_order(view_secret.0);
        let expected_point = ED25519_BASEPOINT_POINT * k_v;
        let expected_key = frost_to_monero_pubkey(&expected_point);

        assert_eq!(view_pubkey, expected_key);
    }

    #[test]
    fn test_is_valid_pubkey_rejects_identity() {
        // Identity point in compressed form is (0, 1)
        // y = 1 encodes as: 0x01 followed by 31 zero bytes
        let mut identity_bytes = [0u8; 32];
        identity_bytes[0] = 1;

        let identity = MoneroPublicKey(identity_bytes);
        assert!(!is_valid_pubkey(&identity), "should reject identity point");
    }

    #[test]
    fn test_is_valid_pubkey_rejects_small_order() {
        // Verify the generator is valid (sanity check)
        let valid_key = MoneroPublicKey(
            ED25519_BASEPOINT_POINT.compress().to_bytes()
        );
        assert!(is_valid_pubkey(&valid_key), "generator should be valid");

        // Try a known torsion point: (0, -1)
        // In compressed Edwards Y, y=-1 mod p is p-1
        // p = 2^255 - 19
        // p-1 in little-endian:
        let p_minus_1: [u8; 32] = [
            0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
        ];
        let torsion = MoneroPublicKey(p_minus_1);
        // This may or may not decompress, but if it does, it should be rejected
        if monero_to_edwards_point(&torsion).is_some() {
            assert!(!is_valid_pubkey(&torsion), "should reject small-order point");
        }
    }

    #[test]
    #[should_panic(expected = "shares cannot be empty")]
    fn test_derive_view_key_empty_shares_panics() {
        let shares: Vec<(ParticipantId, Scalar)> = vec![];
        derive_view_key_from_shares(&shares);
    }
}
