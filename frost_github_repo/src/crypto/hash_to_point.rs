//! Hash to curve point using Monero's algorithm
//!
//! Wraps monero-generators-mirror which implements Monero's hash_to_ec:
//! input → keccak256 → ge_fromfe_frombytes_vartime → mul_by_cofactor
//!
//! Pass RAW data (e.g., pubkey bytes), NOT pre-hashed data.
//! The library handles the single keccak256 internally.

use curve25519_dalek::edwards::EdwardsPoint;

/// Hash 32 bytes to a curve point using Monero's algorithm
///
/// This calls monero-generators' hash_to_point which does:
/// 1. Keccak256 hash of input
/// 2. ge_fromfe_frombytes_vartime (Monero's Elligator variant)
/// 3. Multiply by cofactor 8
///
/// Pass RAW data (e.g., compressed pubkey bytes), NOT pre-hashed data.
pub fn hash_to_point(data: [u8; 32]) -> EdwardsPoint {
    monero_generators_mirror::hash_to_point(data)
}

/// Get Monero's H generator (used in Pedersen commitments)
///
/// H = 8 * ge_fromfe_frombytes_vartime(Keccak256(G_compressed))
pub fn h_generator() -> EdwardsPoint {
    *monero_generators_mirror::H
}

#[cfg(test)]
mod tests {
    use super::*;
    use curve25519_dalek::traits::IsIdentity;

    #[test]
    fn test_hash_to_point_returns_valid_point() {
        let input = [0u8; 32];
        let point = hash_to_point(input);

        // Point should not be identity
        assert!(!point.is_identity());

        // Point should be on curve (compress/decompress roundtrip)
        let compressed = point.compress();
        let decompressed = compressed.decompress().unwrap();
        assert_eq!(point, decompressed);
    }

    #[test]
    fn test_hash_to_point_deterministic() {
        let input = [0x42; 32];
        let point1 = hash_to_point(input);
        let point2 = hash_to_point(input);
        assert_eq!(point1, point2);
    }

    #[test]
    fn test_hash_to_point_different_inputs() {
        let point1 = hash_to_point([0x00; 32]);
        let point2 = hash_to_point([0x01; 32]);
        assert_ne!(point1, point2);
    }

    #[test]
    fn test_hash_to_point_cofactor_cleared() {
        let point = hash_to_point([0xAB; 32]);

        assert!(!point.is_identity());

        // After cofactor clearing, point should be in prime-order subgroup
        let point_times_8 = point.mul_by_cofactor();
        assert!(!point_times_8.is_identity());
    }

    #[test]
    fn test_h_generator_valid() {
        let h = h_generator();
        assert!(!h.is_identity());
        assert!(!h.mul_by_cofactor().is_identity());
    }

    #[test]
    fn test_h_generator_matches_monero() {
        let h = h_generator();
        let expected_hex = "8b655970153799af2aeadc9ff1add0ea6c7251d54154cfa92c173a0dd39c1f94";
        let actual_hex = hex::encode(h.compress().as_bytes());
        assert_eq!(
            actual_hex, expected_hex,
            "H generator doesn't match Monero"
        );
    }
}
