use sha3::{Keccak256, Digest};
use curve25519_dalek::Scalar;

/// Keccak256 hash (Monero's cn_fast_hash)
///
/// NOTE: This is Keccak256, NOT SHA3-256. They differ in padding.
pub fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak256::new();
    hasher.update(data);
    let result = hasher.finalize();
    result.into()
}

/// Hash to scalar: Hn(x) = sc_reduce32(Keccak256(x))
///
/// This is Monero's standard hash-to-scalar function.
/// The result is always a valid scalar (reduced mod curve order l).
pub fn hash_to_scalar(data: &[u8]) -> Scalar {
    let hash = keccak256(data);
    Scalar::from_bytes_mod_order(hash)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_keccak256_empty() {
        let result = keccak256(&[]);
        assert_eq!(
            hex::encode(result),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );
    }

    #[test]
    fn test_keccak256_abc() {
        let result = keccak256(b"abc");
        assert_eq!(
            hex::encode(result),
            "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
        );
    }

    #[test]
    fn test_keccak256_32_zeros() {
        let result = keccak256(&[0u8; 32]);
        assert_eq!(
            hex::encode(result),
            "290decd9548b62a8d60345a988386fc84ba6bc95484008f6362f93160ef3e563"
        );
    }

    #[test]
    fn test_hash_to_scalar_is_valid_scalar() {
        let scalar = hash_to_scalar(b"test");
        let bytes = scalar.to_bytes();
        let reconstructed: Option<Scalar> = Scalar::from_canonical_bytes(bytes).into();
        assert!(reconstructed.is_some());
    }

    #[test]
    fn test_hash_to_scalar_deterministic() {
        let scalar1 = hash_to_scalar(b"same input");
        let scalar2 = hash_to_scalar(b"same input");
        assert_eq!(scalar1, scalar2);

        let scalar3 = hash_to_scalar(b"different input");
        assert_ne!(scalar1, scalar3);
    }

    #[test]
    fn test_hash_to_scalar_32_zeros() {
        let scalar = hash_to_scalar(&[0u8; 32]);
        assert_ne!(scalar, Scalar::ZERO);
        let canonical: Option<Scalar> = Scalar::from_canonical_bytes(scalar.to_bytes()).into();
        assert!(canonical.is_some());
    }

    #[test]
    fn test_hash_to_scalar_matches_keccak_then_reduce() {
        let data = b"test data";
        let hash = keccak256(data);
        let expected = Scalar::from_bytes_mod_order(hash);
        let result = hash_to_scalar(data);
        assert_eq!(result, expected);
    }
}
