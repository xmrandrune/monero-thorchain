//! CLSAG signature assembly
//!
//! Assembles the final signature from threshold components.

#![allow(non_snake_case)]

use curve25519_dalek::scalar::Scalar;

use crate::clsag::challenge::ChallengeChain;
use crate::clsag::types::ClsagSignature;
use crate::crypto::key_image::{divide_by_eight, KeyImage, CommitmentKeyImage};

/// Assembled inputs for signature creation
pub struct SignatureComponents {
    /// Challenge chain (contains c1 and decoy responses)
    pub challenge_chain: ChallengeChain,

    /// Aggregated real response s[l]
    pub real_response: Scalar,

    /// Real index in the ring
    pub real_index: usize,

    /// Ring size
    pub ring_size: usize,

    /// Primary key image I
    pub key_image: KeyImage,

    /// Commitment key image D (full, not divided by 8)
    pub commitment_key_image: CommitmentKeyImage,
}

/// Error during signature assembly
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignatureAssemblyError {
    /// Real index out of bounds
    InvalidRealIndex { real_index: usize, ring_size: usize },
    /// Ring size is zero
    EmptyRing,
    /// Decoy index out of bounds
    InvalidDecoyIndex { decoy_index: usize, ring_size: usize },
    /// Decoy index conflicts with real index
    DecoyAtRealIndex { index: usize },
    /// Key image failed to decompress
    InvalidKeyImage,
    /// Commitment key image failed to decompress
    InvalidCommitmentKeyImage,
}

/// Assemble the final CLSAG signature
///
/// # Errors
/// - `EmptyRing` if ring_size is 0
/// - `InvalidRealIndex` if real_index >= ring_size
/// - `InvalidDecoyIndex` if any decoy index >= ring_size
/// - `DecoyAtRealIndex` if any decoy has the same index as real_index
/// - `InvalidKeyImage` if key image fails to decompress
/// - `InvalidCommitmentKeyImage` if commitment key image fails to decompress
pub fn assemble_signature(
    components: SignatureComponents
) -> Result<ClsagSignature, SignatureAssemblyError> {
    let n = components.ring_size;
    let l = components.real_index;

    // Validate inputs
    if n == 0 {
        return Err(SignatureAssemblyError::EmptyRing);
    }
    if l >= n {
        return Err(SignatureAssemblyError::InvalidRealIndex {
            real_index: l,
            ring_size: n,
        });
    }

    // Validate decoy indices
    for (idx, _) in &components.challenge_chain.decoy_responses {
        if *idx >= n {
            return Err(SignatureAssemblyError::InvalidDecoyIndex {
                decoy_index: *idx,
                ring_size: n,
            });
        }
        if *idx == l {
            return Err(SignatureAssemblyError::DecoyAtRealIndex { index: *idx });
        }
    }

    // Build response vector
    let mut s = vec![Scalar::ZERO; n];

    // Fill in decoy responses
    for (idx, response) in &components.challenge_chain.decoy_responses {
        s[*idx] = *response;
    }

    // Fill in real response
    s[l] = components.real_response;

    // Get key image point (using to_point() from Task 3.5)
    let I = components.key_image.to_point()
        .ok_or(SignatureAssemblyError::InvalidKeyImage)?;

    // Get commitment key image and divide by 8
    let D_full = components.commitment_key_image.to_point()
        .ok_or(SignatureAssemblyError::InvalidCommitmentKeyImage)?;
    let D = divide_by_eight(&D_full);

    Ok(ClsagSignature {
        s,
        c1: components.challenge_chain.c1,
        I,
        D,
    })
}

/// Verify signature structure is well-formed
pub fn verify_signature_structure(
    sig: &ClsagSignature,
    expected_ring_size: usize,
) -> Result<(), &'static str> {
    if sig.s.len() != expected_ring_size {
        return Err("wrong number of response scalars");
    }

    if sig.c1 == Scalar::ZERO {
        return Err("c1 is zero");
    }

    use curve25519_dalek::traits::IsIdentity;
    if sig.I.is_identity() {
        return Err("key image I is identity");
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clsag::challenge::ChallengeChain;
    use crate::crypto::key_image::{KeyImage, CommitmentKeyImage, divide_by_eight};
    use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
    use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
    use curve25519_dalek::Scalar;

    /// Find bytes that fail Ed25519 point decompression.
    /// About half of all Y values have no corresponding X on the curve.
    fn find_invalid_compressed_point() -> [u8; 32] {
        for i in 0u16..=65535 {
            let mut bytes = [0u8; 32];
            bytes[0] = (i & 0xFF) as u8;
            bytes[1] = ((i >> 8) & 0xFF) as u8;
            if CompressedEdwardsY(bytes).decompress().is_none() {
                return bytes;
            }
        }
        panic!("could not find invalid compressed point");
    }

    #[test]
    fn test_assemble_signature() {
        let G = ED25519_BASEPOINT_POINT;

        // Create mock challenge chain
        let chain = ChallengeChain {
            c1: Scalar::from(100u64),
            c_l: Scalar::from(200u64),
            decoy_responses: vec![
                (0, Scalar::from(10u64)),
                (2, Scalar::from(30u64)),
            ],
        };

        // Real response at index 1
        let real_response = Scalar::from(20u64);

        // Key images
        let I = G * Scalar::from(50u64);
        let D = G * Scalar::from(60u64);

        let components = SignatureComponents {
            challenge_chain: chain,
            real_response,
            real_index: 1,
            ring_size: 3,
            key_image: KeyImage(I.compress().to_bytes()),
            commitment_key_image: CommitmentKeyImage(D.compress().to_bytes()),
        };

        let sig = assemble_signature(components).unwrap();

        // Check response placement
        assert_eq!(sig.s.len(), 3);
        assert_eq!(sig.s[0], Scalar::from(10u64));
        assert_eq!(sig.s[1], Scalar::from(20u64)); // real response
        assert_eq!(sig.s[2], Scalar::from(30u64));

        // Check c1
        assert_eq!(sig.c1, Scalar::from(100u64));

        // Check I
        assert_eq!(sig.I, I);

        // Check D is divided by 8
        let expected_D = divide_by_eight(&D);
        assert_eq!(sig.D, expected_D);
    }

    #[test]
    fn test_assemble_signature_ring_size_1() {
        let G = ED25519_BASEPOINT_POINT;

        let chain = ChallengeChain {
            c1: Scalar::from(100u64),
            c_l: Scalar::from(100u64),
            decoy_responses: vec![],
        };

        let I = G * Scalar::from(50u64);
        let D = G * Scalar::from(60u64);

        let components = SignatureComponents {
            challenge_chain: chain,
            real_response: Scalar::from(42u64),
            real_index: 0,
            ring_size: 1,
            key_image: KeyImage(I.compress().to_bytes()),
            commitment_key_image: CommitmentKeyImage(D.compress().to_bytes()),
        };

        let sig = assemble_signature(components).unwrap();

        assert_eq!(sig.s.len(), 1);
        assert_eq!(sig.s[0], Scalar::from(42u64));
        assert_eq!(sig.I, I);
    }

    #[test]
    fn test_assemble_signature_real_index_0() {
        let G = ED25519_BASEPOINT_POINT;

        let chain = ChallengeChain {
            c1: Scalar::from(100u64),
            c_l: Scalar::from(200u64),
            decoy_responses: vec![
                (1, Scalar::from(10u64)),
                (2, Scalar::from(20u64)),
            ],
        };

        let I = G * Scalar::from(50u64);
        let D = G * Scalar::from(60u64);

        let components = SignatureComponents {
            challenge_chain: chain,
            real_response: Scalar::from(99u64),
            real_index: 0,
            ring_size: 3,
            key_image: KeyImage(I.compress().to_bytes()),
            commitment_key_image: CommitmentKeyImage(D.compress().to_bytes()),
        };

        let sig = assemble_signature(components).unwrap();

        assert_eq!(sig.s[0], Scalar::from(99u64)); // real
        assert_eq!(sig.s[1], Scalar::from(10u64)); // decoy
        assert_eq!(sig.s[2], Scalar::from(20u64)); // decoy
    }

    #[test]
    fn test_assemble_rejects_empty_ring() {
        let G = ED25519_BASEPOINT_POINT;

        let chain = ChallengeChain {
            c1: Scalar::from(100u64),
            c_l: Scalar::from(100u64),
            decoy_responses: vec![],
        };

        let components = SignatureComponents {
            challenge_chain: chain,
            real_response: Scalar::from(42u64),
            real_index: 0,
            ring_size: 0,
            key_image: KeyImage((G * Scalar::from(1u64)).compress().to_bytes()),
            commitment_key_image: CommitmentKeyImage((G * Scalar::from(2u64)).compress().to_bytes()),
        };

        let result = assemble_signature(components);
        assert_eq!(result, Err(SignatureAssemblyError::EmptyRing));
    }

    #[test]
    fn test_assemble_rejects_invalid_real_index() {
        let G = ED25519_BASEPOINT_POINT;

        let chain = ChallengeChain {
            c1: Scalar::from(100u64),
            c_l: Scalar::from(100u64),
            decoy_responses: vec![],
        };

        let components = SignatureComponents {
            challenge_chain: chain,
            real_response: Scalar::from(42u64),
            real_index: 5,
            ring_size: 3,
            key_image: KeyImage((G * Scalar::from(1u64)).compress().to_bytes()),
            commitment_key_image: CommitmentKeyImage((G * Scalar::from(2u64)).compress().to_bytes()),
        };

        let result = assemble_signature(components);
        assert_eq!(result, Err(SignatureAssemblyError::InvalidRealIndex {
            real_index: 5,
            ring_size: 3,
        }));
    }

    #[test]
    fn test_assemble_rejects_invalid_decoy_index() {
        let G = ED25519_BASEPOINT_POINT;

        let chain = ChallengeChain {
            c1: Scalar::from(100u64),
            c_l: Scalar::from(100u64),
            decoy_responses: vec![
                (10, Scalar::from(10u64)),
            ],
        };

        let components = SignatureComponents {
            challenge_chain: chain,
            real_response: Scalar::from(42u64),
            real_index: 0,
            ring_size: 3,
            key_image: KeyImage((G * Scalar::from(1u64)).compress().to_bytes()),
            commitment_key_image: CommitmentKeyImage((G * Scalar::from(2u64)).compress().to_bytes()),
        };

        let result = assemble_signature(components);
        assert_eq!(result, Err(SignatureAssemblyError::InvalidDecoyIndex {
            decoy_index: 10,
            ring_size: 3,
        }));
    }

    #[test]
    fn test_assemble_rejects_decoy_at_real_index() {
        let G = ED25519_BASEPOINT_POINT;

        let chain = ChallengeChain {
            c1: Scalar::from(100u64),
            c_l: Scalar::from(100u64),
            decoy_responses: vec![
                (1, Scalar::from(10u64)),
            ],
        };

        let components = SignatureComponents {
            challenge_chain: chain,
            real_response: Scalar::from(42u64),
            real_index: 1,
            ring_size: 3,
            key_image: KeyImage((G * Scalar::from(1u64)).compress().to_bytes()),
            commitment_key_image: CommitmentKeyImage((G * Scalar::from(2u64)).compress().to_bytes()),
        };

        let result = assemble_signature(components);
        assert_eq!(result, Err(SignatureAssemblyError::DecoyAtRealIndex { index: 1 }));
    }

    #[test]
    fn test_assemble_rejects_invalid_key_image() {
        let G = ED25519_BASEPOINT_POINT;

        let chain = ChallengeChain {
            c1: Scalar::from(100u64),
            c_l: Scalar::from(100u64),
            decoy_responses: vec![],
        };

        let components = SignatureComponents {
            challenge_chain: chain,
            real_response: Scalar::from(42u64),
            real_index: 0,
            ring_size: 1,
            key_image: KeyImage(find_invalid_compressed_point()),
            commitment_key_image: CommitmentKeyImage((G * Scalar::from(2u64)).compress().to_bytes()),
        };

        let result = assemble_signature(components);
        assert_eq!(result, Err(SignatureAssemblyError::InvalidKeyImage));
    }

    #[test]
    fn test_verify_signature_structure_valid() {
        let G = ED25519_BASEPOINT_POINT;

        let sig = ClsagSignature {
            s: vec![Scalar::from(1u64), Scalar::from(2u64), Scalar::from(3u64)],
            c1: Scalar::from(100u64),
            I: G * Scalar::from(50u64),
            D: G * Scalar::from(60u64),
        };

        assert!(verify_signature_structure(&sig, 3).is_ok());
    }

    #[test]
    fn test_verify_signature_structure_wrong_ring_size() {
        let G = ED25519_BASEPOINT_POINT;

        let sig = ClsagSignature {
            s: vec![Scalar::from(1u64), Scalar::from(2u64)],
            c1: Scalar::from(100u64),
            I: G * Scalar::from(50u64),
            D: G * Scalar::from(60u64),
        };

        assert!(verify_signature_structure(&sig, 3).is_err());
    }

    #[test]
    fn test_verify_signature_structure_zero_c1() {
        let G = ED25519_BASEPOINT_POINT;

        let sig = ClsagSignature {
            s: vec![Scalar::from(1u64), Scalar::from(2u64)],
            c1: Scalar::ZERO,
            I: G * Scalar::from(50u64),
            D: G * Scalar::from(60u64),
        };

        assert!(verify_signature_structure(&sig, 2).is_err());
    }

    #[test]
    fn test_verify_signature_structure_identity_key_image() {
        let G = ED25519_BASEPOINT_POINT;

        let sig = ClsagSignature {
            s: vec![Scalar::from(1u64)],
            c1: Scalar::from(100u64),
            I: EdwardsPoint::default(),
            D: G * Scalar::from(60u64),
        };

        assert!(verify_signature_structure(&sig, 1).is_err());
    }
}
