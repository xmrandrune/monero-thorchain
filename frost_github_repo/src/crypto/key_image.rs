//! Key image computation for threshold CLSAG
//!
//! Key image: I = k_s · Hp(P)
//! Threshold: Iᵢ = λᵢ · sᵢ · Hp(P)
//! Aggregation: I = Σᵢ Iᵢ
//!
//! Commitment key image: D = z · Hp(P)
//! Threshold: Dᵢ = λᵢ · zᵢ · Hp(P)
//! Aggregation: D = Σᵢ Dᵢ
//! Storage: sig.D = D / 8 (divided by cofactor)

#![allow(non_snake_case)]

use std::collections::HashSet;

use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::Scalar;
use curve25519_dalek::traits::IsIdentity;
use zeroize::Zeroize;

use super::hash_to_point::hash_to_point;
use crate::frost::{ParticipantId, lagrange_coefficient_at_zero};
use crate::monero::MoneroPublicKey;

// ---------------------------------------------------------------------------
// Key image (I = k_s · Hp(P))
// ---------------------------------------------------------------------------

/// Compute Hp(P) — hash of public key to curve point
///
/// This is the base point for key image computation.
/// Uses Monero's hash_to_ec: keccak256(P_compressed) → Elligator → ×8
pub fn compute_hp(pubkey: &MoneroPublicKey) -> EdwardsPoint {
    hash_to_point(pubkey.0)
}

/// Compute partial key image for a single participant
///
/// Each participant computes: Iᵢ = λᵢ · sᵢ · Hp(P)
///
/// # Panics
/// If participant_id is not in all_participant_ids, or if duplicate/zero IDs exist.
pub fn compute_partial_key_image(
    secret_share: &Scalar,
    participant_id: ParticipantId,
    all_participant_ids: &[ParticipantId],
    pubkey: &MoneroPublicKey,
) -> EdwardsPoint {
    let hp = compute_hp(pubkey);

    let lambda = lagrange_coefficient_at_zero(participant_id, all_participant_ids)
        .expect("invalid participant configuration");

    // Iᵢ = λᵢ · sᵢ · Hp(P)
    let mut weighted_share = lambda * secret_share;
    let result = hp * weighted_share;
    weighted_share.zeroize();
    result
}

/// A partial key image with its source participant
#[derive(Clone, Debug)]
pub struct PartialKeyImage {
    pub participant_id: ParticipantId,
    pub partial_image: EdwardsPoint,
}

impl PartialKeyImage {
    pub fn new(participant_id: ParticipantId, partial_image: EdwardsPoint) -> Self {
        Self {
            participant_id,
            partial_image,
        }
    }
}

/// Full key image (aggregated from partials)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyImage(pub [u8; 32]);

impl KeyImage {
    /// Create from compressed point bytes
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Get the raw bytes
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Convert to hex string for display
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    /// Decompress to EdwardsPoint
    pub fn to_point(&self) -> Option<EdwardsPoint> {
        CompressedEdwardsY(self.0).decompress()
    }
}

/// Aggregate partial key images into the full key image
///
/// I = Σᵢ Iᵢ = Σᵢ (λᵢ · sᵢ · Hp(P)) = k_s · Hp(P)
///
/// # Panics
/// If partials is empty.
pub fn aggregate_key_images(partials: &[PartialKeyImage]) -> KeyImage {
    assert!(!partials.is_empty(), "need at least one partial key image");

    let mut sum = partials[0].partial_image;
    for partial in &partials[1..] {
        sum += partial.partial_image;
    }

    KeyImage(sum.compress().to_bytes())
}

/// Compute key image directly from full secret (for testing/single-party)
pub fn compute_key_image_single(
    secret_key: &Scalar,
    pubkey: &MoneroPublicKey,
) -> KeyImage {
    let hp = compute_hp(pubkey);
    let key_image_point = hp * secret_key;
    KeyImage(key_image_point.compress().to_bytes())
}

// ---------------------------------------------------------------------------
// Commitment key image (D = z · Hp(P))
// ---------------------------------------------------------------------------

/// Error during commitment key image aggregation
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommitmentKeyImageError {
    /// No partials provided
    Empty,
    /// Duplicate participant ID
    DuplicateParticipant(ParticipantId),
    /// Aggregated result is the identity point
    IdentityResult,
}

/// A partial commitment key image with its source participant
#[derive(Clone, Debug)]
pub struct PartialCommitmentKeyImage {
    pub participant_id: ParticipantId,
    pub partial_image: EdwardsPoint,
}

impl PartialCommitmentKeyImage {
    pub fn new(participant_id: ParticipantId, partial_image: EdwardsPoint) -> Self {
        Self {
            participant_id,
            partial_image,
        }
    }
}

/// Full commitment key image (aggregated from partials)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommitmentKeyImage(pub [u8; 32]);

impl CommitmentKeyImage {
    /// Create from compressed point bytes
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Get the raw bytes
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Convert to hex string for display
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    /// Decompress to EdwardsPoint
    pub fn to_point(&self) -> Option<EdwardsPoint> {
        CompressedEdwardsY(self.0).decompress()
    }
}

/// Compute partial commitment key image for a single participant
///
/// Each participant computes: Dᵢ = λᵢ · zᵢ · Hp(P)
///
/// # Arguments
/// * `commitment_share` - zᵢ (participant's share of the commitment blinding factor)
/// * `participant_id` - This participant's ID
/// * `all_participant_ids` - All active participant IDs (for Lagrange interpolation)
/// * `pubkey` - The group public key P (NOT the commitment — Hp is always over P)
///
/// # Panics
/// If participant_id is not in all_participant_ids, or if duplicate/zero IDs exist.
pub fn compute_partial_commitment_key_image(
    commitment_share: &Scalar,
    participant_id: ParticipantId,
    all_participant_ids: &[ParticipantId],
    pubkey: &MoneroPublicKey,
) -> EdwardsPoint {
    let hp = compute_hp(pubkey);

    let lambda = lagrange_coefficient_at_zero(participant_id, all_participant_ids)
        .expect("invalid participant configuration");

    // Dᵢ = λᵢ · zᵢ · Hp(P)
    let mut weighted_share = lambda * commitment_share;
    let result = hp * weighted_share;
    weighted_share.zeroize();
    result
}

/// Aggregate partial commitment key images into the full commitment key image
///
/// D = Σᵢ Dᵢ = Σᵢ (λᵢ · zᵢ · Hp(P)) = z · Hp(P)
///
/// Validates: no duplicates, result is not identity.
pub fn aggregate_commitment_key_images(
    partials: &[PartialCommitmentKeyImage],
) -> Result<CommitmentKeyImage, CommitmentKeyImageError> {
    if partials.is_empty() {
        return Err(CommitmentKeyImageError::Empty);
    }

    // Check for duplicate participant IDs
    let mut seen = HashSet::with_capacity(partials.len());
    for p in partials {
        if !seen.insert(p.participant_id) {
            return Err(CommitmentKeyImageError::DuplicateParticipant(p.participant_id));
        }
    }

    let mut sum = partials[0].partial_image;
    for partial in &partials[1..] {
        sum += partial.partial_image;
    }

    if sum.is_identity() {
        return Err(CommitmentKeyImageError::IdentityResult);
    }

    Ok(CommitmentKeyImage(sum.compress().to_bytes()))
}

/// Compute commitment key image directly from full secret (for testing/single-party)
///
/// D = z · Hp(P)
pub fn compute_commitment_key_image_single(
    commitment_key: &Scalar,
    pubkey: &MoneroPublicKey,
) -> CommitmentKeyImage {
    let hp = compute_hp(pubkey);
    let point = hp * commitment_key;
    CommitmentKeyImage(point.compress().to_bytes())
}

/// Divide a point by 8 (cofactor)
///
/// Monero stores the commitment key image as D/8 in the signature:
///   sig.D = D * INV_EIGHT
///
/// This function computes that division using the modular inverse of 8.
pub fn divide_by_eight(point: &EdwardsPoint) -> EdwardsPoint {
    let inv_eight = Scalar::from(8u64).invert();
    point * inv_eight
}

#[cfg(test)]
mod tests {
    use super::*;
    use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
    use curve25519_dalek::traits::IsIdentity;

    fn make_test_pubkey(scalar: u64) -> MoneroPublicKey {
        let point = ED25519_BASEPOINT_POINT * Scalar::from(scalar);
        MoneroPublicKey(point.compress().to_bytes())
    }

    /// Simulate Shamir secret sharing for testing
    fn shamir_shares(secret: Scalar, threshold: usize, n: usize) -> Vec<(ParticipantId, Scalar)> {
        let mut coeffs = vec![secret];
        for i in 1..threshold {
            coeffs.push(Scalar::from((i * 7919) as u64));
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

    // --- Key image (I) tests ---

    #[test]
    fn test_compute_hp_deterministic() {
        let pubkey = make_test_pubkey(12345);
        let hp1 = compute_hp(&pubkey);
        let hp2 = compute_hp(&pubkey);
        assert_eq!(hp1, hp2);
    }

    #[test]
    fn test_compute_hp_different_for_different_keys() {
        let pk1 = make_test_pubkey(111);
        let pk2 = make_test_pubkey(222);
        assert_ne!(compute_hp(&pk1), compute_hp(&pk2));
    }

    #[test]
    fn test_compute_hp_not_identity() {
        let pubkey = make_test_pubkey(42);
        assert!(!compute_hp(&pubkey).is_identity());
    }

    #[test]
    fn test_partial_key_image_not_identity() {
        let secret_share = Scalar::from(42u64);
        let all_ids = vec![ParticipantId(1), ParticipantId(2)];
        let pubkey = make_test_pubkey(99999);

        let partial = compute_partial_key_image(
            &secret_share,
            ParticipantId(1),
            &all_ids,
            &pubkey,
        );

        assert!(!partial.is_identity());
    }

    #[test]
    fn test_partial_key_images_aggregate_correctly() {
        let secret = Scalar::from(123456789u64);
        let shares = shamir_shares(secret, 2, 3);

        let pubkey_point = ED25519_BASEPOINT_POINT * secret;
        let pubkey = MoneroPublicKey(pubkey_point.compress().to_bytes());

        let hp = compute_hp(&pubkey);
        let expected_key_image = hp * secret;

        let active_ids = vec![ParticipantId(1), ParticipantId(2)];

        let partial_1 = compute_partial_key_image(
            &shares[0].1, ParticipantId(1), &active_ids, &pubkey,
        );
        let partial_2 = compute_partial_key_image(
            &shares[1].1, ParticipantId(2), &active_ids, &pubkey,
        );

        let aggregated = partial_1 + partial_2;

        assert_eq!(aggregated, expected_key_image,
            "Aggregated partials should equal secret * Hp(P)");
    }

    #[test]
    fn test_partial_key_images_different_subsets() {
        let secret = Scalar::from(987654321u64);
        let shares = shamir_shares(secret, 2, 3);

        let pubkey_point = ED25519_BASEPOINT_POINT * secret;
        let pubkey = MoneroPublicKey(pubkey_point.compress().to_bytes());

        let hp = compute_hp(&pubkey);
        let expected = hp * secret;

        let ids_12 = vec![ParticipantId(1), ParticipantId(2)];
        let sum_12 = compute_partial_key_image(&shares[0].1, ParticipantId(1), &ids_12, &pubkey)
                   + compute_partial_key_image(&shares[1].1, ParticipantId(2), &ids_12, &pubkey);

        let ids_13 = vec![ParticipantId(1), ParticipantId(3)];
        let sum_13 = compute_partial_key_image(&shares[0].1, ParticipantId(1), &ids_13, &pubkey)
                   + compute_partial_key_image(&shares[2].1, ParticipantId(3), &ids_13, &pubkey);

        let ids_23 = vec![ParticipantId(2), ParticipantId(3)];
        let sum_23 = compute_partial_key_image(&shares[1].1, ParticipantId(2), &ids_23, &pubkey)
                   + compute_partial_key_image(&shares[2].1, ParticipantId(3), &ids_23, &pubkey);

        assert_eq!(sum_12, expected, "Subset (1,2) mismatch");
        assert_eq!(sum_13, expected, "Subset (1,3) mismatch");
        assert_eq!(sum_23, expected, "Subset (2,3) mismatch");
    }

    #[test]
    fn test_aggregate_2_of_3() {
        let secret_key = Scalar::from(123456789u64);
        let pubkey_point = ED25519_BASEPOINT_POINT * secret_key;
        let pubkey = MoneroPublicKey(pubkey_point.compress().to_bytes());

        let shares = shamir_shares(secret_key, 2, 3);

        let active_ids = vec![ParticipantId(1), ParticipantId(2)];

        let partials = vec![
            PartialKeyImage::new(
                ParticipantId(1),
                compute_partial_key_image(&shares[0].1, ParticipantId(1), &active_ids, &pubkey),
            ),
            PartialKeyImage::new(
                ParticipantId(2),
                compute_partial_key_image(&shares[1].1, ParticipantId(2), &active_ids, &pubkey),
            ),
        ];

        let aggregated = aggregate_key_images(&partials);
        let expected = compute_key_image_single(&secret_key, &pubkey);

        assert_eq!(aggregated, expected,
            "Aggregated key image doesn't match single-party computation");
    }

    #[test]
    fn test_aggregate_different_subsets() {
        let secret_key = Scalar::from(987654321u64);
        let pubkey_point = ED25519_BASEPOINT_POINT * secret_key;
        let pubkey = MoneroPublicKey(pubkey_point.compress().to_bytes());

        let shares = shamir_shares(secret_key, 2, 3);
        let expected = compute_key_image_single(&secret_key, &pubkey);

        let combinations: Vec<Vec<usize>> = vec![
            vec![0, 1],
            vec![0, 2],
            vec![1, 2],
        ];

        for combo in combinations {
            let active_ids: Vec<ParticipantId> = combo.iter()
                .map(|&i| shares[i].0)
                .collect();

            let partials: Vec<PartialKeyImage> = combo.iter()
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
        }
    }

    #[test]
    fn test_key_image_hex() {
        let ki = KeyImage([0xAB; 32]);
        let hex_str = ki.to_hex();
        assert_eq!(hex_str.len(), 64);
        assert!(hex_str.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn test_key_image_from_bytes_roundtrip() {
        let bytes = [0x42; 32];
        let ki = KeyImage::from_bytes(bytes);
        assert_eq!(*ki.as_bytes(), bytes);
    }

    // --- Commitment key image (D) tests ---

    #[test]
    fn test_partial_commitment_key_image_not_identity() {
        let commitment_share = Scalar::from(77u64);
        let all_ids = vec![ParticipantId(1), ParticipantId(2)];
        let pubkey = make_test_pubkey(99999);

        let partial = compute_partial_commitment_key_image(
            &commitment_share,
            ParticipantId(1),
            &all_ids,
            &pubkey,
        );

        assert!(!partial.is_identity());
    }

    #[test]
    fn test_partial_commitment_key_images_aggregate_correctly() {
        // z is the commitment blinding factor, separate from k_s
        let k_s = Scalar::from(123456789u64);
        let z = Scalar::from(987654321u64);

        let pubkey_point = ED25519_BASEPOINT_POINT * k_s;
        let pubkey = MoneroPublicKey(pubkey_point.compress().to_bytes());

        let hp = compute_hp(&pubkey);
        let expected_D = hp * z;

        // Shamir-share z (not k_s)
        let z_shares = shamir_shares(z, 2, 3);

        let active_ids = vec![ParticipantId(1), ParticipantId(2)];

        let partial_1 = compute_partial_commitment_key_image(
            &z_shares[0].1, ParticipantId(1), &active_ids, &pubkey,
        );
        let partial_2 = compute_partial_commitment_key_image(
            &z_shares[1].1, ParticipantId(2), &active_ids, &pubkey,
        );

        let aggregated = partial_1 + partial_2;

        assert_eq!(aggregated, expected_D,
            "Aggregated commitment partials should equal z * Hp(P)");
    }

    #[test]
    fn test_partial_commitment_key_images_different_subsets() {
        let k_s = Scalar::from(111111111u64);
        let z = Scalar::from(222222222u64);

        let pubkey_point = ED25519_BASEPOINT_POINT * k_s;
        let pubkey = MoneroPublicKey(pubkey_point.compress().to_bytes());

        let hp = compute_hp(&pubkey);
        let expected_D = hp * z;

        let z_shares = shamir_shares(z, 2, 3);

        let ids_12 = vec![ParticipantId(1), ParticipantId(2)];
        let sum_12 = compute_partial_commitment_key_image(
                &z_shares[0].1, ParticipantId(1), &ids_12, &pubkey)
            + compute_partial_commitment_key_image(
                &z_shares[1].1, ParticipantId(2), &ids_12, &pubkey);

        let ids_13 = vec![ParticipantId(1), ParticipantId(3)];
        let sum_13 = compute_partial_commitment_key_image(
                &z_shares[0].1, ParticipantId(1), &ids_13, &pubkey)
            + compute_partial_commitment_key_image(
                &z_shares[2].1, ParticipantId(3), &ids_13, &pubkey);

        let ids_23 = vec![ParticipantId(2), ParticipantId(3)];
        let sum_23 = compute_partial_commitment_key_image(
                &z_shares[1].1, ParticipantId(2), &ids_23, &pubkey)
            + compute_partial_commitment_key_image(
                &z_shares[2].1, ParticipantId(3), &ids_23, &pubkey);

        assert_eq!(sum_12, expected_D, "Subset (1,2) mismatch");
        assert_eq!(sum_13, expected_D, "Subset (1,3) mismatch");
        assert_eq!(sum_23, expected_D, "Subset (2,3) mismatch");
    }

    #[test]
    fn test_commitment_key_image_matches_single_party() {
        let k_s = Scalar::from(123456789u64);
        let z = Scalar::from(555555555u64);

        let pubkey_point = ED25519_BASEPOINT_POINT * k_s;
        let pubkey = MoneroPublicKey(pubkey_point.compress().to_bytes());

        let z_shares = shamir_shares(z, 2, 3);

        let active_ids = vec![ParticipantId(1), ParticipantId(2)];

        let partials = vec![
            PartialCommitmentKeyImage::new(
                ParticipantId(1),
                compute_partial_commitment_key_image(
                    &z_shares[0].1, ParticipantId(1), &active_ids, &pubkey,
                ),
            ),
            PartialCommitmentKeyImage::new(
                ParticipantId(2),
                compute_partial_commitment_key_image(
                    &z_shares[1].1, ParticipantId(2), &active_ids, &pubkey,
                ),
            ),
        ];

        let aggregated = aggregate_commitment_key_images(&partials).unwrap();
        let expected = compute_commitment_key_image_single(&z, &pubkey);

        assert_eq!(aggregated, expected,
            "Aggregated commitment key image doesn't match single-party computation");
    }

    #[test]
    fn test_aggregate_commitment_rejects_empty() {
        let result = aggregate_commitment_key_images(&[]);
        assert_eq!(result, Err(CommitmentKeyImageError::Empty));
    }

    #[test]
    fn test_aggregate_commitment_rejects_duplicates() {
        let G = ED25519_BASEPOINT_POINT;
        let point = G * Scalar::from(42u64);

        let partials = vec![
            PartialCommitmentKeyImage::new(ParticipantId(1), point),
            PartialCommitmentKeyImage::new(ParticipantId(1), point),
        ];

        let result = aggregate_commitment_key_images(&partials);
        assert_eq!(
            result,
            Err(CommitmentKeyImageError::DuplicateParticipant(ParticipantId(1)))
        );
    }

    #[test]
    fn test_commitment_key_image_differs_from_key_image() {
        // D and I use the same Hp(P) but different secrets (z vs k_s)
        let k_s = Scalar::from(111u64);
        let z = Scalar::from(222u64);

        let pubkey_point = ED25519_BASEPOINT_POINT * k_s;
        let pubkey = MoneroPublicKey(pubkey_point.compress().to_bytes());

        let I = compute_key_image_single(&k_s, &pubkey);
        let D = compute_commitment_key_image_single(&z, &pubkey);

        assert_ne!(I.as_bytes(), D.as_bytes(),
            "Key image and commitment key image should differ when secrets differ");
    }

    #[test]
    fn test_divide_by_eight_roundtrip() {
        let G = ED25519_BASEPOINT_POINT;
        let D = G * Scalar::from(42u64);
        let D_8 = divide_by_eight(&D);
        let D_back = D_8.mul_by_cofactor();
        assert_eq!(D_back, D,
            "D/8 * 8 should equal D");
    }

    #[test]
    fn test_divide_by_eight_matches_scalar_inverse() {
        // Monero computes: sig.D = D * INV_EIGHT
        // where INV_EIGHT is the modular inverse of scalar 8
        let G = ED25519_BASEPOINT_POINT;
        let D = G * Scalar::from(999u64);

        let inv_eight = Scalar::from(8u64).invert();
        let monero_way = D * inv_eight;
        let our_way = divide_by_eight(&D);

        assert_eq!(our_way, monero_way,
            "divide_by_eight should match Monero's D * INV_EIGHT");
    }

    #[test]
    fn test_key_image_to_point_roundtrip() {
        let k_s = Scalar::from(42u64);
        let pubkey_point = ED25519_BASEPOINT_POINT * k_s;
        let pubkey = MoneroPublicKey(pubkey_point.compress().to_bytes());

        let ki = compute_key_image_single(&k_s, &pubkey);
        let point = ki.to_point().expect("should decompress");

        // Re-compress and check
        assert_eq!(point.compress().to_bytes(), *ki.as_bytes());
    }

    #[test]
    fn test_commitment_key_image_to_point_roundtrip() {
        let z = Scalar::from(77u64);
        let k_s = Scalar::from(42u64);
        let pubkey_point = ED25519_BASEPOINT_POINT * k_s;
        let pubkey = MoneroPublicKey(pubkey_point.compress().to_bytes());

        let cki = compute_commitment_key_image_single(&z, &pubkey);
        let point = cki.to_point().expect("should decompress");

        assert_eq!(point.compress().to_bytes(), *cki.as_bytes());
    }
}
