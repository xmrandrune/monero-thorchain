//! FROST DKG wrapper for Monero threshold keys
//!
//! Bridges frost-ed25519 DKG to our crate's types.
//!
//! # Usage
//!
//! ```ignore
//! // Round 1: Each participant generates commitment
//! let (state1, package1) = dkg_round1(my_id, threshold, total, &mut rng)?;
//!
//! // Exchange round1 packages...
//!
//! // Round 2: Each participant processes round 1 packages
//! let (state2, packages2) = dkg_round2(state1, &received_round1)?;
//!
//! // Exchange round2 packages (per-recipient)...
//!
//! // Round 3: Each participant finalizes
//! let result = dkg_finalize(state2, &received_round1, &received_round2)?;
//! ```

use std::collections::BTreeMap;

use curve25519_dalek::edwards::CompressedEdwardsY;
use frost_ed25519::{
    keys::dkg::{self, round1, round2},
    Identifier,
};
use rand_core::{CryptoRng, RngCore};

use crate::frost::ParticipantId;
use crate::monero::keys::frost_to_monero_pubkey;
use crate::monero::MoneroPublicKey;

// ============================================================================
// ERROR TYPE
// ============================================================================

/// Error type for DKG operations
#[derive(Debug)]
pub enum DkgError {
    /// Invalid participant ID (must be 1..=65535)
    InvalidParticipantId,
    /// FROST library error
    Frost(frost_ed25519::Error),
    /// Missing package from participant
    MissingPackage(ParticipantId),
    /// Threshold parameters invalid
    InvalidThreshold,
    /// Serialization/deserialization failed
    Serialization(String),
}

impl From<frost_ed25519::Error> for DkgError {
    fn from(e: frost_ed25519::Error) -> Self {
        DkgError::Frost(e)
    }
}

impl std::fmt::Display for DkgError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DkgError::InvalidParticipantId => write!(f, "Invalid participant ID"),
            DkgError::Frost(e) => write!(f, "FROST error: {}", e),
            DkgError::MissingPackage(id) => write!(f, "Missing package from participant {}", id.0),
            DkgError::InvalidThreshold => write!(f, "Invalid threshold parameters"),
            DkgError::Serialization(msg) => write!(f, "Serialization error: {}", msg),
        }
    }
}

impl std::error::Error for DkgError {}

// ============================================================================
// HELPERS
// ============================================================================

/// Convert our ParticipantId to frost's Identifier
fn to_frost_id(id: ParticipantId) -> Result<Identifier, DkgError> {
    Identifier::try_from(id.0).map_err(|_| DkgError::InvalidParticipantId)
}

/// Look up ParticipantId from a frost Identifier using the round1 packages as mapping
fn lookup_participant_id(
    frost_id: &Identifier,
    round1_packages: &[Round1Package],
) -> Option<ParticipantId> {
    round1_packages
        .iter()
        .find(|p| to_frost_id(p.participant_id).ok().as_ref() == Some(frost_id))
        .map(|p| p.participant_id)
}

// ============================================================================
// ROUND 1
// ============================================================================

/// State kept secret between round 1 and round 2
pub struct Round1State {
    secret: round1::SecretPackage,
    participant_id: ParticipantId,
}

/// Public package to send to other participants after round 1
#[derive(Clone)]
pub struct Round1Package {
    pub participant_id: ParticipantId,
    inner: round1::Package,
}

impl Round1Package {
    /// Serialize for network transmission
    pub fn serialize(&self) -> Result<Vec<u8>, DkgError> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.participant_id.0.to_le_bytes());
        let pkg_bytes = self.inner.serialize()?;
        out.extend_from_slice(&pkg_bytes);
        Ok(out)
    }

    /// Deserialize from network
    pub fn deserialize(bytes: &[u8]) -> Result<Self, DkgError> {
        if bytes.len() < 2 {
            return Err(DkgError::Serialization("Round1Package too short".into()));
        }
        let id = u16::from_le_bytes([bytes[0], bytes[1]]);
        let inner = round1::Package::deserialize(&bytes[2..])?;
        Ok(Self {
            participant_id: ParticipantId(id),
            inner,
        })
    }
}

/// DKG Round 1: Generate commitment
///
/// Each participant calls this once at the start of DKG.
///
/// # Arguments
/// * `participant_id` - This participant's ID (1-indexed, must be unique)
/// * `threshold` - Minimum signers required (t in t-of-n)
/// * `num_participants` - Total participants (n in t-of-n)
/// * `rng` - Cryptographic random number generator
///
/// # Returns
/// * `Round1State` - Secret state for round 2 (DO NOT SHARE)
/// * `Round1Package` - Public package to broadcast to all other participants
pub fn dkg_round1<R: RngCore + CryptoRng>(
    participant_id: ParticipantId,
    threshold: u16,
    num_participants: u16,
    rng: &mut R,
) -> Result<(Round1State, Round1Package), DkgError> {
    if threshold == 0 || threshold > num_participants {
        return Err(DkgError::InvalidThreshold);
    }

    let frost_id = to_frost_id(participant_id)?;

    // part1 takes rng by value; &mut R implements RngCore+CryptoRng when R does
    let (secret, package) = dkg::part1(frost_id, num_participants, threshold, rng)?;

    Ok((
        Round1State {
            secret,
            participant_id,
        },
        Round1Package {
            participant_id,
            inner: package,
        },
    ))
}

// ============================================================================
// ROUND 2
// ============================================================================

/// State kept secret between round 2 and round 3
pub struct Round2State {
    secret: round2::SecretPackage,
    participant_id: ParticipantId,
}

/// Package to send to a SPECIFIC participant after round 2
#[derive(Clone)]
pub struct Round2Package {
    pub from_participant: ParticipantId,
    pub to_participant: ParticipantId,
    inner: round2::Package,
}

impl Round2Package {
    /// Serialize for network transmission
    pub fn serialize(&self) -> Result<Vec<u8>, DkgError> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.from_participant.0.to_le_bytes());
        out.extend_from_slice(&self.to_participant.0.to_le_bytes());
        let pkg_bytes = self.inner.serialize()?;
        out.extend_from_slice(&pkg_bytes);
        Ok(out)
    }

    /// Deserialize from network
    pub fn deserialize(bytes: &[u8]) -> Result<Self, DkgError> {
        if bytes.len() < 4 {
            return Err(DkgError::Serialization("Round2Package too short".into()));
        }
        let from_id = u16::from_le_bytes([bytes[0], bytes[1]]);
        let to_id = u16::from_le_bytes([bytes[2], bytes[3]]);
        let inner = round2::Package::deserialize(&bytes[4..])?;
        Ok(Self {
            from_participant: ParticipantId(from_id),
            to_participant: ParticipantId(to_id),
            inner,
        })
    }
}

/// DKG Round 2: Process round 1 packages
///
/// Each participant calls this after receiving all round 1 packages.
///
/// # Arguments
/// * `state` - Secret state from round 1
/// * `round1_packages` - Round 1 packages from ALL participants (including self)
///
/// # Returns
/// * `Round2State` - Secret state for round 3
/// * `Vec<Round2Package>` - Packages to send to each other participant
pub fn dkg_round2(
    state: Round1State,
    round1_packages: &[Round1Package],
) -> Result<(Round2State, Vec<Round2Package>), DkgError> {
    let my_id = state.participant_id;

    // frost's part2 expects packages from OTHER participants only
    let mut packages_map: BTreeMap<Identifier, round1::Package> = BTreeMap::new();
    for pkg in round1_packages {
        if pkg.participant_id == my_id {
            continue;
        }
        let frost_id = to_frost_id(pkg.participant_id)?;
        packages_map.insert(frost_id, pkg.inner.clone());
    }

    // Destructure before moving secret (ParticipantId is Copy)
    let secret = state.secret;

    let (round2_secret, round2_packages_map) = dkg::part2(secret, &packages_map)?;

    // Convert frost's BTreeMap output to our Vec<Round2Package>
    let round2_packages: Vec<Round2Package> = round2_packages_map
        .into_iter()
        .map(|(recipient_frost_id, inner)| {
            let to_participant = lookup_participant_id(&recipient_frost_id, round1_packages)
                .expect("Recipient must be in round1 packages");

            Round2Package {
                from_participant: my_id,
                to_participant,
                inner,
            }
        })
        .collect();

    Ok((
        Round2State {
            secret: round2_secret,
            participant_id: my_id,
        },
        round2_packages,
    ))
}

// ============================================================================
// ROUND 3 (FINALIZE)
// ============================================================================

/// Result of successful DKG
pub struct DkgResult {
    /// This participant's secret share (KEEP SECRET)
    pub secret_share: [u8; 32],

    /// This participant's ID
    pub participant_id: ParticipantId,

    /// Group public key (same for all participants)
    pub group_public_key: MoneroPublicKey,

    /// All participants' public shares (for verification)
    pub public_shares: Vec<(ParticipantId, [u8; 32])>,

    /// Threshold (t in t-of-n)
    pub threshold: u16,
}

/// DKG Round 3: Finalize and compute key shares
///
/// Each participant calls this after receiving all round 2 packages.
///
/// # Arguments
/// * `state` - Secret state from round 2
/// * `round1_packages` - Round 1 packages from ALL participants (including self)
/// * `round2_packages` - Round 2 packages addressed TO this participant
///
/// # Returns
/// * `DkgResult` - The participant's secret share and group public key
pub fn dkg_finalize(
    state: Round2State,
    round1_packages: &[Round1Package],
    round2_packages: &[Round2Package],
) -> Result<DkgResult, DkgError> {
    let my_id = state.participant_id;

    // frost's part3 expects round1 packages from OTHER participants only
    let mut r1_map: BTreeMap<Identifier, round1::Package> = BTreeMap::new();
    for pkg in round1_packages {
        if pkg.participant_id == my_id {
            continue;
        }
        let frost_id = to_frost_id(pkg.participant_id)?;
        r1_map.insert(frost_id, pkg.inner.clone());
    }

    // frost's part3 expects round2 packages FROM other participants TO us
    let mut r2_map: BTreeMap<Identifier, round2::Package> = BTreeMap::new();
    for pkg in round2_packages {
        if pkg.to_participant != my_id {
            continue;
        }
        let from_frost_id = to_frost_id(pkg.from_participant)?;
        r2_map.insert(from_frost_id, pkg.inner.clone());
    }

    let (key_package, pubkey_package) = dkg::part3(&state.secret, &r1_map, &r2_map)?;

    // Extract secret share: SigningShare::serialize() -> Vec<u8> (infallible)
    let share_bytes_vec = key_package.signing_share().serialize();
    let secret_share: [u8; 32] = share_bytes_vec
        .as_slice()
        .try_into()
        .expect("Ed25519 signing share is 32 bytes");

    // Convert group public key: VerifyingKey -> bytes -> EdwardsPoint -> MoneroPublicKey
    let vk_bytes = pubkey_package
        .verifying_key()
        .serialize()
        .map_err(DkgError::Frost)?;
    let vk_array: [u8; 32] = vk_bytes
        .as_slice()
        .try_into()
        .expect("Ed25519 verifying key is 32 bytes");
    let vk_point = CompressedEdwardsY(vk_array)
        .decompress()
        .ok_or_else(|| DkgError::Serialization("Invalid group public key point".into()))?;
    let group_public_key = frost_to_monero_pubkey(&vk_point);

    // Extract public shares: VerifyingShare::serialize() -> Result<Vec<u8>, Error>
    let mut public_shares = Vec::new();
    for (frost_id, share) in pubkey_package.verifying_shares() {
        // Map frost Identifier back to our ParticipantId
        // The group verifying_shares includes ALL participants (including self)
        let pid = lookup_participant_id(frost_id, round1_packages)
            .ok_or(DkgError::Serialization(
                "Unknown participant in verifying shares".into(),
            ))?;

        let share_vec = share.serialize().map_err(DkgError::Frost)?;
        let share_bytes: [u8; 32] = share_vec
            .as_slice()
            .try_into()
            .expect("Ed25519 verifying share is 32 bytes");

        public_shares.push((pid, share_bytes));
    }

    Ok(DkgResult {
        secret_share,
        participant_id: my_id,
        group_public_key,
        public_shares,
        threshold: *key_package.min_signers(),
    })
}

// ============================================================================
// TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    #[test]
    fn test_dkg_2_of_3() {
        let threshold = 2u16;
        let n = 3u16;

        let id1 = ParticipantId(1);
        let id2 = ParticipantId(2);
        let id3 = ParticipantId(3);

        // Round 1: each participant generates commitment
        let (state1, pkg1) = dkg_round1(id1, threshold, n, &mut OsRng).unwrap();
        let (state2, pkg2) = dkg_round1(id2, threshold, n, &mut OsRng).unwrap();
        let (state3, pkg3) = dkg_round1(id3, threshold, n, &mut OsRng).unwrap();

        let all_r1 = vec![pkg1.clone(), pkg2.clone(), pkg3.clone()];

        // Round 2: each participant processes round 1 packages
        let (state1_r2, pkgs1) = dkg_round2(state1, &all_r1).unwrap();
        let (state2_r2, pkgs2) = dkg_round2(state2, &all_r1).unwrap();
        let (state3_r2, pkgs3) = dkg_round2(state3, &all_r1).unwrap();

        // Collect all round 2 packages
        let all_r2: Vec<Round2Package> = pkgs1
            .into_iter()
            .chain(pkgs2)
            .chain(pkgs3)
            .collect();

        // Round 3: finalize
        let result1 = dkg_finalize(state1_r2, &all_r1, &all_r2).unwrap();
        let result2 = dkg_finalize(state2_r2, &all_r1, &all_r2).unwrap();
        let result3 = dkg_finalize(state3_r2, &all_r1, &all_r2).unwrap();

        // All participants have the same group public key
        assert_eq!(result1.group_public_key, result2.group_public_key);
        assert_eq!(result2.group_public_key, result3.group_public_key);

        // Each participant has a different secret share
        assert_ne!(result1.secret_share, result2.secret_share);
        assert_ne!(result2.secret_share, result3.secret_share);
        assert_ne!(result1.secret_share, result3.secret_share);

        // Threshold is correct
        assert_eq!(result1.threshold, 2);
        assert_eq!(result2.threshold, 2);

        // Each participant has 3 public shares
        assert_eq!(result1.public_shares.len(), 3);
        assert_eq!(result2.public_shares.len(), 3);
        assert_eq!(result3.public_shares.len(), 3);

        // Public shares are identical across participants
        let mut shares1: Vec<_> = result1.public_shares.clone();
        shares1.sort_by_key(|(id, _)| id.0);
        let mut shares2: Vec<_> = result2.public_shares.clone();
        shares2.sort_by_key(|(id, _)| id.0);
        let mut shares3: Vec<_> = result3.public_shares.clone();
        shares3.sort_by_key(|(id, _)| id.0);
        assert_eq!(shares1, shares2);
        assert_eq!(shares2, shares3);
    }

    #[test]
    fn test_dkg_3_of_5() {
        let threshold = 3u16;
        let n = 5u16;

        let ids: Vec<ParticipantId> = (1..=5).map(ParticipantId).collect();

        // Round 1
        let mut states_r1 = Vec::new();
        let mut all_r1 = Vec::new();
        for &id in &ids {
            let (state, pkg) = dkg_round1(id, threshold, n, &mut OsRng).unwrap();
            states_r1.push(state);
            all_r1.push(pkg);
        }

        // Round 2
        let mut states_r2 = Vec::new();
        let mut all_r2 = Vec::new();
        for state in states_r1 {
            let (state2, pkgs) = dkg_round2(state, &all_r1).unwrap();
            states_r2.push(state2);
            all_r2.extend(pkgs);
        }

        // Round 3
        let mut results = Vec::new();
        for state in states_r2 {
            let result = dkg_finalize(state, &all_r1, &all_r2).unwrap();
            results.push(result);
        }

        // All have same group key
        for i in 1..5 {
            assert_eq!(results[0].group_public_key, results[i].group_public_key);
        }

        // All have threshold 3
        for r in &results {
            assert_eq!(r.threshold, 3);
        }

        // All have 5 public shares
        for r in &results {
            assert_eq!(r.public_shares.len(), 5);
        }

        // All secret shares are distinct
        for i in 0..5 {
            for j in (i + 1)..5 {
                assert_ne!(results[i].secret_share, results[j].secret_share);
            }
        }
    }

    #[test]
    fn test_round1_package_serialization() {
        let id = ParticipantId(42);
        let (_, pkg) = dkg_round1(id, 2, 3, &mut OsRng).unwrap();

        let serialized = pkg.serialize().unwrap();
        assert!(serialized.len() > 2);

        let deserialized = Round1Package::deserialize(&serialized).unwrap();
        assert_eq!(pkg.participant_id, deserialized.participant_id);

        // Re-serialize should produce identical bytes
        let reserialized = deserialized.serialize().unwrap();
        assert_eq!(serialized, reserialized);
    }

    #[test]
    fn test_round2_package_serialization() {
        let threshold = 2u16;
        let n = 3u16;

        let (state1, pkg1) = dkg_round1(ParticipantId(1), threshold, n, &mut OsRng).unwrap();
        let (_, pkg2) = dkg_round1(ParticipantId(2), threshold, n, &mut OsRng).unwrap();
        let (_, pkg3) = dkg_round1(ParticipantId(3), threshold, n, &mut OsRng).unwrap();

        let all_r1 = vec![pkg1, pkg2, pkg3];
        let (_, pkgs) = dkg_round2(state1, &all_r1).unwrap();

        // Should have 2 packages (one for each other participant)
        assert_eq!(pkgs.len(), 2);

        for pkg in &pkgs {
            let serialized = pkg.serialize().unwrap();
            assert!(serialized.len() > 4);

            let deserialized = Round2Package::deserialize(&serialized).unwrap();
            assert_eq!(pkg.from_participant, deserialized.from_participant);
            assert_eq!(pkg.to_participant, deserialized.to_participant);

            // Re-serialize should produce identical bytes
            let reserialized = deserialized.serialize().unwrap();
            assert_eq!(serialized, reserialized);
        }
    }

    #[test]
    fn test_invalid_threshold() {
        // threshold = 0
        let err = dkg_round1(ParticipantId(1), 0, 3, &mut OsRng);
        assert!(matches!(err, Err(DkgError::InvalidThreshold)));

        // threshold > n
        let err = dkg_round1(ParticipantId(1), 5, 3, &mut OsRng);
        assert!(matches!(err, Err(DkgError::InvalidThreshold)));
    }

    #[test]
    fn test_invalid_participant_id() {
        // ParticipantId(0) is invalid for frost (Identifier can't be zero)
        let err = dkg_round1(ParticipantId(0), 2, 3, &mut OsRng);
        assert!(matches!(err, Err(DkgError::InvalidParticipantId)));
    }

    #[test]
    fn test_secret_share_is_valid_scalar() {
        let (state1, pkg1) = dkg_round1(ParticipantId(1), 2, 2, &mut OsRng).unwrap();
        let (state2, pkg2) = dkg_round1(ParticipantId(2), 2, 2, &mut OsRng).unwrap();

        let all_r1 = vec![pkg1.clone(), pkg2.clone()];

        let (state1_r2, pkgs1) = dkg_round2(state1, &all_r1).unwrap();
        let (state2_r2, pkgs2) = dkg_round2(state2, &all_r1).unwrap();

        let all_r2: Vec<_> = pkgs1.into_iter().chain(pkgs2).collect();

        let result1 = dkg_finalize(state1_r2, &all_r1, &all_r2).unwrap();
        let result2 = dkg_finalize(state2_r2, &all_r1, &all_r2).unwrap();

        // Secret shares should be valid scalars (reduced mod l)
        use curve25519_dalek::scalar::Scalar;
        let s1 = Scalar::from_canonical_bytes(result1.secret_share);
        let s2 = Scalar::from_canonical_bytes(result2.secret_share);
        assert!(bool::from(s1.is_some()));
        assert!(bool::from(s2.is_some()));
    }

    #[test]
    fn test_group_pubkey_is_valid_point() {
        let (state1, pkg1) = dkg_round1(ParticipantId(1), 2, 2, &mut OsRng).unwrap();
        let (state2, pkg2) = dkg_round1(ParticipantId(2), 2, 2, &mut OsRng).unwrap();

        let all_r1 = vec![pkg1, pkg2];

        let (state1_r2, pkgs1) = dkg_round2(state1, &all_r1).unwrap();
        let (_state2_r2, pkgs2) = dkg_round2(state2, &all_r1).unwrap();

        let all_r2: Vec<_> = pkgs1.into_iter().chain(pkgs2).collect();

        let result = dkg_finalize(state1_r2, &all_r1, &all_r2).unwrap();

        // Group public key should be a valid compressed Edwards point
        let point = CompressedEdwardsY(result.group_public_key.0).decompress();
        assert!(point.is_some());

        // Should not be identity
        use curve25519_dalek::traits::IsIdentity;
        assert!(!point.unwrap().is_identity());
    }
}
