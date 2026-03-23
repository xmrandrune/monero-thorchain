//! Threshold nonce commitments for CLSAG
//!
//! Each participant generates two nonces (d, e) and commits to them.
//! The binding coefficient combines them into the effective nonce.

#![allow(non_snake_case)]

use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::IsIdentity;
use rand_core::{CryptoRng, RngCore};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::frost::ParticipantId;
use crate::monero::hash_to_scalar;

/// Secret nonces (must be kept private and zeroized)
///
/// Note: No Clone derive — prevents copies escaping zeroization.
/// Fields are private — Scalar is Copy, so pub fields would leak secrets.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct NonceSecrets {
    /// First nonce (private)
    d: Scalar,

    /// Second nonce (private)
    e: Scalar,
}

impl NonceSecrets {
    /// Generate random nonces
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        let mut d_bytes = Zeroizing::new([0u8; 64]);
        let mut e_bytes = Zeroizing::new([0u8; 64]);
        rng.fill_bytes(d_bytes.as_mut());
        rng.fill_bytes(e_bytes.as_mut());

        Self {
            d: Scalar::from_bytes_mod_order_wide(&d_bytes),
            e: Scalar::from_bytes_mod_order_wide(&e_bytes),
        }
        // d_bytes and e_bytes are Zeroizing, auto-zeroized on drop
    }

    /// Compute effective nonce: α = d + ρ·e
    ///
    /// Returns Zeroizing<Scalar> because α is secret.
    pub fn effective_nonce(&self, binding_coefficient: &Scalar) -> Zeroizing<Scalar> {
        Zeroizing::new(self.d + binding_coefficient * self.e)
    }

    /// Create from known values (TEST ONLY)
    ///
    /// # Security
    /// Only use in tests. Production code must use generate().
    #[cfg(test)]
    pub fn from_test_values(d: Scalar, e: Scalar) -> Self {
        Self { d, e }
    }

    /// Create commitment from these secrets
    pub fn commit(&self, participant_id: ParticipantId, G: &EdwardsPoint, H: &EdwardsPoint) -> NonceCommitment {
        NonceCommitment {
            participant_id,
            D_G: G * self.d,
            D_H: H * self.d,
            E_G: G * self.e,
            E_H: H * self.e,
        }
    }
}

/// Public nonce commitments (can be broadcast)
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NonceCommitment {
    /// Participant who generated this commitment
    pub participant_id: ParticipantId,

    /// d·G
    pub D_G: EdwardsPoint,

    /// d·H where H = Hp(P[l])
    pub D_H: EdwardsPoint,

    /// e·G
    pub E_G: EdwardsPoint,

    /// e·H where H = Hp(P[l])
    pub E_H: EdwardsPoint,
}

impl NonceCommitment {
    /// Serialize to bytes for transmission
    pub fn to_bytes(&self) -> [u8; 130] {
        let mut bytes = [0u8; 130];
        bytes[0..2].copy_from_slice(&self.participant_id.0.to_le_bytes());
        bytes[2..34].copy_from_slice(self.D_G.compress().as_bytes());
        bytes[34..66].copy_from_slice(self.D_H.compress().as_bytes());
        bytes[66..98].copy_from_slice(self.E_G.compress().as_bytes());
        bytes[98..130].copy_from_slice(self.E_H.compress().as_bytes());
        bytes
    }

    /// Deserialize from 130 bytes
    ///
    /// Format: [participant_id: u16 LE][D_G: 32][D_H: 32][E_G: 32][E_H: 32]
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ()> {
        if bytes.len() < 130 {
            return Err(());
        }

        let participant_id = ParticipantId(u16::from_le_bytes([bytes[0], bytes[1]]));

        let mut dg = [0u8; 32];
        dg.copy_from_slice(&bytes[2..34]);
        let D_G = CompressedEdwardsY(dg).decompress().ok_or(())?;

        let mut dh = [0u8; 32];
        dh.copy_from_slice(&bytes[34..66]);
        let D_H = CompressedEdwardsY(dh).decompress().ok_or(())?;

        let mut eg = [0u8; 32];
        eg.copy_from_slice(&bytes[66..98]);
        let E_G = CompressedEdwardsY(eg).decompress().ok_or(())?;

        let mut eh = [0u8; 32];
        eh.copy_from_slice(&bytes[98..130]);
        let E_H = CompressedEdwardsY(eh).decompress().ok_or(())?;

        Ok(Self { participant_id, D_G, D_H, E_G, E_H })
    }

    /// Check if any commitment point is the identity (invalid)
    pub fn is_valid(&self) -> bool {
        !self.D_G.is_identity()
            && !self.D_H.is_identity()
            && !self.E_G.is_identity()
            && !self.E_H.is_identity()
    }
}

/// Aggregated nonce commitments from all participants
#[derive(Clone, Debug, PartialEq)]
pub struct AggregatedNonceCommitment {
    /// Sum of D_G commitments
    pub D_G: EdwardsPoint,

    /// Sum of D_H commitments
    pub D_H: EdwardsPoint,

    /// Sum of E_G commitments
    pub E_G: EdwardsPoint,

    /// Sum of E_H commitments
    pub E_H: EdwardsPoint,

    /// Participant IDs that contributed (for binding coefficient)
    contributor_ids: Vec<ParticipantId>,
}

/// Error during nonce aggregation
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NonceAggregationError {
    /// No commitments provided
    Empty,
    /// Duplicate participant ID
    DuplicateParticipant(ParticipantId),
    /// Identity point in commitment (malicious or broken RNG)
    IdentityCommitment(ParticipantId),
}

impl AggregatedNonceCommitment {
    /// Aggregate commitments from all participants
    ///
    /// # Errors
    /// - `Empty` if no commitments provided
    /// - `DuplicateParticipant` if same ID appears twice
    /// - `IdentityCommitment` if any commitment contains identity point
    pub fn aggregate(commitments: &[NonceCommitment]) -> Result<Self, NonceAggregationError> {
        if commitments.is_empty() {
            return Err(NonceAggregationError::Empty);
        }

        // Check for duplicates and invalid commitments
        let mut seen_ids = Vec::with_capacity(commitments.len());
        for c in commitments {
            if seen_ids.contains(&c.participant_id) {
                return Err(NonceAggregationError::DuplicateParticipant(c.participant_id));
            }
            if !c.is_valid() {
                return Err(NonceAggregationError::IdentityCommitment(c.participant_id));
            }
            seen_ids.push(c.participant_id);
        }

        // Sum commitments
        let mut D_G = commitments[0].D_G;
        let mut D_H = commitments[0].D_H;
        let mut E_G = commitments[0].E_G;
        let mut E_H = commitments[0].E_H;

        for c in &commitments[1..] {
            D_G += c.D_G;
            D_H += c.D_H;
            E_G += c.E_G;
            E_H += c.E_H;
        }

        Ok(Self {
            D_G,
            D_H,
            E_G,
            E_H,
            contributor_ids: seen_ids,
        })
    }

    /// Get the participant IDs that contributed to this aggregate
    pub fn contributor_ids(&self) -> &[ParticipantId] {
        &self.contributor_ids
    }

    /// Serialize to bytes
    ///
    /// Format: [num_ids: u16 LE][id0: u16 LE]...[D_G: 32][D_H: 32][E_G: 32][E_H: 32]
    pub fn to_bytes(&self) -> Vec<u8> {
        let n = self.contributor_ids.len();
        let mut out = Vec::with_capacity(2 + n * 2 + 128);
        out.extend_from_slice(&(n as u16).to_le_bytes());
        for id in &self.contributor_ids {
            out.extend_from_slice(&id.0.to_le_bytes());
        }
        out.extend_from_slice(self.D_G.compress().as_bytes());
        out.extend_from_slice(self.D_H.compress().as_bytes());
        out.extend_from_slice(self.E_G.compress().as_bytes());
        out.extend_from_slice(self.E_H.compress().as_bytes());
        out
    }

    /// Deserialize from bytes
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ()> {
        if bytes.len() < 2 { return Err(()); }
        let n = u16::from_le_bytes([bytes[0], bytes[1]]) as usize;
        let header_len = 2 + n * 2;
        if bytes.len() < header_len + 128 { return Err(()); }

        let mut contributor_ids = Vec::with_capacity(n);
        for i in 0..n {
            let off = 2 + i * 2;
            contributor_ids.push(ParticipantId(u16::from_le_bytes([bytes[off], bytes[off + 1]])));
        }

        let p = header_len;
        let mut b = [0u8; 32];

        b.copy_from_slice(&bytes[p..p + 32]);
        let D_G = CompressedEdwardsY(b).decompress().ok_or(())?;

        b.copy_from_slice(&bytes[p + 32..p + 64]);
        let D_H = CompressedEdwardsY(b).decompress().ok_or(())?;

        b.copy_from_slice(&bytes[p + 64..p + 96]);
        let E_G = CompressedEdwardsY(b).decompress().ok_or(())?;

        b.copy_from_slice(&bytes[p + 96..p + 128]);
        let E_H = CompressedEdwardsY(b).decompress().ok_or(())?;

        Ok(Self { contributor_ids, D_G, D_H, E_G, E_H })
    }

    /// Compute binding coefficient ρ
    ///
    /// ρ = Hn(message || D_G || D_H || E_G || E_H || contributor_ids...)
    ///
    /// Uses the contributor IDs stored during aggregation, ensuring
    /// the binding coefficient is always consistent with who contributed.
    ///
    /// # Security Rationale
    ///
    /// This binding coefficient construction differs from FROST RFC 9591:
    /// - Uses single ρ for all participants (not per-participant ρᵢ)
    /// - Uses Keccak256 (Monero's hash) not the RFC's H1
    /// - Does not include group public key (already bound via message)
    ///
    /// This is secure for CLSAG because:
    /// 1. The message already commits to the ring (all public keys)
    /// 2. Including all contributor IDs prevents replay across sessions
    /// 3. All nonce commitments are included, binding the combined nonce
    /// 4. Keccak256 is a secure hash function with 256-bit output
    pub fn binding_coefficient(&self, message: &[u8; 32]) -> Scalar {
        let mut input = Vec::new();
        input.extend_from_slice(message);
        input.extend_from_slice(self.D_G.compress().as_bytes());
        input.extend_from_slice(self.D_H.compress().as_bytes());
        input.extend_from_slice(self.E_G.compress().as_bytes());
        input.extend_from_slice(self.E_H.compress().as_bytes());

        // Use stored contributor IDs — guarantees consistency
        for id in &self.contributor_ids {
            input.extend_from_slice(&id.0.to_le_bytes());
        }

        hash_to_scalar(&input)
    }

    /// Compute combined nonce commitments
    ///
    /// aG = D_G + ρ·E_G
    /// aH = D_H + ρ·E_H
    pub fn combined_commitments(&self, binding_coefficient: &Scalar) -> (EdwardsPoint, EdwardsPoint) {
        let aG = self.D_G + self.E_G * binding_coefficient;
        let aH = self.D_H + self.E_H * binding_coefficient;
        (aG, aH)
    }
}

#[cfg(test)]
#[allow(non_snake_case)]
mod tests {
    use super::*;
    use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
    use curve25519_dalek::Scalar;
    use crate::frost::ParticipantId;
    use rand::rngs::OsRng;

    #[test]
    fn test_nonce_generation() {
        let secrets = NonceSecrets::generate(&mut OsRng);

        // Can only test via commitment (fields are private)
        let G = ED25519_BASEPOINT_POINT;
        let H = G * Scalar::from(2u64);
        let commit = secrets.commit(ParticipantId(1), &G, &H);

        // Commitments should be non-identity
        assert!(!commit.D_G.is_identity());
        assert!(!commit.E_G.is_identity());

        // D and E commitments should differ (different nonces)
        assert_ne!(commit.D_G, commit.E_G);
    }

    #[test]
    fn test_effective_nonce() {
        // Create secrets with known values for testing
        let mut d_bytes = Zeroizing::new([0u8; 64]);
        let mut e_bytes = Zeroizing::new([0u8; 64]);
        d_bytes[0] = 5;
        e_bytes[0] = 7;

        let secrets = NonceSecrets {
            d: Scalar::from_bytes_mod_order_wide(&d_bytes),
            e: Scalar::from_bytes_mod_order_wide(&e_bytes),
        };

        let rho = Scalar::from(3u64);
        let alpha = secrets.effective_nonce(&rho);

        // α = d + ρ·e = 5 + 3·7 = 26
        assert_eq!(*alpha, Scalar::from(26u64));
    }

    #[test]
    fn test_commit_from_secrets() {
        let G = ED25519_BASEPOINT_POINT;
        let H = G * Scalar::from(2u64);

        // Create with known values
        let mut d_bytes = Zeroizing::new([0u8; 64]);
        let mut e_bytes = Zeroizing::new([0u8; 64]);
        d_bytes[0] = 5;
        e_bytes[0] = 7;

        let secrets = NonceSecrets {
            d: Scalar::from_bytes_mod_order_wide(&d_bytes),
            e: Scalar::from_bytes_mod_order_wide(&e_bytes),
        };

        let commitment = secrets.commit(ParticipantId(1), &G, &H);

        assert_eq!(commitment.D_G, G * Scalar::from(5u64));
        assert_eq!(commitment.D_H, H * Scalar::from(5u64));
        assert_eq!(commitment.E_G, G * Scalar::from(7u64));
        assert_eq!(commitment.E_H, H * Scalar::from(7u64));
    }

    #[test]
    fn test_aggregate_commitments() {
        let G = ED25519_BASEPOINT_POINT;
        let H = G * Scalar::from(2u64);

        // Create two sets of secrets
        let mut d1_bytes = Zeroizing::new([0u8; 64]);
        let mut e1_bytes = Zeroizing::new([0u8; 64]);
        d1_bytes[0] = 5;
        e1_bytes[0] = 7;

        let mut d2_bytes = Zeroizing::new([0u8; 64]);
        let mut e2_bytes = Zeroizing::new([0u8; 64]);
        d2_bytes[0] = 11;
        e2_bytes[0] = 13;

        let secrets1 = NonceSecrets {
            d: Scalar::from_bytes_mod_order_wide(&d1_bytes),
            e: Scalar::from_bytes_mod_order_wide(&e1_bytes),
        };
        let secrets2 = NonceSecrets {
            d: Scalar::from_bytes_mod_order_wide(&d2_bytes),
            e: Scalar::from_bytes_mod_order_wide(&e2_bytes),
        };

        let c1 = secrets1.commit(ParticipantId(1), &G, &H);
        let c2 = secrets2.commit(ParticipantId(2), &G, &H);

        let agg = AggregatedNonceCommitment::aggregate(&[c1, c2]).unwrap();

        // D_G = 5G + 11G = 16G
        assert_eq!(agg.D_G, G * Scalar::from(16u64));
        // E_G = 7G + 13G = 20G
        assert_eq!(agg.E_G, G * Scalar::from(20u64));

        // Contributor IDs should be stored
        assert_eq!(agg.contributor_ids(), &[ParticipantId(1), ParticipantId(2)]);
    }

    #[test]
    fn test_aggregate_rejects_duplicates() {
        let G = ED25519_BASEPOINT_POINT;
        let H = G * Scalar::from(2u64);

        let secrets = NonceSecrets::generate(&mut OsRng);
        let c1 = secrets.commit(ParticipantId(1), &G, &H);

        let secrets2 = NonceSecrets::generate(&mut OsRng);
        let c2 = secrets2.commit(ParticipantId(1), &G, &H); // Same ID!

        let result = AggregatedNonceCommitment::aggregate(&[c1, c2]);
        assert_eq!(result, Err(NonceAggregationError::DuplicateParticipant(ParticipantId(1))));
    }

    #[test]
    fn test_aggregate_rejects_identity() {
        let G = ED25519_BASEPOINT_POINT;

        // Manually create commitment with identity point
        let bad_commit = NonceCommitment {
            participant_id: ParticipantId(1),
            D_G: EdwardsPoint::default(), // Identity!
            D_H: G,
            E_G: G,
            E_H: G,
        };

        let result = AggregatedNonceCommitment::aggregate(&[bad_commit]);
        assert_eq!(result, Err(NonceAggregationError::IdentityCommitment(ParticipantId(1))));
    }

    #[test]
    fn test_aggregate_empty() {
        let result = AggregatedNonceCommitment::aggregate(&[]);
        assert_eq!(result, Err(NonceAggregationError::Empty));
    }

    #[test]
    fn test_combined_commitments() {
        let G = ED25519_BASEPOINT_POINT;
        let H = G * Scalar::from(2u64);

        // Need valid commitments to construct AggregatedNonceCommitment
        let secrets = NonceSecrets::generate(&mut OsRng);
        let c = secrets.commit(ParticipantId(1), &G, &H);
        let mut agg = AggregatedNonceCommitment::aggregate(&[c]).unwrap();

        // Override for deterministic test
        agg.D_G = G * Scalar::from(10u64);
        agg.D_H = H * Scalar::from(10u64);
        agg.E_G = G * Scalar::from(20u64);
        agg.E_H = H * Scalar::from(20u64);

        let rho = Scalar::from(3u64);
        let (aG, aH) = agg.combined_commitments(&rho);

        // aG = D_G + ρ·E_G = 10G + 3·20G = 70G
        assert_eq!(aG, G * Scalar::from(70u64));
        // aH = D_H + ρ·E_H = 10H + 3·20H = 70H
        assert_eq!(aH, H * Scalar::from(70u64));
    }

    #[test]
    fn test_binding_coefficient_deterministic() {
        let G = ED25519_BASEPOINT_POINT;
        let H = G * Scalar::from(2u64);

        let secrets = NonceSecrets::generate(&mut OsRng);
        let c = secrets.commit(ParticipantId(1), &G, &H);
        let agg = AggregatedNonceCommitment::aggregate(&[c]).unwrap();

        let message = [0xABu8; 32];

        let rho1 = agg.binding_coefficient(&message);
        let rho2 = agg.binding_coefficient(&message);

        assert_eq!(rho1, rho2);
    }

    #[test]
    fn test_commitment_serialization() {
        let G = ED25519_BASEPOINT_POINT;

        let commitment = NonceCommitment {
            participant_id: ParticipantId(1),
            D_G: G,
            D_H: G * Scalar::from(2u64),
            E_G: G * Scalar::from(3u64),
            E_H: G * Scalar::from(4u64),
        };

        let bytes = commitment.to_bytes();
        assert_eq!(bytes.len(), 130); // 2 + 32*4
        assert_eq!(u16::from_le_bytes([bytes[0], bytes[1]]), 1); // participant_id
    }

    #[test]
    fn test_commitment_roundtrip() {
        let G = ED25519_BASEPOINT_POINT;

        let commitment = NonceCommitment {
            participant_id: ParticipantId(42),
            D_G: G,
            D_H: G * Scalar::from(2u64),
            E_G: G * Scalar::from(3u64),
            E_H: G * Scalar::from(4u64),
        };

        let bytes = commitment.to_bytes();
        let parsed = NonceCommitment::from_bytes(&bytes).unwrap();
        assert_eq!(commitment, parsed);
    }

    #[test]
    fn test_aggregated_nonce_roundtrip() {
        let G = ED25519_BASEPOINT_POINT;
        let H = G * Scalar::from(2u64);

        let secrets1 = NonceSecrets::generate(&mut OsRng);
        let secrets2 = NonceSecrets::generate(&mut OsRng);
        let c1 = secrets1.commit(ParticipantId(1), &G, &H);
        let c2 = secrets2.commit(ParticipantId(2), &G, &H);
        let agg = AggregatedNonceCommitment::aggregate(&[c1, c2]).unwrap();

        let bytes = agg.to_bytes();
        let parsed = AggregatedNonceCommitment::from_bytes(&bytes).unwrap();
        assert_eq!(agg, parsed);
    }

    #[test]
    fn test_commitment_equality() {
        let G = ED25519_BASEPOINT_POINT;

        let c1 = NonceCommitment {
            participant_id: ParticipantId(1),
            D_G: G,
            D_H: G,
            E_G: G,
            E_H: G,
        };

        let c2 = NonceCommitment {
            participant_id: ParticipantId(1),
            D_G: G,
            D_H: G,
            E_G: G,
            E_H: G,
        };

        let c3 = NonceCommitment {
            participant_id: ParticipantId(2), // Different ID
            D_G: G,
            D_H: G,
            E_G: G,
            E_H: G,
        };

        assert_eq!(c1, c2);
        assert_ne!(c1, c3);
    }
}
