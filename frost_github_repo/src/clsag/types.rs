//! CLSAG signature types and domain separators

use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::Scalar;

/// Domain separator for mu_P aggregation coefficient
pub const CLSAG_AGG_0: &[u8] = b"CLSAG_agg_0";

/// Domain separator for mu_C aggregation coefficient
pub const CLSAG_AGG_1: &[u8] = b"CLSAG_agg_1";

/// Domain separator for challenge computation
pub const CLSAG_ROUND: &[u8] = b"CLSAG_round";

/// Create a 32-byte domain separator (zero-padded)
pub fn domain_separator(tag: &[u8]) -> [u8; 32] {
    let mut result = [0u8; 32];
    let len = tag.len().min(32);
    result[..len].copy_from_slice(&tag[..len]);
    result
}

/// CLSAG signature
#[derive(Clone, Debug, PartialEq)]
#[allow(non_snake_case)]
pub struct ClsagSignature {
    /// Response scalars (one per ring member)
    pub s: Vec<Scalar>,

    /// First challenge (c1)
    pub c1: Scalar,

    /// Primary key image I = k_s * Hp(P)
    pub I: EdwardsPoint,

    /// Commitment key image D/8 (stored divided by 8)
    pub D: EdwardsPoint,
}

impl ClsagSignature {
    /// Ring size
    pub fn ring_size(&self) -> usize {
        self.s.len()
    }

    /// Serialize to bytes (Monero format: s[0..n] || c1 || D)
    ///
    /// Note: I (key image) is NOT included — Monero carries it separately
    /// in the transaction input structure, not inside the CLSAG signature.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();

        // s values
        for s in &self.s {
            bytes.extend_from_slice(s.as_bytes());
        }

        // c1
        bytes.extend_from_slice(self.c1.as_bytes());

        // D (stored as D/8)
        bytes.extend_from_slice(self.D.compress().as_bytes());

        bytes
    }

    /// Deserialize from bytes
    ///
    /// Format: s[0..ring_size] || c1 || D (no I — passed separately)
    /// Total: ring_size * 32 + 64 bytes
    ///
    /// I (key image) is NOT in the serialized bytes — Monero carries it
    /// in the transaction input structure. Caller must provide I separately.
    #[allow(non_snake_case)]
    pub fn from_bytes(bytes: &[u8], ring_size: usize, I: EdwardsPoint) -> Result<Self, ()> {
        let expected_len = ring_size * 32 + 64;
        if bytes.len() < expected_len || ring_size == 0 {
            return Err(());
        }

        let mut s = Vec::with_capacity(ring_size);
        for i in 0..ring_size {
            let mut scalar_bytes = [0u8; 32];
            scalar_bytes.copy_from_slice(&bytes[i * 32..(i + 1) * 32]);
            s.push(Scalar::from_bytes_mod_order(scalar_bytes));
        }

        let c1_offset = ring_size * 32;
        let mut c1_bytes = [0u8; 32];
        c1_bytes.copy_from_slice(&bytes[c1_offset..c1_offset + 32]);
        let c1 = Scalar::from_bytes_mod_order(c1_bytes);

        let d_offset = c1_offset + 32;
        let mut d_bytes = [0u8; 32];
        d_bytes.copy_from_slice(&bytes[d_offset..d_offset + 32]);
        let D = CompressedEdwardsY(d_bytes).decompress().ok_or(())?;

        Ok(Self { s, c1, I, D })
    }
}

/// Ring member (public key + commitment)
#[derive(Clone, Debug)]
pub struct RingMember {
    /// Public key P
    pub public_key: EdwardsPoint,

    /// Commitment C (or C_nonzero in Monero terminology)
    pub commitment: EdwardsPoint,
}

/// CLSAG signing context
#[derive(Clone, Debug)]
#[allow(non_snake_case)]
pub struct ClsagContext {
    /// The message being signed
    pub message: [u8; 32],

    /// Ring members (public keys and commitments)
    pub ring: Vec<RingMember>,

    /// Index of the real input in the ring
    pub real_index: usize,

    /// Commitment offset (pseudo output commitment)
    pub C_offset: EdwardsPoint,
}

impl ClsagContext {
    /// Ring size
    pub fn ring_size(&self) -> usize {
        self.ring.len()
    }

    /// Get the real public key P[l]
    pub fn real_public_key(&self) -> EdwardsPoint {
        self.ring[self.real_index].public_key
    }

    /// Get all public keys as a vector
    pub fn public_keys(&self) -> Vec<EdwardsPoint> {
        self.ring.iter().map(|m| m.public_key).collect()
    }

    /// Get all commitments as a vector
    pub fn commitments(&self) -> Vec<EdwardsPoint> {
        self.ring.iter().map(|m| m.commitment).collect()
    }
}

#[cfg(test)]
#[allow(non_snake_case)]
mod tests {
    use super::*;

    #[test]
    fn test_domain_separator_agg_0() {
        let sep = domain_separator(CLSAG_AGG_0);
        assert_eq!(&sep[..11], b"CLSAG_agg_0");
        assert_eq!(&sep[11..], &[0u8; 21]);
    }

    #[test]
    fn test_domain_separator_agg_1() {
        let sep = domain_separator(CLSAG_AGG_1);
        assert_eq!(&sep[..11], b"CLSAG_agg_1");
        assert_eq!(&sep[11..], &[0u8; 21]);
    }

    #[test]
    fn test_domain_separator_round() {
        let sep = domain_separator(CLSAG_ROUND);
        assert_eq!(&sep[..11], b"CLSAG_round");
        assert_eq!(&sep[11..], &[0u8; 21]);
    }

    #[test]
    fn test_domain_separator_padding() {
        let sep = domain_separator(b"short");
        assert_eq!(&sep[..5], b"short");
        assert_eq!(&sep[5..], &[0u8; 27]);
    }

    #[test]
    fn test_clsag_context_ring_size() {
        use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;

        let member = RingMember {
            public_key: ED25519_BASEPOINT_POINT,
            commitment: ED25519_BASEPOINT_POINT,
        };

        let ctx = ClsagContext {
            message: [0u8; 32],
            ring: vec![member.clone(), member.clone(), member],
            real_index: 1,
            C_offset: ED25519_BASEPOINT_POINT,
        };

        assert_eq!(ctx.ring_size(), 3);
        assert_eq!(ctx.real_index, 1);
    }

    #[test]
    fn test_signature_roundtrip() {
        use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;

        let I = ED25519_BASEPOINT_POINT * Scalar::from(42u64);
        let D = ED25519_BASEPOINT_POINT * Scalar::from(7u64);

        let sig = ClsagSignature {
            s: vec![Scalar::from(1u64), Scalar::from(2u64), Scalar::from(3u64)],
            c1: Scalar::from(99u64),
            I,
            D,
        };

        let bytes = sig.to_bytes();
        let parsed = ClsagSignature::from_bytes(&bytes, 3, I).unwrap();

        assert_eq!(sig.s, parsed.s);
        assert_eq!(sig.c1, parsed.c1);
        assert_eq!(sig.I, parsed.I);
        assert_eq!(sig.D, parsed.D);
    }
}
