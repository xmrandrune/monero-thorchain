//! Monero-compatible type definitions for threshold signing.

use serde::{Serialize, Deserialize, Serializer, Deserializer};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Monero public key (compressed Edwards Y, 32 bytes)
///
/// Serializes to/from hex string for human-readable formats.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MoneroPublicKey(pub [u8; 32]);

impl Serialize for MoneroPublicKey {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&hex::encode(self.0))
    }
}

impl<'de> Deserialize<'de> for MoneroPublicKey {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        let bytes = hex::decode(&s)
            .map_err(serde::de::Error::custom)?;
        if bytes.len() != 32 {
            return Err(serde::de::Error::custom("expected 32 bytes"));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        Ok(MoneroPublicKey(arr))
    }
}

/// Monero view secret key (scalar, 32 bytes)
/// Shared among all threshold participants
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ViewSecretKey(pub [u8; 32]);

/// Monero network type
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Network {
    Mainnet,
    Testnet,
    Stagenet,
}

impl Network {
    pub fn address_prefix(&self) -> u8 {
        match self {
            Network::Mainnet => 18,   // 0x12
            Network::Testnet => 53,   // 0x35
            Network::Stagenet => 24,  // 0x18
        }
    }
}

/// Monero standard address
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MoneroAddress(pub String);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_network_prefixes() {
        assert_eq!(Network::Mainnet.address_prefix(), 18);
        assert_eq!(Network::Testnet.address_prefix(), 53);
        assert_eq!(Network::Stagenet.address_prefix(), 24);
    }

    #[test]
    fn test_monero_pubkey_clone() {
        let key = MoneroPublicKey([1u8; 32]);
        let cloned = key.clone();
        assert_eq!(key, cloned);
    }

    #[test]
    fn test_view_key_zeroize() {
        let mut view_key = ViewSecretKey([0xFFu8; 32]);
        view_key.zeroize();
        assert_eq!(view_key.0, [0u8; 32]);
    }

    #[test]
    fn test_network_json_roundtrip() {
        let network = Network::Testnet;
        let json = serde_json::to_string(&network).unwrap();
        assert_eq!(json, "\"Testnet\"");

        let restored: Network = serde_json::from_str(&json).unwrap();
        assert_eq!(network, restored);
    }

    #[test]
    fn test_monero_pubkey_bincode_roundtrip() {
        let key = MoneroPublicKey([0xAB; 32]);
        let bytes = bincode::serialize(&key).unwrap();
        let restored: MoneroPublicKey = bincode::deserialize(&bytes).unwrap();
        assert_eq!(key, restored);
    }

    #[test]
    fn test_monero_pubkey_json_hex() {
        let key = MoneroPublicKey([0xAB; 32]);
        let json = serde_json::to_string(&key).unwrap();

        // Should be hex string, not array
        assert!(json.starts_with('"'));
        assert!(json.contains("abab"));
        assert!(!json.contains('['));

        let restored: MoneroPublicKey = serde_json::from_str(&json).unwrap();
        assert_eq!(key, restored);
    }

    #[test]
    fn test_address_json_roundtrip() {
        let addr = MoneroAddress("4AdUndXHHZ6cfufTMvppY6JwXNouMBzSkbLYfpAV5Usx3skxNgYeYTRj5UzqtReoS44qo9mtmXCqY45DJ852K5Jv2684Rge".to_string());
        let json = serde_json::to_string(&addr).unwrap();
        let restored: MoneroAddress = serde_json::from_str(&json).unwrap();
        assert_eq!(addr, restored);
    }
}
