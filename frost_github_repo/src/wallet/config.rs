use serde::{Serialize, Deserialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};
use crate::monero::{MoneroPublicKey, MoneroAddress, Network};
use crate::frost::ParticipantId;

/// Shared wallet configuration
///
/// All participants have an identical copy of this.
/// Contains only PUBLIC information.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalletConfig {
    /// Minimum signers required (t in t-of-n)
    pub threshold: u16,

    /// Total number of participants (n in t-of-n)
    pub total_participants: u16,

    /// All participant IDs
    pub participant_ids: Vec<ParticipantId>,

    /// Monero spend public key (the group public key from FROST)
    pub spend_pubkey: MoneroPublicKey,

    /// Monero view public key
    pub view_pubkey: MoneroPublicKey,

    /// Monero address (derived from spend + view pubkeys)
    pub address: MoneroAddress,

    /// Network (mainnet, testnet, stagenet)
    pub network: Network,
}

impl WalletConfig {
    /// Create a new wallet config
    pub fn new(
        threshold: u16,
        total_participants: u16,
        participant_ids: Vec<ParticipantId>,
        spend_pubkey: MoneroPublicKey,
        view_pubkey: MoneroPublicKey,
        address: MoneroAddress,
        network: Network,
    ) -> Self {
        Self {
            threshold,
            total_participants,
            participant_ids,
            spend_pubkey,
            view_pubkey,
            address,
            network,
        }
    }

    /// Serialize to pretty JSON (human-readable)
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("serialization cannot fail")
    }

    /// Deserialize from JSON
    pub fn from_json(json: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(json)
    }

    /// Serialize to compact binary (for storage/transmission)
    pub fn to_bytes(&self) -> Vec<u8> {
        bincode::serialize(self).expect("serialization cannot fail")
    }

    /// Deserialize from binary
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, bincode::Error> {
        bincode::deserialize(bytes)
    }

    /// Validate the config is internally consistent
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.threshold == 0 {
            return Err(ConfigError::InvalidThreshold("threshold cannot be 0".into()));
        }
        if self.threshold > self.total_participants {
            return Err(ConfigError::InvalidThreshold(
                "threshold cannot exceed total participants".into(),
            ));
        }
        if self.participant_ids.len() != self.total_participants as usize {
            return Err(ConfigError::ParticipantMismatch);
        }
        // Check for duplicate and zero participant IDs
        let mut seen = std::collections::HashSet::new();
        for id in &self.participant_ids {
            if id.0 == 0 {
                return Err(ConfigError::ZeroParticipantId);
            }
            if !seen.insert(id) {
                return Err(ConfigError::DuplicateParticipant(*id));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    InvalidThreshold(String),
    ParticipantMismatch,
    DuplicateParticipant(ParticipantId),
    ZeroParticipantId,
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConfigError::InvalidThreshold(msg) => write!(f, "invalid threshold: {}", msg),
            ConfigError::ParticipantMismatch => {
                write!(f, "participant ID count doesn't match total")
            }
            ConfigError::DuplicateParticipant(id) => {
                write!(f, "duplicate participant ID: {:?}", id)
            }
            ConfigError::ZeroParticipantId => {
                write!(f, "participant ID 0 is invalid")
            }
        }
    }
}

impl std::error::Error for ConfigError {}


/// Per-participant secret state
///
/// Each participant has their own copy with their secret share.
/// This is NEVER serialized to JSON - only binary for encrypted storage.
/// Not Clone — secret types should not be easily duplicated.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ParticipantSecrets {
    /// This participant's ID
    #[zeroize(skip)]
    pub id: ParticipantId,

    /// Secret share of the spend key (32 bytes)
    pub secret_share: [u8; 32],
}

impl ParticipantSecrets {
    /// Create new participant secrets
    pub fn new(id: ParticipantId, secret_share: [u8; 32]) -> Self {
        Self { id, secret_share }
    }

    /// Serialize to bytes (for encrypted storage)
    ///
    /// Format: id (2 bytes LE) || secret_share (32 bytes)
    /// Returns Zeroizing wrapper to ensure bytes are zeroized on drop.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut bytes = Vec::with_capacity(34);
        bytes.extend_from_slice(&self.id.0.to_le_bytes());
        bytes.extend_from_slice(&self.secret_share);
        Zeroizing::new(bytes)
    }

    /// Deserialize from bytes
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SecretsError> {
        if bytes.len() != 34 {
            return Err(SecretsError::InvalidLength {
                expected: 34,
                got: bytes.len(),
            });
        }

        let id = u16::from_le_bytes([bytes[0], bytes[1]]);
        let mut secret_share = [0u8; 32];
        secret_share.copy_from_slice(&bytes[2..34]);

        Ok(Self {
            id: ParticipantId(id),
            secret_share,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretsError {
    InvalidLength { expected: usize, got: usize },
}

impl std::fmt::Display for SecretsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SecretsError::InvalidLength { expected, got } => {
                write!(f, "invalid secrets length: expected {}, got {}", expected, got)
            }
        }
    }
}

impl std::error::Error for SecretsError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_config() -> WalletConfig {
        WalletConfig {
            threshold: 2,
            total_participants: 3,
            participant_ids: vec![ParticipantId(1), ParticipantId(2), ParticipantId(3)],
            spend_pubkey: MoneroPublicKey([0x11; 32]),
            view_pubkey: MoneroPublicKey([0x22; 32]),
            address: MoneroAddress(
                "4AdUndXHHZ6cfufTMvppY6JwXNouMBzSkbLYfpAV5Usx3skxNgYeYTRj5UzqtReoS44qo9mtmXCqY45DJ852K5Jv2684Rge"
                    .to_string(),
            ),
            network: Network::Mainnet,
        }
    }

    #[test]
    fn test_wallet_config_json_roundtrip() {
        let config = sample_config();
        let json = config.to_json();

        assert!(json.contains("threshold"));
        assert!(json.contains("Mainnet"));

        let restored = WalletConfig::from_json(&json).unwrap();
        assert_eq!(config, restored);
    }

    #[test]
    fn test_wallet_config_bincode_roundtrip() {
        let config = sample_config();
        let bytes = config.to_bytes();

        let restored = WalletConfig::from_bytes(&bytes).unwrap();
        assert_eq!(config, restored);
    }

    #[test]
    fn test_wallet_config_validate_valid() {
        let config = sample_config();
        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_wallet_config_validate_zero_threshold() {
        let mut config = sample_config();
        config.threshold = 0;
        assert!(matches!(
            config.validate(),
            Err(ConfigError::InvalidThreshold(_))
        ));
    }

    #[test]
    fn test_wallet_config_validate_threshold_exceeds_total() {
        let mut config = sample_config();
        config.threshold = 5;
        assert!(matches!(
            config.validate(),
            Err(ConfigError::InvalidThreshold(_))
        ));
    }

    #[test]
    fn test_wallet_config_validate_participant_mismatch() {
        let mut config = sample_config();
        config.participant_ids.pop();
        assert!(matches!(
            config.validate(),
            Err(ConfigError::ParticipantMismatch)
        ));
    }

    #[test]
    fn test_wallet_config_validate_duplicate_participant() {
        let mut config = sample_config();
        config.participant_ids[2] = ParticipantId(1);
        assert!(matches!(
            config.validate(),
            Err(ConfigError::DuplicateParticipant(_))
        ));
    }

    #[test]
    fn test_wallet_config_validate_zero_participant_id() {
        let mut config = sample_config();
        config.participant_ids[0] = ParticipantId(0);
        assert!(matches!(
            config.validate(),
            Err(ConfigError::ZeroParticipantId)
        ));
    }

    #[test]
    fn test_participant_secrets_roundtrip() {
        let secrets = ParticipantSecrets::new(ParticipantId(7), [0x42; 32]);

        let bytes = secrets.to_bytes();
        assert_eq!(bytes.len(), 34);

        let restored = ParticipantSecrets::from_bytes(&bytes).unwrap();
        assert_eq!(secrets.id, restored.id);
        assert_eq!(secrets.secret_share, restored.secret_share);
    }

    #[test]
    fn test_participant_secrets_byte_layout() {
        let secrets = ParticipantSecrets::new(ParticipantId(0x0102), [0xAB; 32]);

        let bytes = secrets.to_bytes();

        // First 2 bytes: ID in little-endian
        assert_eq!(bytes[0], 0x02);
        assert_eq!(bytes[1], 0x01);

        // Remaining 32 bytes: secret share
        assert_eq!(&bytes[2..34], &[0xAB; 32]);
    }

    #[test]
    fn test_participant_secrets_zeroize() {
        let mut secrets = ParticipantSecrets::new(ParticipantId(1), [0xFF; 32]);

        secrets.zeroize();
        assert_eq!(secrets.secret_share, [0u8; 32]);
    }

    #[test]
    fn test_participant_secrets_invalid_length() {
        let result = ParticipantSecrets::from_bytes(&[0u8; 10]);
        assert!(matches!(
            result,
            Err(SecretsError::InvalidLength {
                expected: 34,
                got: 10
            })
        ));
    }

    #[test]
    fn test_participant_secrets_empty_fails() {
        let result = ParticipantSecrets::from_bytes(&[]);
        assert!(result.is_err());
    }
}
