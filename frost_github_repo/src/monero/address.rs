use crate::monero::hash::keccak256;
use crate::monero::base58::{encode as base58_encode, decode as base58_decode, Base58Error};
use crate::monero::types::{MoneroPublicKey, MoneroAddress, Network};
use crate::monero::keys::is_valid_pubkey;

/// Generate a Monero standard address
pub fn generate_address(
    spend_pubkey: &MoneroPublicKey,
    view_pubkey: &MoneroPublicKey,
    network: Network,
) -> MoneroAddress {
    // Build: prefix || spend_pubkey || view_pubkey
    let mut data = Vec::with_capacity(65);
    data.push(network.address_prefix());
    data.extend_from_slice(&spend_pubkey.0);
    data.extend_from_slice(&view_pubkey.0);

    // Compute checksum: first 4 bytes of Keccak256
    let hash = keccak256(&data);
    data.extend_from_slice(&hash[0..4]);

    // Encode with Base58
    MoneroAddress(base58_encode(&data))
}

/// Parse a Monero address
///
/// Returns (spend_pubkey, view_pubkey, network) or error.
/// Validates that both public keys are valid Ed25519 points.
pub fn parse_address(
    address: &MoneroAddress,
) -> Result<(MoneroPublicKey, MoneroPublicKey, Network), AddressError> {
    // Decode Base58
    let data = base58_decode(&address.0)
        .map_err(AddressError::Base58)?;

    // Check length: 1 + 32 + 32 + 4 = 69 bytes
    if data.len() != 69 {
        return Err(AddressError::InvalidLength(data.len()));
    }

    // Verify checksum
    let expected_checksum = &keccak256(&data[0..65])[0..4];
    if &data[65..69] != expected_checksum {
        return Err(AddressError::InvalidChecksum);
    }

    // Parse network prefix
    let network = match data[0] {
        18 => Network::Mainnet,
        53 => Network::Testnet,
        24 => Network::Stagenet,
        prefix => return Err(AddressError::InvalidPrefix(prefix)),
    };

    // Extract keys
    let mut spend_bytes = [0u8; 32];
    let mut view_bytes = [0u8; 32];
    spend_bytes.copy_from_slice(&data[1..33]);
    view_bytes.copy_from_slice(&data[33..65]);

    let spend_key = MoneroPublicKey(spend_bytes);
    let view_key = MoneroPublicKey(view_bytes);

    // Validate keys are valid Ed25519 points
    if !is_valid_pubkey(&spend_key) {
        return Err(AddressError::InvalidSpendKey);
    }
    if !is_valid_pubkey(&view_key) {
        return Err(AddressError::InvalidViewKey);
    }

    Ok((spend_key, view_key, network))
}

/// Validate a Monero address string
pub fn is_valid_address(address: &str) -> bool {
    parse_address(&MoneroAddress(address.to_string())).is_ok()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddressError {
    Base58(Base58Error),
    InvalidLength(usize),
    InvalidChecksum,
    InvalidPrefix(u8),
    InvalidSpendKey,
    InvalidViewKey,
}

impl std::fmt::Display for AddressError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AddressError::Base58(e) => write!(f, "Base58 error: {}", e),
            AddressError::InvalidLength(len) => write!(f, "invalid address length: {} (expected 69)", len),
            AddressError::InvalidChecksum => write!(f, "invalid checksum"),
            AddressError::InvalidPrefix(p) => write!(f, "invalid network prefix: {}", p),
            AddressError::InvalidSpendKey => write!(f, "spend key is not a valid Ed25519 point"),
            AddressError::InvalidViewKey => write!(f, "view key is not a valid Ed25519 point"),
        }
    }
}

impl std::error::Error for AddressError {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::monero::keys::frost_to_monero_pubkey;
    use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
    use curve25519_dalek::Scalar;

    #[test]
    fn test_generate_address_length() {
        let spend = MoneroPublicKey([0xAA; 32]);
        let view = MoneroPublicKey([0xBB; 32]);

        let addr = generate_address(&spend, &view, Network::Mainnet);

        // Should be 95 characters
        assert_eq!(addr.0.len(), 95);
    }

    #[test]
    fn test_generate_address_mainnet_prefix() {
        let spend = MoneroPublicKey([0x00; 32]);
        let view = MoneroPublicKey([0x00; 32]);

        let addr = generate_address(&spend, &view, Network::Mainnet);

        // Mainnet addresses start with '4'
        assert!(
            addr.0.starts_with('4'),
            "mainnet address should start with '4', got {}",
            &addr.0[0..1]
        );
    }

    #[test]
    fn test_generate_address_testnet_prefix() {
        let spend = MoneroPublicKey([0x00; 32]);
        let view = MoneroPublicKey([0x00; 32]);

        let addr = generate_address(&spend, &view, Network::Testnet);

        // Testnet addresses start with '9' or 'A'
        let first = addr.0.chars().next().unwrap();
        assert!(
            first == '9' || first == 'A',
            "testnet address should start with '9' or 'A', got {}",
            first
        );
    }

    #[test]
    fn test_parse_address_roundtrip() {
        // Generate valid keys
        let spend_scalar = Scalar::from(12345u64);
        let view_scalar = Scalar::from(67890u64);
        let spend_point = ED25519_BASEPOINT_POINT * spend_scalar;
        let view_point = ED25519_BASEPOINT_POINT * view_scalar;

        let spend = frost_to_monero_pubkey(&spend_point);
        let view = frost_to_monero_pubkey(&view_point);

        let addr = generate_address(&spend, &view, Network::Testnet);

        let (parsed_spend, parsed_view, parsed_network) = parse_address(&addr).unwrap();

        assert_eq!(spend, parsed_spend);
        assert_eq!(view, parsed_view);
        assert_eq!(Network::Testnet, parsed_network);
    }

    #[test]
    fn test_parse_address_invalid_checksum() {
        let spend_point = ED25519_BASEPOINT_POINT * Scalar::from(11u64);
        let view_point = ED25519_BASEPOINT_POINT * Scalar::from(22u64);
        let spend = frost_to_monero_pubkey(&spend_point);
        let view = frost_to_monero_pubkey(&view_point);

        let mut addr = generate_address(&spend, &view, Network::Mainnet);

        // Corrupt the address (change last character)
        let mut chars: Vec<char> = addr.0.chars().collect();
        chars[94] = if chars[94] == 'z' { 'y' } else { 'z' };
        addr.0 = chars.into_iter().collect();

        let result = parse_address(&addr);
        assert!(matches!(result, Err(AddressError::InvalidChecksum)));
    }

    #[test]
    fn test_is_valid_address() {
        let spend_point = ED25519_BASEPOINT_POINT * Scalar::from(33u64);
        let view_point = ED25519_BASEPOINT_POINT * Scalar::from(44u64);
        let spend = frost_to_monero_pubkey(&spend_point);
        let view = frost_to_monero_pubkey(&view_point);

        let addr = generate_address(&spend, &view, Network::Stagenet);

        assert!(is_valid_address(&addr.0));
        assert!(!is_valid_address("invalid"));
        assert!(!is_valid_address(""));
    }
}
