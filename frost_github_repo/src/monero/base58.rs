//! Monero Base58 encoding/decoding
//!
//! Monero's Base58 differs from Bitcoin's in block structure:
//! - Full 8-byte blocks encode to 11 Base58 characters
//! - Partial blocks have defined output lengths

const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// Output length for partial blocks (indexed by input byte count 1-7)
const PARTIAL_BLOCK_SIZES: [usize; 8] = [0, 2, 3, 5, 6, 7, 9, 10];

/// Encode a single block (up to 8 bytes) to Base58
fn encode_block(data: &[u8], out_len: usize) -> String {
    // Convert bytes to a big integer
    let mut num: u128 = 0;
    for &byte in data {
        num = num * 256 + byte as u128;
    }

    // Convert to Base58 digits (reversed)
    let mut result = vec![b'1'; out_len]; // '1' is 0 in Base58
    for i in (0..out_len).rev() {
        result[i] = ALPHABET[(num % 58) as usize];
        num /= 58;
    }

    // If num != 0, the input was too large for the output length
    debug_assert!(num == 0, "encode_block overflow: input too large for output length");

    String::from_utf8(result).unwrap()
}

/// Encode bytes using Monero Base58
pub fn encode(data: &[u8]) -> String {
    let mut result = String::new();

    let full_blocks = data.len() / 8;
    let partial_size = data.len() % 8;

    // Encode full 8-byte blocks
    for i in 0..full_blocks {
        let block = &data[i * 8..(i + 1) * 8];
        result.push_str(&encode_block(block, 11));
    }

    // Encode partial block if any
    if partial_size > 0 {
        let block = &data[full_blocks * 8..];
        let out_len = PARTIAL_BLOCK_SIZES[partial_size];
        result.push_str(&encode_block(block, out_len));
    }

    result
}

/// Decode a single Base58 block
fn decode_block(encoded: &str, out_len: usize) -> Result<Vec<u8>, Base58Error> {
    let mut num: u128 = 0;

    for c in encoded.chars() {
        let digit = ALPHABET
            .iter()
            .position(|&x| x == c as u8)
            .ok_or(Base58Error::InvalidCharacter(c))?;
        num = num * 58 + digit as u128;
    }

    // Convert to bytes
    let mut result = vec![0u8; out_len];
    for i in (0..out_len).rev() {
        result[i] = (num % 256) as u8;
        num /= 256;
    }

    if num != 0 {
        return Err(Base58Error::Overflow);
    }

    Ok(result)
}

/// Decode Monero Base58 string to bytes
pub fn decode(encoded: &str) -> Result<Vec<u8>, Base58Error> {
    let mut result = Vec::new();
    let chars: Vec<char> = encoded.chars().collect();

    let full_blocks = chars.len() / 11;
    let partial_size = chars.len() % 11;

    // Decode full 11-char blocks
    for i in 0..full_blocks {
        let block: String = chars[i * 11..(i + 1) * 11].iter().collect();
        result.extend(decode_block(&block, 8)?);
    }

    // Decode partial block
    if partial_size > 0 {
        let block: String = chars[full_blocks * 11..].iter().collect();
        let out_len = PARTIAL_BLOCK_SIZES
            .iter()
            .position(|&x| x == partial_size)
            .ok_or(Base58Error::InvalidLength)?;
        result.extend(decode_block(&block, out_len)?);
    }

    Ok(result)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Base58Error {
    InvalidCharacter(char),
    InvalidLength,
    Overflow,
    InvalidChecksum,
}

impl std::fmt::Display for Base58Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Base58Error::InvalidCharacter(c) => write!(f, "invalid Base58 character: {}", c),
            Base58Error::InvalidLength => write!(f, "invalid Base58 length"),
            Base58Error::Overflow => write!(f, "Base58 block overflow"),
            Base58Error::InvalidChecksum => write!(f, "invalid checksum"),
        }
    }
}

impl std::error::Error for Base58Error {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encode_empty() {
        assert_eq!(encode(&[]), "");
    }

    #[test]
    fn test_encode_single_byte() {
        // 1 byte -> 2 Base58 chars (PARTIAL_BLOCK_SIZES[1] = 2)
        assert_eq!(encode(&[0x00]).len(), 2);
    }

    #[test]
    fn test_encode_decode_roundtrip() {
        let test_data: Vec<Vec<u8>> = vec![
            vec![],
            vec![0u8],
            vec![0u8; 8],
            vec![0xFF; 8],
            vec![1, 2, 3, 4, 5, 6, 7, 8],
            vec![0u8; 69], // Monero address length
        ];

        for data in test_data {
            let encoded = encode(&data);
            let decoded = decode(&encoded).unwrap();
            assert_eq!(data, decoded, "roundtrip failed for {:?}", data);
        }
    }

    #[test]
    fn test_encode_8_bytes() {
        // 8 bytes should produce 11 Base58 chars
        let data = [0x00; 8];
        let encoded = encode(&data);
        assert_eq!(encoded.len(), 11);
    }

    #[test]
    fn test_decode_invalid_char() {
        // 11 chars = one valid block length, but '0' is not in Base58 alphabet
        let result = decode("11111110111");
        assert!(matches!(result, Err(Base58Error::InvalidCharacter('0'))));
    }

    #[test]
    fn test_known_monero_address_encoding() {
        // 69 bytes: prefix(1) + spend_pubkey(32) + view_pubkey(32) + checksum(4)
        // 8 full blocks (88 chars) + 5-byte partial (7 chars) = 95 chars
        let data = vec![0x12; 69];
        let encoded = encode(&data);
        assert_eq!(encoded.len(), 95);
    }

    #[test]
    fn test_encode_block_no_overflow() {
        // 8 bytes max value should fit in 11 Base58 chars
        let max_8_bytes = [0xFF; 8];
        let encoded = encode_block(&max_8_bytes, 11);
        assert_eq!(encoded.len(), 11);
        // If this doesn't panic in debug mode, we're good
    }
}
