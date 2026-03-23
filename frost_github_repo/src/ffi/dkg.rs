//! DKG FFI functions
//!
//! Variable-length package data uses length-prefixed format:
//! [pkg_len: u32 LE][pkg_bytes] repeated for each package.

#![allow(non_snake_case)]

use crate::ffi::error::*;
use crate::ffi::handles::*;
use crate::keygen::{dkg_round1, dkg_round2, dkg_finalize, Round1Package, Round2Package};
use crate::frost::ParticipantId;

use rand_chacha::ChaCha20Rng;
use rand::SeedableRng;

fn rng_from_entropy(entropy: *const u8) -> ChaCha20Rng {
    let mut seed = [0u8; 32];
    unsafe { std::ptr::copy_nonoverlapping(entropy, seed.as_mut_ptr(), 32) };
    ChaCha20Rng::from_seed(seed)
}

/// Parse length-prefixed packages from a flat buffer.
/// Format: [len: u32 LE][data: len bytes] repeated.
fn parse_length_prefixed(buf: &[u8], count: usize) -> Result<Vec<Vec<u8>>, i32> {
    let mut offset = 0;
    let mut result = Vec::with_capacity(count);
    for _ in 0..count {
        if offset + 4 > buf.len() {
            return Err(FFI_ERR_INVALID_LEN);
        }
        let len =
            u32::from_le_bytes([buf[offset], buf[offset + 1], buf[offset + 2], buf[offset + 3]])
                as usize;
        offset += 4;
        if offset + len > buf.len() {
            return Err(FFI_ERR_INVALID_LEN);
        }
        result.push(buf[offset..offset + len].to_vec());
        offset += len;
    }
    Ok(result)
}

/// Write length-prefixed packages to a flat buffer.
/// Returns total bytes written, or FFI_ERR_BUFFER_TOO_SMALL.
unsafe fn write_length_prefixed(
    packages: &[Vec<u8>],
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    let total: usize = packages.iter().map(|p| 4 + p.len()).sum();
    if total > *out_len {
        *out_len = total;
        return FFI_ERR_BUFFER_TOO_SMALL;
    }

    let mut offset = 0;
    for pkg in packages {
        let len_bytes = (pkg.len() as u32).to_le_bytes();
        std::ptr::copy_nonoverlapping(len_bytes.as_ptr(), out.add(offset), 4);
        offset += 4;
        std::ptr::copy_nonoverlapping(pkg.as_ptr(), out.add(offset), pkg.len());
        offset += pkg.len();
    }
    *out_len = total;
    FFI_OK
}

/// DKG Round 1: Generate commitment
///
/// # Returns
/// - `state_handle_out`: opaque handle for round 2 (DO NOT share)
/// - `package_out`: serialized Round1Package to broadcast
/// - `package_out_len`: in: buffer size, out: bytes written
#[no_mangle]
pub unsafe extern "C" fn ffi_dkg_round1(
    participant_id: u16,
    threshold: u16,
    num_participants: u16,
    entropy: *const u8, // 32 bytes
    state_handle_out: *mut u64,
    package_out: *mut u8,
    package_out_len: *mut usize,
) -> i32 {
    if entropy.is_null()
        || state_handle_out.is_null()
        || package_out.is_null()
        || package_out_len.is_null()
    {
        return FFI_ERR_NULL_PTR;
    }

    let mut rng = rng_from_entropy(entropy);
    let pid = ParticipantId(participant_id);

    let (state, pkg) = match dkg_round1(pid, threshold, num_participants, &mut rng) {
        Ok(r) => r,
        Err(_) => return FFI_ERR_CRYPTO_FAILED,
    };

    let pkg_bytes = match pkg.serialize() {
        Ok(b) => b,
        Err(_) => return FFI_ERR_CRYPTO_FAILED,
    };

    if pkg_bytes.len() > *package_out_len {
        *package_out_len = pkg_bytes.len();
        return FFI_ERR_BUFFER_TOO_SMALL;
    }

    std::ptr::copy_nonoverlapping(pkg_bytes.as_ptr(), package_out, pkg_bytes.len());
    *package_out_len = pkg_bytes.len();
    *state_handle_out = store_dkg_r1(state);

    FFI_OK
}

/// DKG Round 2: Process round 1 packages
///
/// # Arguments
/// - `r1_packages_buf`: length-prefixed serialized Round1Packages (all participants incl self)
/// - `r1_buf_len`: total byte length of r1_packages_buf
/// - `r1_count`: number of packages
///
/// # Returns
/// - `state_handle_out`: opaque handle for finalize
/// - `r2_packages_out`: length-prefixed serialized Round2Packages
/// - `r2_packages_out_len`: in: buffer size, out: bytes written
#[no_mangle]
pub unsafe extern "C" fn ffi_dkg_round2(
    state_handle: u64,
    r1_packages_buf: *const u8,
    r1_buf_len: usize,
    r1_count: usize,
    state_handle_out: *mut u64,
    r2_packages_out: *mut u8,
    r2_packages_out_len: *mut usize,
) -> i32 {
    if r1_packages_buf.is_null()
        || state_handle_out.is_null()
        || r2_packages_out.is_null()
        || r2_packages_out_len.is_null()
    {
        return FFI_ERR_NULL_PTR;
    }

    let state = match take_dkg_r1(state_handle) {
        Some(s) => s,
        None => return FFI_ERR_HANDLE_NOT_FOUND,
    };

    let buf = std::slice::from_raw_parts(r1_packages_buf, r1_buf_len);
    let raw_pkgs = match parse_length_prefixed(buf, r1_count) {
        Ok(p) => p,
        Err(e) => return e,
    };

    let r1_pkgs: Result<Vec<Round1Package>, _> = raw_pkgs
        .iter()
        .map(|b| Round1Package::deserialize(b))
        .collect();
    let r1_pkgs = match r1_pkgs {
        Ok(p) => p,
        Err(_) => return FFI_ERR_INVALID_DATA,
    };

    let (state2, r2_pkgs) = match dkg_round2(state, &r1_pkgs) {
        Ok(r) => r,
        Err(_) => return FFI_ERR_CRYPTO_FAILED,
    };

    // Serialize round 2 packages
    let serialized: Result<Vec<Vec<u8>>, _> = r2_pkgs.iter().map(|p| p.serialize()).collect();
    let serialized = match serialized {
        Ok(s) => s,
        Err(_) => return FFI_ERR_CRYPTO_FAILED,
    };

    let rc = write_length_prefixed(&serialized, r2_packages_out, r2_packages_out_len);
    if rc != FFI_OK {
        return rc;
    }

    *state_handle_out = store_dkg_r2(state2);
    FFI_OK
}

/// DKG Finalize: Compute key shares
///
/// # Returns
/// Result bytes: [secret_share: 32][participant_id: 2][group_pubkey: 32][threshold: 2]
///               [num_shares: 2][share_id: 2 + share_bytes: 32]...
#[no_mangle]
pub unsafe extern "C" fn ffi_dkg_finalize(
    state_handle: u64,
    r1_packages_buf: *const u8,
    r1_buf_len: usize,
    r1_count: usize,
    r2_packages_buf: *const u8,
    r2_buf_len: usize,
    r2_count: usize,
    result_out: *mut u8,
    result_out_len: *mut usize,
) -> i32 {
    if r1_packages_buf.is_null()
        || r2_packages_buf.is_null()
        || result_out.is_null()
        || result_out_len.is_null()
    {
        return FFI_ERR_NULL_PTR;
    }

    let state = match take_dkg_r2(state_handle) {
        Some(s) => s,
        None => return FFI_ERR_HANDLE_NOT_FOUND,
    };

    // Parse round 1 packages
    let r1_buf = std::slice::from_raw_parts(r1_packages_buf, r1_buf_len);
    let r1_raw = match parse_length_prefixed(r1_buf, r1_count) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let r1_pkgs: Result<Vec<Round1Package>, _> =
        r1_raw.iter().map(|b| Round1Package::deserialize(b)).collect();
    let r1_pkgs = match r1_pkgs {
        Ok(p) => p,
        Err(_) => return FFI_ERR_INVALID_DATA,
    };

    // Parse round 2 packages
    let r2_buf = std::slice::from_raw_parts(r2_packages_buf, r2_buf_len);
    let r2_raw = match parse_length_prefixed(r2_buf, r2_count) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let r2_pkgs: Result<Vec<Round2Package>, _> =
        r2_raw.iter().map(|b| Round2Package::deserialize(b)).collect();
    let r2_pkgs = match r2_pkgs {
        Ok(p) => p,
        Err(_) => return FFI_ERR_INVALID_DATA,
    };

    let result = match dkg_finalize(state, &r1_pkgs, &r2_pkgs) {
        Ok(r) => r,
        Err(_) => return FFI_ERR_CRYPTO_FAILED,
    };

    // Serialize result:
    // [secret_share: 32][participant_id: 2][group_pubkey: 32][threshold: 2]
    // [num_shares: 2][id: 2 + share: 32]...
    let num_shares = result.public_shares.len();
    let total_len = 32 + 2 + 32 + 2 + 2 + num_shares * 34;

    if total_len > *result_out_len {
        *result_out_len = total_len;
        return FFI_ERR_BUFFER_TOO_SMALL;
    }

    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&result.secret_share);
    out.extend_from_slice(&result.participant_id.0.to_le_bytes());
    out.extend_from_slice(&result.group_public_key.0);
    out.extend_from_slice(&result.threshold.to_le_bytes());
    out.extend_from_slice(&(num_shares as u16).to_le_bytes());
    for (pid, share) in &result.public_shares {
        out.extend_from_slice(&pid.0.to_le_bytes());
        out.extend_from_slice(share);
    }

    std::ptr::copy_nonoverlapping(out.as_ptr(), result_out, total_len);
    *result_out_len = total_len;

    FFI_OK
}
