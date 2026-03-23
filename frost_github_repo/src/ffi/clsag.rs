//! CLSAG FFI: nonce generation, challenge chain, partial response, signature, verify

#![allow(non_snake_case)]

use crate::ffi::error::*;
use crate::ffi::handles::*;
use crate::frost::ParticipantId;
use crate::clsag::nonce::{NonceSecrets, NonceCommitment, AggregatedNonceCommitment};
use crate::clsag::aggregation::AggregationCoefficients;
use crate::clsag::challenge::compute_challenge_chain;
use crate::clsag::response::{
    compute_partial_response, aggregate_responses, SigningSecrets, PartialResponse,
};
use crate::clsag::types::{ClsagContext, ClsagSignature, RingMember};
use crate::clsag::single::clsag_verify;
use crate::crypto::hash_to_point::hash_to_point;

use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use rand_chacha::ChaCha20Rng;
use rand::SeedableRng;

// ============================================================================
// Helpers
// ============================================================================

fn rng_from_entropy(entropy: &[u8; 32]) -> ChaCha20Rng {
    ChaCha20Rng::from_seed(*entropy)
}

unsafe fn parse_scalar(ptr: *const u8) -> Scalar {
    let mut bytes = [0u8; 32];
    std::ptr::copy_nonoverlapping(ptr, bytes.as_mut_ptr(), 32);
    Scalar::from_bytes_mod_order(bytes)
}

unsafe fn parse_point(ptr: *const u8) -> Result<EdwardsPoint, i32> {
    let mut bytes = [0u8; 32];
    std::ptr::copy_nonoverlapping(ptr, bytes.as_mut_ptr(), 32);
    CompressedEdwardsY(bytes)
        .decompress()
        .ok_or(FFI_ERR_INVALID_DATA)
}

unsafe fn parse_ring(ring_ptr: *const u8, ring_size: usize) -> Result<Vec<RingMember>, i32> {
    let ring_slice = std::slice::from_raw_parts(ring_ptr, ring_size * 64);
    (0..ring_size)
        .map(|i| {
            let mut pk = [0u8; 32];
            let mut cm = [0u8; 32];
            pk.copy_from_slice(&ring_slice[i * 64..i * 64 + 32]);
            cm.copy_from_slice(&ring_slice[i * 64 + 32..i * 64 + 64]);
            Ok(RingMember {
                public_key: CompressedEdwardsY(pk)
                    .decompress()
                    .ok_or(FFI_ERR_INVALID_DATA)?,
                commitment: CompressedEdwardsY(cm)
                    .decompress()
                    .ok_or(FFI_ERR_INVALID_DATA)?,
            })
        })
        .collect()
}

unsafe fn parse_context(
    message: *const u8,
    ring: *const u8,
    ring_size: usize,
    real_index: usize,
    c_offset: *const u8,
) -> Result<ClsagContext, i32> {
    let mut msg = [0u8; 32];
    std::ptr::copy_nonoverlapping(message, msg.as_mut_ptr(), 32);

    let ring_members = parse_ring(ring, ring_size)?;

    let c_offset_point = parse_point(c_offset)?;

    Ok(ClsagContext {
        message: msg,
        ring: ring_members,
        real_index,
        C_offset: c_offset_point,
    })
}

// ============================================================================
// Nonce Generation
// ============================================================================

/// Generate nonce secrets and commitment
///
/// The nonce secrets are stored in a handle table (consumed during signing).
/// The commitment (130 bytes) is returned for broadcasting.
#[no_mangle]
pub unsafe extern "C" fn ffi_nonce_generate(
    participant_id: u16,
    pubkey: *const u8,          // 32 bytes (P — for computing Hp(P))
    entropy: *const u8,         // 32 bytes (seed for ChaCha20)
    nonce_handle_out: *mut u64,
    commitment_out: *mut u8,    // 130 bytes
) -> i32 {
    if pubkey.is_null() || entropy.is_null()
        || nonce_handle_out.is_null() || commitment_out.is_null()
    {
        return FFI_ERR_NULL_PTR;
    }

    let mut entropy_arr = [0u8; 32];
    std::ptr::copy_nonoverlapping(entropy, entropy_arr.as_mut_ptr(), 32);
    let mut rng = rng_from_entropy(&entropy_arr);

    let mut pk_bytes = [0u8; 32];
    std::ptr::copy_nonoverlapping(pubkey, pk_bytes.as_mut_ptr(), 32);

    // Hp(P): hash_to_point takes raw [u8; 32]
    let hp = hash_to_point(pk_bytes);

    let pid = ParticipantId(participant_id);
    let secrets = NonceSecrets::generate(&mut rng);
    let commitment = secrets.commit(pid, &ED25519_BASEPOINT_POINT, &hp);

    let handle = store_nonce(secrets);
    *nonce_handle_out = handle;

    let commitment_bytes = commitment.to_bytes();
    std::ptr::copy_nonoverlapping(commitment_bytes.as_ptr(), commitment_out, 130);

    FFI_OK
}

/// Aggregate nonce commitments
///
/// Input: num_commitments * 130 bytes (serialized NonceCommitments)
/// Output: serialized AggregatedNonceCommitment (variable length)
#[no_mangle]
pub unsafe extern "C" fn ffi_nonce_aggregate(
    commitments: *const u8,       // num_commitments * 130 bytes
    num_commitments: usize,
    aggregated_out: *mut u8,
    aggregated_out_len: *mut usize,
) -> i32 {
    if commitments.is_null() || aggregated_out.is_null() || aggregated_out_len.is_null() {
        return FFI_ERR_NULL_PTR;
    }

    let commits_slice = std::slice::from_raw_parts(commitments, num_commitments * 130);

    let parsed: Result<Vec<NonceCommitment>, ()> = (0..num_commitments)
        .map(|i| NonceCommitment::from_bytes(&commits_slice[i * 130..(i + 1) * 130]))
        .collect();

    let parsed = match parsed {
        Ok(p) => p,
        Err(_) => return FFI_ERR_INVALID_DATA,
    };

    let aggregated = match AggregatedNonceCommitment::aggregate(&parsed) {
        Ok(a) => a,
        Err(_) => return FFI_ERR_CRYPTO_FAILED,
    };

    let agg_bytes = aggregated.to_bytes();
    if agg_bytes.len() > *aggregated_out_len {
        *aggregated_out_len = agg_bytes.len();
        return FFI_ERR_BUFFER_TOO_SMALL;
    }

    std::ptr::copy_nonoverlapping(agg_bytes.as_ptr(), aggregated_out, agg_bytes.len());
    *aggregated_out_len = agg_bytes.len();
    FFI_OK
}

/// Free a nonce handle (if signing was aborted)
#[no_mangle]
pub unsafe extern "C" fn ffi_nonce_free(handle: u64) -> i32 {
    match take_nonce(handle) {
        Some(_) => FFI_OK,
        None => FFI_ERR_HANDLE_NOT_FOUND,
    }
}

// ============================================================================
// Binding Coefficient
// ============================================================================

/// Compute binding coefficient (rho) from aggregated nonce and message
///
/// Must be called before `ffi_compute_partial_response`.
/// `ffi_compute_challenge_chain` computes this internally, but partial response
/// callers need it separately.
#[no_mangle]
pub unsafe extern "C" fn ffi_compute_binding_coefficient(
    aggregated_nonce: *const u8,
    aggregated_nonce_len: usize,
    message: *const u8,              // 32 bytes
    binding_coeff_out: *mut u8,      // 32 bytes output
) -> i32 {
    if aggregated_nonce.is_null() || message.is_null() || binding_coeff_out.is_null() {
        return FFI_ERR_NULL_PTR;
    }

    let agg_slice = std::slice::from_raw_parts(aggregated_nonce, aggregated_nonce_len);
    let agg_nonce = match AggregatedNonceCommitment::from_bytes(agg_slice) {
        Ok(n) => n,
        Err(_) => return FFI_ERR_INVALID_DATA,
    };

    let mut msg = [0u8; 32];
    std::ptr::copy_nonoverlapping(message, msg.as_mut_ptr(), 32);

    let rho = agg_nonce.binding_coefficient(&msg);
    std::ptr::copy_nonoverlapping(rho.as_bytes().as_ptr(), binding_coeff_out, 32);

    FFI_OK
}

// ============================================================================
// Aggregation Coefficients
// ============================================================================

/// Compute aggregation coefficients mu_P, mu_C
///
/// Takes (ctx, I, D/8). Returns Self directly (no Result).
#[no_mangle]
pub unsafe extern "C" fn ffi_compute_aggregation_coefficients(
    message: *const u8,             // 32 bytes
    ring: *const u8,                // ring_size * 64 bytes
    ring_size: usize,
    real_index: usize,
    c_offset: *const u8,            // 32 bytes
    key_image: *const u8,           // 32 bytes (I)
    commitment_ki_div8: *const u8,  // 32 bytes (D/8)
    mu_P_out: *mut u8,              // 32 bytes
    mu_C_out: *mut u8,              // 32 bytes
) -> i32 {
    if message.is_null() || ring.is_null() || c_offset.is_null()
        || key_image.is_null() || commitment_ki_div8.is_null()
        || mu_P_out.is_null() || mu_C_out.is_null()
    {
        return FFI_ERR_NULL_PTR;
    }

    let ctx = match parse_context(message, ring, ring_size, real_index, c_offset) {
        Ok(c) => c,
        Err(e) => return e,
    };

    let I = match parse_point(key_image) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let D_8 = match parse_point(commitment_ki_div8) {
        Ok(p) => p,
        Err(e) => return e,
    };

    // Returns Self directly (no Result)
    let coeffs = AggregationCoefficients::compute(&ctx, &I, &D_8);

    let mu_p_bytes = coeffs.mu_P.to_bytes();
    let mu_c_bytes = coeffs.mu_C.to_bytes();

    std::ptr::copy_nonoverlapping(mu_p_bytes.as_ptr(), mu_P_out, 32);
    std::ptr::copy_nonoverlapping(mu_c_bytes.as_ptr(), mu_C_out, 32);

    FFI_OK
}

// ============================================================================
// Challenge Chain
// ============================================================================

/// Compute the CLSAG challenge chain
///
/// # Arguments
/// - `aggregated_nonce`: serialized AggregatedNonceCommitment
/// - `key_image`: I (32 bytes)
/// - `commitment_key_image`: D full (NOT /8) — 32 bytes
/// - `mu_P`, `mu_C`: aggregation coefficients (each 32 bytes)
/// - `entropy`: 32 bytes for decoy RNG
///
/// # Outputs
/// - `c1_out`: 32 bytes (first challenge)
/// - `c_l_out`: 32 bytes (challenge at real index — needed for partial response)
/// - `decoy_responses_out`: (ring_size - 1) * 34 bytes: [index: u16 LE][scalar: 32] per decoy
/// - `decoy_responses_out_len`: in: buffer size, out: bytes written
#[no_mangle]
pub unsafe extern "C" fn ffi_compute_challenge_chain(
    // Context
    message: *const u8,
    ring: *const u8,
    ring_size: usize,
    real_index: usize,
    c_offset: *const u8,
    // Aggregated nonce
    aggregated_nonce: *const u8,
    aggregated_nonce_len: usize,
    // Coefficients
    mu_P: *const u8,
    mu_C: *const u8,
    // Key images
    key_image: *const u8,            // I
    commitment_key_image: *const u8, // D full (NOT /8)
    // RNG
    entropy: *const u8,              // 32 bytes
    // Outputs
    c1_out: *mut u8,                 // 32 bytes
    c_l_out: *mut u8,                // 32 bytes
    decoy_responses_out: *mut u8,    // (ring_size-1) * 34 bytes: [idx:2][scalar:32]
    decoy_responses_out_len: *mut usize,
) -> i32 {
    if message.is_null() || ring.is_null() || c_offset.is_null()
        || aggregated_nonce.is_null() || mu_P.is_null() || mu_C.is_null()
        || key_image.is_null() || commitment_key_image.is_null()
        || entropy.is_null() || c1_out.is_null() || c_l_out.is_null()
        || decoy_responses_out.is_null() || decoy_responses_out_len.is_null()
    {
        return FFI_ERR_NULL_PTR;
    }

    let ctx = match parse_context(message, ring, ring_size, real_index, c_offset) {
        Ok(c) => c,
        Err(e) => return e,
    };

    // Parse aggregated nonce
    let agg_nonce_slice = std::slice::from_raw_parts(aggregated_nonce, aggregated_nonce_len);
    let agg_nonce = match AggregatedNonceCommitment::from_bytes(agg_nonce_slice) {
        Ok(n) => n,
        Err(_) => return FFI_ERR_INVALID_DATA,
    };

    // Compute binding coefficient and combined nonces
    let binding_coeff = agg_nonce.binding_coefficient(&ctx.message);
    let (aG, aH) = agg_nonce.combined_commitments(&binding_coeff);

    let I = match parse_point(key_image) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let D = match parse_point(commitment_key_image) {
        Ok(p) => p,
        Err(e) => return e,
    };

    let coeffs = AggregationCoefficients {
        mu_P: parse_scalar(mu_P),
        mu_C: parse_scalar(mu_C),
    };

    let mut entropy_arr = [0u8; 32];
    std::ptr::copy_nonoverlapping(entropy, entropy_arr.as_mut_ptr(), 32);
    let mut rng = rng_from_entropy(&entropy_arr);

    // compute_challenge_chain(ctx, aG, aH, I, D, coeffs, rng)
    let chain = match compute_challenge_chain(&ctx, &aG, &aH, &I, &D, &coeffs, &mut rng) {
        Ok(c) => c,
        Err(_) => return FFI_ERR_CRYPTO_FAILED,
    };

    // Output c1
    let c1_bytes = chain.c1.to_bytes();
    std::ptr::copy_nonoverlapping(c1_bytes.as_ptr(), c1_out, 32);

    // Output c_l
    let c_l_bytes = chain.c_l.to_bytes();
    std::ptr::copy_nonoverlapping(c_l_bytes.as_ptr(), c_l_out, 32);

    // Output decoy responses: Vec<(usize, Scalar)> → [idx: u16 LE][scalar: 32]
    let num_decoys = chain.decoy_responses.len();
    let decoy_total = num_decoys * 34;
    if decoy_total > *decoy_responses_out_len {
        *decoy_responses_out_len = decoy_total;
        return FFI_ERR_BUFFER_TOO_SMALL;
    }

    for (i, (idx, s)) in chain.decoy_responses.iter().enumerate() {
        let offset = i * 34;
        let idx_bytes = (*idx as u16).to_le_bytes();
        std::ptr::copy_nonoverlapping(idx_bytes.as_ptr(), decoy_responses_out.add(offset), 2);
        let s_bytes = s.to_bytes();
        std::ptr::copy_nonoverlapping(s_bytes.as_ptr(), decoy_responses_out.add(offset + 2), 32);
    }
    *decoy_responses_out_len = decoy_total;

    FFI_OK
}

// ============================================================================
// Partial Response
// ============================================================================

/// Compute partial response for threshold CLSAG
///
/// Lagrange coefficient is computed internally — pass raw shares.
/// Nonce handle is consumed (single-use).
#[no_mangle]
pub unsafe extern "C" fn ffi_compute_partial_response(
    nonce_handle: u64,
    binding_coeff: *const u8,        // 32 bytes (ρ)
    challenge: *const u8,            // 32 bytes (c[l])
    mu_P: *const u8,                 // 32 bytes
    mu_C: *const u8,                 // 32 bytes
    spend_share: *const u8,          // 32 bytes (raw sᵢ, NOT pre-multiplied)
    z_share: *const u8,              // 32 bytes (raw zᵢ, NOT pre-multiplied)
    participant_id: u16,
    all_participant_ids: *const u16,
    num_participants: usize,
    response_out: *mut u8,           // 32 bytes
) -> i32 {
    if binding_coeff.is_null() || challenge.is_null() || mu_P.is_null() || mu_C.is_null()
        || spend_share.is_null() || z_share.is_null()
        || all_participant_ids.is_null() || response_out.is_null()
    {
        return FFI_ERR_NULL_PTR;
    }

    // Take nonce (consumed during signing — single use)
    let nonce_secrets = match take_nonce(nonce_handle) {
        Some(n) => n,
        None => return FFI_ERR_HANDLE_NOT_FOUND,
    };

    let rho = parse_scalar(binding_coeff);
    let c = parse_scalar(challenge);
    let mu_p = parse_scalar(mu_P);
    let mu_c = parse_scalar(mu_C);
    let spend = parse_scalar(spend_share);
    let z = parse_scalar(z_share);

    let ids_slice = std::slice::from_raw_parts(all_participant_ids, num_participants);
    let all_ids: Vec<ParticipantId> = ids_slice.iter().map(|&id| ParticipantId(id)).collect();
    let pid = ParticipantId(participant_id);

    let coeffs = AggregationCoefficients {
        mu_P: mu_p,
        mu_C: mu_c,
    };
    let secrets = SigningSecrets::new(spend, z);

    // 7 args — applies Lagrange internally
    let partial = compute_partial_response(
        &nonce_secrets,
        &rho,
        &c,
        &coeffs,
        &secrets,
        pid,
        &all_ids,
    );

    let response_bytes = partial.response.to_bytes();
    std::ptr::copy_nonoverlapping(response_bytes.as_ptr(), response_out, 32);

    FFI_OK
}

/// Aggregate partial responses into s[l]
#[no_mangle]
pub unsafe extern "C" fn ffi_aggregate_responses(
    partial_responses: *const u8, // num_partials * 32 bytes
    participant_ids: *const u16,
    num_partials: usize,
    s_real_out: *mut u8, // 32 bytes
) -> i32 {
    if partial_responses.is_null() || participant_ids.is_null() || s_real_out.is_null() {
        return FFI_ERR_NULL_PTR;
    }
    if num_partials == 0 {
        return FFI_ERR_INVALID_LEN;
    }

    let responses_slice = std::slice::from_raw_parts(partial_responses, num_partials * 32);
    let ids_slice = std::slice::from_raw_parts(participant_ids, num_partials);

    let partials: Vec<PartialResponse> = (0..num_partials)
        .map(|i| {
            let mut bytes = [0u8; 32];
            bytes.copy_from_slice(&responses_slice[i * 32..(i + 1) * 32]);
            PartialResponse {
                participant_id: ParticipantId(ids_slice[i]),
                response: Scalar::from_bytes_mod_order(bytes),
            }
        })
        .collect();

    let s_real = match aggregate_responses(&partials) {
        Ok(s) => s,
        Err(_) => return FFI_ERR_CRYPTO_FAILED,
    };

    let s_bytes = s_real.to_bytes();
    std::ptr::copy_nonoverlapping(s_bytes.as_ptr(), s_real_out, 32);
    FFI_OK
}

// ============================================================================
// Signature Assembly
// ============================================================================

/// Assemble final CLSAG signature
///
/// # Arguments
/// - `s_real`: aggregated partial response (32 bytes)
/// - `decoy_responses`: from challenge chain — (ring_size-1) * 34 bytes [idx:2][scalar:32]
/// - `num_decoys`: ring_size - 1
/// - `c1`: first challenge (32 bytes)
/// - `D`: commitment key image D/8 (32 bytes)
/// - `I`: key image (32 bytes) — stored in struct, NOT in output bytes
/// - `ring_size`: total ring members
/// - `real_index`: index of real input
///
/// # Output
/// Signature bytes: s[] || c1 || D (ring_size * 32 + 64 bytes, NO I)
#[no_mangle]
pub unsafe extern "C" fn ffi_assemble_signature(
    s_real: *const u8,
    decoy_responses: *const u8,  // (ring_size-1) * 34 bytes [idx:2][scalar:32]
    num_decoys: usize,
    c1: *const u8,
    D: *const u8,                // D/8
    I: *const u8,                // key image (in struct, not serialized)
    ring_size: usize,
    real_index: usize,
    signature_out: *mut u8,
    signature_out_len: *mut usize,
) -> i32 {
    if s_real.is_null() || decoy_responses.is_null() || c1.is_null()
        || D.is_null() || I.is_null()
        || signature_out.is_null() || signature_out_len.is_null()
    {
        return FFI_ERR_NULL_PTR;
    }

    if real_index >= ring_size || num_decoys != ring_size - 1 {
        return FFI_ERR_INVALID_DATA;
    }

    // Build s vector
    let mut s = vec![Scalar::ZERO; ring_size];

    // Real response
    s[real_index] = parse_scalar(s_real);

    // Decoy responses: [idx: u16 LE][scalar: 32] per decoy
    let decoy_slice = std::slice::from_raw_parts(decoy_responses, num_decoys * 34);
    for i in 0..num_decoys {
        let offset = i * 34;
        let idx = u16::from_le_bytes([decoy_slice[offset], decoy_slice[offset + 1]]) as usize;
        if idx >= ring_size || idx == real_index {
            return FFI_ERR_INVALID_DATA;
        }
        let mut scalar_bytes = [0u8; 32];
        scalar_bytes.copy_from_slice(&decoy_slice[offset + 2..offset + 34]);
        s[idx] = Scalar::from_bytes_mod_order(scalar_bytes);
    }

    let c1_scalar = parse_scalar(c1);
    let D_point = match parse_point(D) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let I_point = match parse_point(I) {
        Ok(p) => p,
        Err(e) => return e,
    };

    let sig = ClsagSignature {
        s,
        c1: c1_scalar,
        I: I_point,
        D: D_point,
    };

    // to_bytes(): s[] || c1 || D — NO I
    let sig_bytes = sig.to_bytes();

    if sig_bytes.len() > *signature_out_len {
        *signature_out_len = sig_bytes.len();
        return FFI_ERR_BUFFER_TOO_SMALL;
    }

    std::ptr::copy_nonoverlapping(sig_bytes.as_ptr(), signature_out, sig_bytes.len());
    *signature_out_len = sig_bytes.len();

    FFI_OK
}

// ============================================================================
// Verification
// ============================================================================

/// Verify a CLSAG signature
///
/// # Arguments
/// - `signature`: ring_size * 32 + 64 bytes (s[] || c1 || D — no I)
/// - `key_image`: 32 bytes (I — passed separately, Monero format)
/// - `ring_size`: number of ring members
/// - `message`: 32 bytes
/// - `ring`: ring_size * 64 bytes (pk || commitment per member)
/// - `c_offset`: 32 bytes (pseudo output commitment)
///
/// # Returns
/// 1 = valid, 0 = invalid, negative = error
#[no_mangle]
pub unsafe extern "C" fn ffi_clsag_verify(
    signature: *const u8,
    ring_size: usize,
    key_image: *const u8,   // 32 bytes (I, separate from signature)
    message: *const u8,
    ring: *const u8,
    c_offset: *const u8,
) -> i32 {
    if signature.is_null() || key_image.is_null() || message.is_null()
        || ring.is_null() || c_offset.is_null()
    {
        return FFI_ERR_NULL_PTR;
    }

    let sig_len = ring_size * 32 + 64; // s[] + c1 + D (no I)
    let sig_slice = std::slice::from_raw_parts(signature, sig_len);

    // Parse I separately
    let I = match parse_point(key_image) {
        Ok(p) => p,
        Err(e) => return e,
    };

    // Parse signature (I passed in, not parsed from bytes)
    let sig = match ClsagSignature::from_bytes(sig_slice, ring_size, I) {
        Ok(s) => s,
        Err(_) => return FFI_ERR_INVALID_DATA,
    };

    // Build context (real_index not used in verify)
    let ctx = match parse_context(message, ring, ring_size, 0, c_offset) {
        Ok(c) => c,
        Err(e) => return e,
    };

    if clsag_verify(&ctx, &sig) {
        1
    } else {
        0
    }
}
