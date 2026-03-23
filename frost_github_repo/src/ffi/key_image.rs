//! Key image FFI functions

#![allow(non_snake_case)]

use crate::ffi::error::*;
use crate::frost::ParticipantId;
use crate::monero::MoneroPublicKey;
use crate::crypto::key_image::{
    compute_partial_key_image, aggregate_key_images, PartialKeyImage,
    compute_partial_commitment_key_image, aggregate_commitment_key_images,
    PartialCommitmentKeyImage, divide_by_eight,
};
use crate::crypto::hash_to_point::hash_to_point;

use curve25519_dalek::edwards::CompressedEdwardsY;
use curve25519_dalek::scalar::Scalar;

/// Compute Hp(P) — hash a public key to a curve point
///
/// This is Monero's hash_to_ec: keccak256 → Elligator → ×8 cofactor
#[no_mangle]
pub unsafe extern "C" fn ffi_compute_hp(
    pubkey: *const u8, // 32 bytes compressed Edwards Y
    hp_out: *mut u8,   // 32 bytes output
) -> i32 {
    if pubkey.is_null() || hp_out.is_null() {
        return FFI_ERR_NULL_PTR;
    }

    let mut pk_bytes = [0u8; 32];
    std::ptr::copy_nonoverlapping(pubkey, pk_bytes.as_mut_ptr(), 32);

    let hp = hash_to_point(pk_bytes);
    let hp_compressed = hp.compress().to_bytes();
    std::ptr::copy_nonoverlapping(hp_compressed.as_ptr(), hp_out, 32);

    FFI_OK
}

/// Compute partial key image: Iᵢ = λᵢ · sᵢ · Hp(P)
///
/// Lagrange coefficient and Hp(P) are computed internally.
#[no_mangle]
pub unsafe extern "C" fn ffi_partial_key_image(
    secret_share: *const u8,        // 32 bytes
    participant_id: u16,
    all_participant_ids: *const u16,
    num_participants: usize,
    pubkey: *const u8, // 32 bytes (P, used as MoneroPublicKey)
    partial_out: *mut u8, // 32 bytes output
) -> i32 {
    if secret_share.is_null()
        || all_participant_ids.is_null()
        || pubkey.is_null()
        || partial_out.is_null()
    {
        return FFI_ERR_NULL_PTR;
    }

    let mut share_bytes = [0u8; 32];
    std::ptr::copy_nonoverlapping(secret_share, share_bytes.as_mut_ptr(), 32);
    let share = Scalar::from_bytes_mod_order(share_bytes);

    let mut pk_bytes = [0u8; 32];
    std::ptr::copy_nonoverlapping(pubkey, pk_bytes.as_mut_ptr(), 32);
    let pk = MoneroPublicKey(pk_bytes);

    let ids_slice = std::slice::from_raw_parts(all_participant_ids, num_participants);
    let all_ids: Vec<ParticipantId> = ids_slice.iter().map(|&id| ParticipantId(id)).collect();
    let pid = ParticipantId(participant_id);

    // Function does Lagrange + Hp internally
    let partial_point = compute_partial_key_image(&share, pid, &all_ids, &pk);
    let partial_bytes = partial_point.compress().to_bytes();

    std::ptr::copy_nonoverlapping(partial_bytes.as_ptr(), partial_out, 32);
    FFI_OK
}

/// Aggregate partial key images into full key image
///
/// Returns KeyImage directly (not Result). Caller must ensure num_partials > 0.
#[no_mangle]
pub unsafe extern "C" fn ffi_aggregate_key_images(
    partials: *const u8,         // num_partials * 32 bytes
    participant_ids: *const u16,
    num_partials: usize,
    key_image_out: *mut u8, // 32 bytes output
) -> i32 {
    if partials.is_null() || participant_ids.is_null() || key_image_out.is_null() {
        return FFI_ERR_NULL_PTR;
    }
    if num_partials == 0 {
        return FFI_ERR_INVALID_LEN;
    }

    let partials_slice = std::slice::from_raw_parts(partials, num_partials * 32);
    let ids_slice = std::slice::from_raw_parts(participant_ids, num_partials);

    let partial_images: Result<Vec<PartialKeyImage>, i32> = (0..num_partials)
        .map(|i| {
            let mut bytes = [0u8; 32];
            bytes.copy_from_slice(&partials_slice[i * 32..(i + 1) * 32]);
            let point = CompressedEdwardsY(bytes)
                .decompress()
                .ok_or(FFI_ERR_INVALID_DATA)?;
            Ok(PartialKeyImage::new(ParticipantId(ids_slice[i]), point))
        })
        .collect();

    let partial_images = match partial_images {
        Ok(p) => p,
        Err(e) => return e,
    };

    // Returns KeyImage directly (panics on empty, guarded above)
    let key_image = aggregate_key_images(&partial_images);

    // KeyImage(pub [u8; 32])
    std::ptr::copy_nonoverlapping(key_image.0.as_ptr(), key_image_out, 32);
    FFI_OK
}

/// Compute partial commitment key image: Dᵢ = λᵢ · zᵢ · Hp(P)
#[no_mangle]
pub unsafe extern "C" fn ffi_partial_commitment_key_image(
    z_share: *const u8, // 32 bytes
    participant_id: u16,
    all_participant_ids: *const u16,
    num_participants: usize,
    pubkey: *const u8,   // 32 bytes (P, as MoneroPublicKey)
    partial_out: *mut u8, // 32 bytes output
) -> i32 {
    if z_share.is_null()
        || all_participant_ids.is_null()
        || pubkey.is_null()
        || partial_out.is_null()
    {
        return FFI_ERR_NULL_PTR;
    }

    let mut z_bytes = [0u8; 32];
    std::ptr::copy_nonoverlapping(z_share, z_bytes.as_mut_ptr(), 32);
    let z = Scalar::from_bytes_mod_order(z_bytes);

    let mut pk_bytes = [0u8; 32];
    std::ptr::copy_nonoverlapping(pubkey, pk_bytes.as_mut_ptr(), 32);
    let pk = MoneroPublicKey(pk_bytes);

    let ids_slice = std::slice::from_raw_parts(all_participant_ids, num_participants);
    let all_ids: Vec<ParticipantId> = ids_slice.iter().map(|&id| ParticipantId(id)).collect();
    let pid = ParticipantId(participant_id);

    let partial_point = compute_partial_commitment_key_image(&z, pid, &all_ids, &pk);
    let partial_bytes = partial_point.compress().to_bytes();

    std::ptr::copy_nonoverlapping(partial_bytes.as_ptr(), partial_out, 32);
    FFI_OK
}

/// Aggregate partial commitment key images
///
/// Returns Result (unlike regular key images).
#[no_mangle]
pub unsafe extern "C" fn ffi_aggregate_commitment_key_images(
    partials: *const u8,         // num_partials * 32 bytes
    participant_ids: *const u16,
    num_partials: usize,
    commitment_ki_out: *mut u8, // 32 bytes output
) -> i32 {
    if partials.is_null() || participant_ids.is_null() || commitment_ki_out.is_null() {
        return FFI_ERR_NULL_PTR;
    }
    if num_partials == 0 {
        return FFI_ERR_INVALID_LEN;
    }

    let partials_slice = std::slice::from_raw_parts(partials, num_partials * 32);
    let ids_slice = std::slice::from_raw_parts(participant_ids, num_partials);

    let partial_images: Result<Vec<PartialCommitmentKeyImage>, i32> = (0..num_partials)
        .map(|i| {
            let mut bytes = [0u8; 32];
            bytes.copy_from_slice(&partials_slice[i * 32..(i + 1) * 32]);
            let point = CompressedEdwardsY(bytes)
                .decompress()
                .ok_or(FFI_ERR_INVALID_DATA)?;
            Ok(PartialCommitmentKeyImage::new(
                ParticipantId(ids_slice[i]),
                point,
            ))
        })
        .collect();

    let partial_images = match partial_images {
        Ok(p) => p,
        Err(e) => return e,
    };

    // Returns Result<CommitmentKeyImage, CommitmentKeyImageError>
    let cki = match aggregate_commitment_key_images(&partial_images) {
        Ok(cki) => cki,
        Err(_) => return FFI_ERR_CRYPTO_FAILED,
    };

    // CommitmentKeyImage(pub [u8; 32])
    std::ptr::copy_nonoverlapping(cki.as_bytes().as_ptr(), commitment_ki_out, 32);
    FFI_OK
}

/// Divide a point by 8 (cofactor): D_8 = D / 8
#[no_mangle]
pub unsafe extern "C" fn ffi_divide_by_eight(
    point_in: *const u8, // 32 bytes
    point_out: *mut u8,  // 32 bytes
) -> i32 {
    if point_in.is_null() || point_out.is_null() {
        return FFI_ERR_NULL_PTR;
    }

    let mut bytes = [0u8; 32];
    std::ptr::copy_nonoverlapping(point_in, bytes.as_mut_ptr(), 32);

    let point = match CompressedEdwardsY(bytes).decompress() {
        Some(p) => p,
        None => return FFI_ERR_INVALID_DATA,
    };

    let result = divide_by_eight(&point);
    let result_bytes = result.compress().to_bytes();
    std::ptr::copy_nonoverlapping(result_bytes.as_ptr(), point_out, 32);

    FFI_OK
}
