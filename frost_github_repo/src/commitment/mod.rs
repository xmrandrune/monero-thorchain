//! Pedersen Commitments for Monero
//!
//! C = x·G + a·H
//!
//! FFI-ready: all public functions use byte arrays.

#![allow(non_snake_case)]

use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::VartimeMultiscalarMul;

use crate::crypto::hash_to_point::h_generator;

// ============================================================================
// CORE OPERATIONS (Internal, uses dalek types)
// ============================================================================

/// Pedersen commitment: C = x·G + a·H
#[inline]
pub fn commit_internal(blinding: &Scalar, amount: u64) -> EdwardsPoint {
    let G = ED25519_BASEPOINT_POINT;
    let H = h_generator();
    EdwardsPoint::vartime_multiscalar_mul(&[*blinding, Scalar::from(amount)], &[G, H])
}

/// Amount-only commitment: a·H (for fee verification)
#[inline]
pub fn commit_amount(amount: u64) -> EdwardsPoint {
    h_generator() * Scalar::from(amount)
}

/// Compute z = x_input - y_pseudo
#[inline]
pub fn compute_z(input_blinding: &Scalar, pseudo_blinding: &Scalar) -> Scalar {
    input_blinding - pseudo_blinding
}

// ============================================================================
// FFI SURFACE (Byte arrays for Go bridge)
// ============================================================================

/// Pedersen commitment from bytes
///
/// # Safety
/// All pointers must be valid and point to 32-byte arrays.
#[no_mangle]
pub unsafe extern "C" fn commitment_create(blinding: *const u8, amount: u64, out: *mut u8) {
    let blinding = std::slice::from_raw_parts(blinding, 32);
    let mut bf = [0u8; 32];
    bf.copy_from_slice(blinding);

    let x = Scalar::from_bytes_mod_order(bf);
    let result = commit_internal(&x, amount).compress().to_bytes();

    std::ptr::copy_nonoverlapping(result.as_ptr(), out, 32);
}

/// Compute z for CLSAG from byte arrays
///
/// z = input_blinding - pseudo_output_blinding
///
/// # Safety
/// All pointers must be valid and point to 32-byte arrays.
#[no_mangle]
pub unsafe extern "C" fn commitment_compute_z(
    input_blinding: *const u8,
    pseudo_blinding: *const u8,
    out: *mut u8,
) {
    let input = std::slice::from_raw_parts(input_blinding, 32);
    let pseudo = std::slice::from_raw_parts(pseudo_blinding, 32);

    let mut x_bytes = [0u8; 32];
    let mut y_bytes = [0u8; 32];
    x_bytes.copy_from_slice(input);
    y_bytes.copy_from_slice(pseudo);

    let x = Scalar::from_bytes_mod_order(x_bytes);
    let y = Scalar::from_bytes_mod_order(y_bytes);
    let result = (x - y).to_bytes();

    std::ptr::copy_nonoverlapping(result.as_ptr(), out, 32);
}

/// Get H generator bytes (for verification)
///
/// # Safety
/// `out` must point to a 32-byte buffer.
#[no_mangle]
pub unsafe extern "C" fn commitment_h_generator(out: *mut u8) {
    let result = h_generator().compress().to_bytes();
    std::ptr::copy_nonoverlapping(result.as_ptr(), out, 32);
}

/// Verify commitment balance: sum(inputs) == sum(outputs) + fee·H
///
/// All points are 32-byte compressed Edwards points.
///
/// # Returns
/// 1 if balanced, 0 if not, -1 if invalid point
///
/// # Safety
/// Pointers must be valid arrays of `[u8; 32]` with the given counts.
#[no_mangle]
pub unsafe extern "C" fn commitment_verify_balance(
    input_commitments: *const [u8; 32],
    input_count: usize,
    output_commitments: *const [u8; 32],
    output_count: usize,
    fee: u64,
) -> i32 {
    use curve25519_dalek::traits::Identity;

    let inputs = std::slice::from_raw_parts(input_commitments, input_count);
    let outputs = std::slice::from_raw_parts(output_commitments, output_count);

    let mut lhs = EdwardsPoint::identity();
    for input in inputs {
        match curve25519_dalek::edwards::CompressedEdwardsY(*input).decompress() {
            Some(p) => lhs += p,
            None => return -1,
        }
    }

    let mut rhs = commit_amount(fee);
    for output in outputs {
        match curve25519_dalek::edwards::CompressedEdwardsY(*output).decompress() {
            Some(p) => rhs += p,
            None => return -1,
        }
    }

    if lhs == rhs {
        1
    } else {
        0
    }
}

// ============================================================================
// BLINDING FACTOR MANAGEMENT (For transaction construction)
// ============================================================================

/// Generate balanced output blinding factors
///
/// Given sum of input blindings, generates n output blindings that sum to same value.
/// Last output is deterministic (balances the equation).
///
/// # Arguments
/// * `input_sum` — Sum of input blinding factors (32 bytes)
/// * `num_outputs` — Number of outputs
/// * `entropy` — Random bytes, 32 * (num_outputs - 1) bytes
///
/// # Returns
/// Vector of 32-byte blinding factors
pub fn generate_output_blindings(
    input_sum: &[u8; 32],
    num_outputs: usize,
    entropy: &[u8],
) -> Vec<[u8; 32]> {
    assert!(num_outputs > 0);
    assert!(entropy.len() >= 32 * (num_outputs.saturating_sub(1)));

    let target = Scalar::from_bytes_mod_order(*input_sum);
    let mut result = Vec::with_capacity(num_outputs);
    let mut running_sum = Scalar::ZERO;

    // Random blindings for all but last
    for i in 0..num_outputs - 1 {
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&entropy[i * 32..(i + 1) * 32]);
        let bf = Scalar::from_bytes_mod_order(bytes);
        running_sum += bf;
        result.push(bf.to_bytes());
    }

    // Last balances
    let last = target - running_sum;
    result.push(last.to_bytes());

    result
}

/// Generate pseudo-output blindings and z values for CLSAG
///
/// # Arguments
/// * `input_blindings` — Blinding factors of inputs being spent
/// * `output_sum` — Sum of real output blinding factors
/// * `entropy` — Random bytes, 32 * (num_inputs - 1) bytes
///
/// # Returns
/// (pseudo_blindings, z_values) — Each is Vec of 32-byte arrays
pub fn generate_pseudo_outputs(
    input_blindings: &[[u8; 32]],
    output_sum: &[u8; 32],
    entropy: &[u8],
) -> (Vec<[u8; 32]>, Vec<[u8; 32]>) {
    let n = input_blindings.len();
    assert!(n > 0);
    assert!(entropy.len() >= 32 * n.saturating_sub(1));

    let target = Scalar::from_bytes_mod_order(*output_sum);
    let mut pseudo = Vec::with_capacity(n);
    let mut z_vals = Vec::with_capacity(n);
    let mut running_sum = Scalar::ZERO;

    for i in 0..n - 1 {
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&entropy[i * 32..(i + 1) * 32]);
        let y = Scalar::from_bytes_mod_order(bytes);
        running_sum += y;

        let x = Scalar::from_bytes_mod_order(input_blindings[i]);
        let z = x - y;

        pseudo.push(y.to_bytes());
        z_vals.push(z.to_bytes());
    }

    // Last pseudo balances
    let last_y = target - running_sum;
    let last_x = Scalar::from_bytes_mod_order(input_blindings[n - 1]);
    let last_z = last_x - last_y;

    pseudo.push(last_y.to_bytes());
    z_vals.push(last_z.to_bytes());

    (pseudo, z_vals)
}

// ============================================================================
// TESTS
// ============================================================================

#[cfg(test)]
#[allow(non_snake_case)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;
    use rand::RngCore;

    #[test]
    fn test_commitment_formula() {
        // C = x·G + a·H
        let x = Scalar::from(12345u64);
        let a = 1_000_000u64;

        let C = commit_internal(&x, a);

        let G = ED25519_BASEPOINT_POINT;
        let H = h_generator();
        let expected = G * x + H * Scalar::from(a);

        assert_eq!(C, expected);
    }

    #[test]
    fn test_commitment_ffi_roundtrip() {
        let blinding = [42u8; 32];
        let amount = 1_000_000_000u64;

        let mut commitment = [0u8; 32];
        unsafe {
            commitment_create(blinding.as_ptr(), amount, commitment.as_mut_ptr());
        }

        // Should decompress
        let point = curve25519_dalek::edwards::CompressedEdwardsY(commitment).decompress();
        assert!(point.is_some());
    }

    #[test]
    fn test_z_computation() {
        let x = [100u8; 32];
        let y = [30u8; 32];

        let mut z = [0u8; 32];
        unsafe {
            commitment_compute_z(x.as_ptr(), y.as_ptr(), z.as_mut_ptr());
        }

        let x_scalar = Scalar::from_bytes_mod_order(x);
        let y_scalar = Scalar::from_bytes_mod_order(y);
        let expected = (x_scalar - y_scalar).to_bytes();

        assert_eq!(z, expected);
    }

    #[test]
    fn test_balance_verification() {
        // Single input/output, no fee
        let blinding = Scalar::from(12345u64);
        let amount = 1_000_000u64;

        let C = commit_internal(&blinding, amount).compress().to_bytes();

        let result = unsafe {
            commitment_verify_balance(&C as *const [u8; 32], 1, &C as *const [u8; 32], 1, 0)
        };

        assert_eq!(result, 1);
    }

    #[test]
    fn test_balance_with_fee() {
        let blinding = Scalar::from(12345u64);
        let input_amount = 1_000_000u64;
        let output_amount = 900_000u64;
        let fee = 100_000u64;

        let C_in = commit_internal(&blinding, input_amount).compress().to_bytes();
        let C_out = commit_internal(&blinding, output_amount).compress().to_bytes();

        let result = unsafe {
            commitment_verify_balance(
                &C_in as *const [u8; 32],
                1,
                &C_out as *const [u8; 32],
                1,
                fee,
            )
        };

        assert_eq!(result, 1);
    }

    #[test]
    fn test_output_blindings_balance() {
        let input_sum = Scalar::from(999u64).to_bytes();
        let mut entropy = [0u8; 64];
        OsRng.fill_bytes(&mut entropy);

        let blindings = generate_output_blindings(&input_sum, 3, &entropy);

        assert_eq!(blindings.len(), 3);

        // Sum should equal input_sum
        let mut sum = Scalar::ZERO;
        for b in &blindings {
            sum += Scalar::from_bytes_mod_order(*b);
        }

        assert_eq!(sum, Scalar::from_bytes_mod_order(input_sum));
    }

    #[test]
    fn test_pseudo_outputs() {
        let input_blindings = [
            Scalar::from(100u64).to_bytes(),
            Scalar::from(200u64).to_bytes(),
        ];
        let output_sum = Scalar::from(300u64).to_bytes(); // Same total
        let mut entropy = [0u8; 32];
        OsRng.fill_bytes(&mut entropy);

        let (pseudo, z_vals) =
            generate_pseudo_outputs(&input_blindings, &output_sum, &entropy);

        assert_eq!(pseudo.len(), 2);
        assert_eq!(z_vals.len(), 2);

        // Pseudo should sum to output_sum
        let mut pseudo_sum = Scalar::ZERO;
        for p in &pseudo {
            pseudo_sum += Scalar::from_bytes_mod_order(*p);
        }
        assert_eq!(pseudo_sum, Scalar::from_bytes_mod_order(output_sum));

        // Each z should equal input - pseudo
        for i in 0..2 {
            let x = Scalar::from_bytes_mod_order(input_blindings[i]);
            let y = Scalar::from_bytes_mod_order(pseudo[i]);
            let z = Scalar::from_bytes_mod_order(z_vals[i]);
            assert_eq!(z, x - y);
        }
    }

    #[test]
    fn test_homomorphic() {
        let x1 = Scalar::from(100u64);
        let x2 = Scalar::from(200u64);
        let a1 = 1000u64;
        let a2 = 2000u64;

        let C1 = commit_internal(&x1, a1);
        let C2 = commit_internal(&x2, a2);
        let C_sum = commit_internal(&(x1 + x2), a1 + a2);

        assert_eq!(C1 + C2, C_sum);
    }
}
