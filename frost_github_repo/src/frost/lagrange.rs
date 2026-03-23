use curve25519_dalek::Scalar;
use serde::{Serialize, Deserialize};

/// Participant identifier (1-indexed, must be non-zero)
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ParticipantId(pub u16);

/// Errors in Lagrange coefficient computation
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LagrangeError {
    /// my_id is not present in all_ids
    IdNotInSet,
    /// Duplicate participant IDs
    DuplicateIds,
    /// Zero ID (0 is not valid for Lagrange interpolation)
    ZeroId,
}

impl std::fmt::Display for LagrangeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LagrangeError::IdNotInSet => write!(f, "my_id is not present in all_ids"),
            LagrangeError::DuplicateIds => write!(f, "duplicate participant IDs"),
            LagrangeError::ZeroId => write!(f, "participant ID 0 is invalid"),
        }
    }
}

impl std::error::Error for LagrangeError {}

/// Compute Lagrange coefficient for interpolation at x=0
///
/// Given participant `my_id` and the set of all participating IDs,
/// computes λᵢ such that:
///   secret = Σᵢ λᵢ * shareᵢ
///
/// All arithmetic is mod l (curve order).
///
/// # Errors
/// - `ZeroId` if any ID is 0
/// - `DuplicateIds` if any IDs are repeated
/// - `IdNotInSet` if `my_id` is not in `all_ids`
pub fn lagrange_coefficient_at_zero(
    my_id: ParticipantId,
    all_ids: &[ParticipantId],
) -> Result<Scalar, LagrangeError> {
    // Validate no zero IDs
    if my_id.0 == 0 {
        return Err(LagrangeError::ZeroId);
    }
    for &id in all_ids {
        if id.0 == 0 {
            return Err(LagrangeError::ZeroId);
        }
    }

    // Validate no duplicates
    let mut seen = std::collections::HashSet::new();
    for &id in all_ids {
        if !seen.insert(id) {
            return Err(LagrangeError::DuplicateIds);
        }
    }

    // Validate my_id is in all_ids
    if !seen.contains(&my_id) {
        return Err(LagrangeError::IdNotInSet);
    }

    let my_scalar = Scalar::from(my_id.0 as u64);

    let mut numerator = Scalar::ONE;
    let mut denominator = Scalar::ONE;

    for &other_id in all_ids {
        if other_id != my_id {
            let other_scalar = Scalar::from(other_id.0 as u64);
            numerator *= other_scalar;
            denominator *= other_scalar - my_scalar;
        }
    }

    Ok(numerator * denominator.invert())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_lagrange_2_of_3_ids_1_2() {
        let ids = vec![ParticipantId(1), ParticipantId(2)];

        let lambda_1 = lagrange_coefficient_at_zero(ParticipantId(1), &ids).unwrap();
        let lambda_2 = lagrange_coefficient_at_zero(ParticipantId(2), &ids).unwrap();

        assert_eq!(lambda_1, Scalar::from(2u64));
        assert_eq!(lambda_2, -Scalar::ONE);
    }

    #[test]
    fn test_lagrange_2_of_3_ids_1_3() {
        let ids = vec![ParticipantId(1), ParticipantId(3)];

        let lambda_1 = lagrange_coefficient_at_zero(ParticipantId(1), &ids).unwrap();
        let lambda_3 = lagrange_coefficient_at_zero(ParticipantId(3), &ids).unwrap();

        assert_eq!(lambda_1 + lambda_3, Scalar::ONE);
    }

    #[test]
    fn test_lagrange_coefficients_sum_to_one() {
        let ids = vec![ParticipantId(1), ParticipantId(3), ParticipantId(5)];

        let lambda_1 = lagrange_coefficient_at_zero(ParticipantId(1), &ids).unwrap();
        let lambda_3 = lagrange_coefficient_at_zero(ParticipantId(3), &ids).unwrap();
        let lambda_5 = lagrange_coefficient_at_zero(ParticipantId(5), &ids).unwrap();

        assert_eq!(lambda_1 + lambda_3 + lambda_5, Scalar::ONE);
    }

    #[test]
    fn test_lagrange_interpolation_correctness() {
        let ids = vec![ParticipantId(1), ParticipantId(2)];
        let lambda_1 = lagrange_coefficient_at_zero(ParticipantId(1), &ids).unwrap();
        let lambda_2 = lagrange_coefficient_at_zero(ParticipantId(2), &ids).unwrap();

        let f_1 = Scalar::from(8u64);
        let f_2 = Scalar::from(11u64);

        let f_0 = lambda_1 * f_1 + lambda_2 * f_2;
        assert_eq!(f_0, Scalar::from(5u64));
    }

    #[test]
    fn test_lagrange_single_participant() {
        let ids = vec![ParticipantId(1)];
        let lambda_1 = lagrange_coefficient_at_zero(ParticipantId(1), &ids).unwrap();

        assert_eq!(lambda_1, Scalar::ONE);
    }

    #[test]
    fn test_lagrange_error_zero_id() {
        let ids = vec![ParticipantId(0), ParticipantId(2)];
        let result = lagrange_coefficient_at_zero(ParticipantId(0), &ids);
        assert_eq!(result, Err(LagrangeError::ZeroId));
    }

    #[test]
    fn test_lagrange_error_zero_id_in_set() {
        let ids = vec![ParticipantId(1), ParticipantId(0)];
        let result = lagrange_coefficient_at_zero(ParticipantId(1), &ids);
        assert_eq!(result, Err(LagrangeError::ZeroId));
    }

    #[test]
    fn test_lagrange_error_duplicate_ids() {
        let ids = vec![ParticipantId(1), ParticipantId(2), ParticipantId(1)];
        let result = lagrange_coefficient_at_zero(ParticipantId(1), &ids);
        assert_eq!(result, Err(LagrangeError::DuplicateIds));
    }

    #[test]
    fn test_lagrange_error_id_not_in_set() {
        let ids = vec![ParticipantId(1), ParticipantId(2)];
        let result = lagrange_coefficient_at_zero(ParticipantId(3), &ids);
        assert_eq!(result, Err(LagrangeError::IdNotInSet));
    }
}
