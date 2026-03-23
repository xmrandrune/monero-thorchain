//! Partial response computation for threshold CLSAG
//!
//! Each participant computes their partial response, which are then summed.
//!
//! # Nonce vs Key Share Combination
//!
//! - **Key shares** (sᵢ, zᵢ): Use Lagrange interpolation → Σ λᵢ·sᵢ = s
//! - **Nonces** (αᵢ): Direct additive sum → Σ αᵢ = α
//!
//! This is why the formula applies λᵢ only to the key terms:
//! rᵢ = αᵢ - c · λᵢ · (mu_P · sᵢ + mu_C · zᵢ)

#![allow(non_snake_case)]

use curve25519_dalek::scalar::Scalar;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::clsag::aggregation::AggregationCoefficients;
use crate::clsag::nonce::NonceSecrets;
use crate::frost::{lagrange_coefficient_at_zero, ParticipantId};

/// Partial response from a single participant
#[derive(Clone, Debug, PartialEq)]
pub struct PartialResponse {
    /// Which participant computed this
    pub participant_id: ParticipantId,

    /// The partial response value rᵢ
    pub response: Scalar,
}

/// Secret shares needed for response computation
///
/// Note: No Clone — prevents copies escaping zeroization.
/// Fields are private — Scalar is Copy, so pub fields would leak secrets.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SigningSecrets {
    /// Share of spend key
    spend_share: Scalar,

    /// Share of commitment blinding factor
    commitment_share: Scalar,
}

impl SigningSecrets {
    pub fn new(spend_share: Scalar, commitment_share: Scalar) -> Self {
        Self { spend_share, commitment_share }
    }
}

/// Error during response aggregation
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResponseAggregationError {
    /// No partials provided
    Empty,
    /// Duplicate participant ID
    DuplicateParticipant(ParticipantId),
}

/// Compute partial response for threshold CLSAG
///
/// rᵢ = αᵢ - c[l] · λᵢ · (mu_P · sᵢ + mu_C · zᵢ)
///
/// Note: Lagrange coefficient λᵢ is applied to key shares, NOT to nonces.
/// Nonces are combined additively: Σ αᵢ = α
///
/// # Arguments
/// * `nonce_secrets` - The participant's nonce secrets (d, e)
/// * `binding_coefficient` - The binding coefficient ρ
/// * `challenge` - The challenge at real index c[l]
/// * `coeffs` - Aggregation coefficients (mu_P, mu_C)
/// * `signing_secrets` - The participant's key shares
/// * `participant_id` - This participant's ID
/// * `all_participant_ids` - IDs of all active participants
///
/// # Returns
/// The partial response rᵢ
pub fn compute_partial_response(
    nonce_secrets: &NonceSecrets,
    binding_coefficient: &Scalar,
    challenge: &Scalar,
    coeffs: &AggregationCoefficients,
    signing_secrets: &SigningSecrets,
    participant_id: ParticipantId,
    all_participant_ids: &[ParticipantId],
) -> PartialResponse {
    // Effective nonce: αᵢ = dᵢ + ρ · eᵢ (returns Zeroizing<Scalar>)
    let alpha = nonce_secrets.effective_nonce(binding_coefficient);

    // Lagrange coefficient (for key shares only)
    let lambda = lagrange_coefficient_at_zero(participant_id, all_participant_ids)
        .expect("participant_id must be in all_participant_ids");

    // Combined secret: mu_P · sᵢ + mu_C · zᵢ (zeroize after use)
    let combined_secret = Zeroizing::new(
        coeffs.mu_P * signing_secrets.spend_share
        + coeffs.mu_C * signing_secrets.commitment_share
    );

    // rᵢ = αᵢ - c[l] · λᵢ · combined_secret
    // Note: λᵢ applied to key term, NOT to αᵢ
    // Note: *alpha dereferences Zeroizing<Scalar>
    let response = *alpha - challenge * lambda * *combined_secret;

    // combined_secret auto-zeroized on drop

    PartialResponse {
        participant_id,
        response,
    }
}

/// Aggregate partial responses into the final response s[l]
///
/// s[l] = Σᵢ rᵢ
///
/// # Errors
/// - `Empty` if no partials provided
/// - `DuplicateParticipant` if same ID appears twice
pub fn aggregate_responses(
    partials: &[PartialResponse]
) -> Result<Scalar, ResponseAggregationError> {
    if partials.is_empty() {
        return Err(ResponseAggregationError::Empty);
    }

    // Check for duplicates
    let mut seen_ids = Vec::with_capacity(partials.len());
    for p in partials {
        if seen_ids.contains(&p.participant_id) {
            return Err(ResponseAggregationError::DuplicateParticipant(p.participant_id));
        }
        seen_ids.push(p.participant_id);
    }

    // Sum partials
    let mut sum = partials[0].response;
    for partial in &partials[1..] {
        sum += partial.response;
    }

    Ok(sum)
}

/// Compute response directly from full secrets (for testing)
///
/// s[l] = a - c[l] · (mu_P · p + mu_C · z)
pub fn compute_response_single(
    nonce: &Scalar,
    challenge: &Scalar,
    coeffs: &AggregationCoefficients,
    spend_key: &Scalar,
    commitment_key: &Scalar,
) -> Scalar {
    let combined = coeffs.mu_P * spend_key + coeffs.mu_C * commitment_key;
    nonce - challenge * combined
}

#[cfg(test)]
mod tests {
    use super::*;
    use curve25519_dalek::Scalar;
    use crate::frost::ParticipantId;
    use crate::clsag::nonce::NonceSecrets;
    use crate::clsag::aggregation::AggregationCoefficients;

    /// Create Shamir shares of a secret (for KEY SHARES only, not nonces)
    fn shamir_shares(secret: Scalar, threshold: usize, n: usize) -> Vec<(ParticipantId, Scalar)> {
        let mut coeffs = vec![secret];
        for i in 1..threshold {
            coeffs.push(Scalar::from((i * 7919) as u64));
        }

        let mut shares = Vec::new();
        for i in 1..=n {
            let x = Scalar::from(i as u64);
            let mut y = Scalar::ZERO;
            let mut x_power = Scalar::ONE;
            for coeff in &coeffs {
                y += coeff * x_power;
                x_power *= x;
            }
            shares.push((ParticipantId(i as u16), y));
        }
        shares
    }

    #[test]
    fn test_partial_response_2_of_3() {
        // Full secrets
        let spend_key = Scalar::from(12345u64);
        let commitment_key = Scalar::from(67890u64);

        // Challenge and coefficients
        let challenge = Scalar::from(99999u64);
        let coeffs = AggregationCoefficients {
            mu_P: Scalar::from(2u64),
            mu_C: Scalar::from(3u64),
        };

        // Create Shamir shares for KEY SHARES (uses Lagrange)
        let spend_shares = shamir_shares(spend_key, 2, 3);
        let commitment_shares = shamir_shares(commitment_key, 2, 3);

        // NONCES: Use ADDITIVE split (NOT Shamir!)
        // Σ αᵢ = total_nonce
        let d_1 = Scalar::from(5555u64);
        let d_2 = Scalar::from(6666u64);
        let total_nonce = d_1 + d_2;

        // Active participants: 1 and 2
        let active_ids = vec![ParticipantId(1), ParticipantId(2)];

        // Participant 1's response
        // e = 0 simplifies test: α = d + ρ·0 = d
        let nonce_secrets_1 = NonceSecrets::from_test_values(d_1, Scalar::ZERO);
        let signing_secrets_1 = SigningSecrets::new(spend_shares[0].1, commitment_shares[0].1);
        let binding_coeff = Scalar::ONE;

        let partial_1 = compute_partial_response(
            &nonce_secrets_1,
            &binding_coeff,
            &challenge,
            &coeffs,
            &signing_secrets_1,
            ParticipantId(1),
            &active_ids,
        );

        // Participant 2's response
        let nonce_secrets_2 = NonceSecrets::from_test_values(d_2, Scalar::ZERO);
        let signing_secrets_2 = SigningSecrets::new(spend_shares[1].1, commitment_shares[1].1);

        let partial_2 = compute_partial_response(
            &nonce_secrets_2,
            &binding_coeff,
            &challenge,
            &coeffs,
            &signing_secrets_2,
            ParticipantId(2),
            &active_ids,
        );

        // Aggregate
        let aggregated = aggregate_responses(&[partial_1, partial_2]).unwrap();

        // Expected single-party result using TOTAL nonce
        let expected = compute_response_single(
            &total_nonce,
            &challenge,
            &coeffs,
            &spend_key,
            &commitment_key,
        );

        assert_eq!(aggregated, expected);
    }

    #[test]
    fn test_partial_response_with_binding_coefficient() {
        let spend_key = Scalar::from(100u64);
        let commitment_key = Scalar::from(200u64);
        let d = Scalar::from(50u64);
        let e = Scalar::from(30u64);
        let rho = Scalar::from(5u64);

        // Effective nonce: α = d + ρ·e = 50 + 5·30 = 200
        let effective_nonce = d + rho * e;

        let challenge = Scalar::from(10u64);
        let coeffs = AggregationCoefficients {
            mu_P: Scalar::from(1u64),
            mu_C: Scalar::from(1u64),
        };

        // Single participant (no sharing)
        let nonce_secrets = NonceSecrets::from_test_values(d, e);
        let signing_secrets = SigningSecrets::new(spend_key, commitment_key);
        let active_ids = vec![ParticipantId(1)];

        let partial = compute_partial_response(
            &nonce_secrets,
            &rho,
            &challenge,
            &coeffs,
            &signing_secrets,
            ParticipantId(1),
            &active_ids,
        );

        // For single participant, λ = 1
        // r = α - c · (mu_P · p + mu_C · z)
        // r = 200 - 10 · (1·100 + 1·200) = 200 - 3000 = -2800 (mod l)
        let expected = compute_response_single(
            &effective_nonce,
            &challenge,
            &coeffs,
            &spend_key,
            &commitment_key,
        );

        assert_eq!(partial.response, expected);
    }

    #[test]
    fn test_all_subsets_same_response_key_shares_only() {
        // Verifies that Lagrange interpolation of KEY SHARES works correctly.
        // Uses ZERO nonces so the nonce contribution is 0 regardless of subset.
        // This isolates key share interpolation from nonce combination.

        let spend_key = Scalar::from(55555u64);
        let commitment_key = Scalar::from(66666u64);

        let challenge = Scalar::from(88888u64);
        let coeffs = AggregationCoefficients {
            mu_P: Scalar::from(2u64),
            mu_C: Scalar::from(3u64),
        };

        // Shamir shares for key shares
        let spend_shares = shamir_shares(spend_key, 2, 3);
        let commitment_shares = shamir_shares(commitment_key, 2, 3);

        // Expected: 0 - c · (mu_P · p + mu_C · z)
        let expected = compute_response_single(
            &Scalar::ZERO,
            &challenge,
            &coeffs,
            &spend_key,
            &commitment_key,
        );

        // Test all 2-of-3 subsets
        let subsets = vec![
            vec![0, 1],
            vec![0, 2],
            vec![1, 2],
        ];

        for subset in subsets {
            let active_ids: Vec<ParticipantId> = subset.iter()
                .map(|&i| spend_shares[i].0)
                .collect();

            let partials: Vec<PartialResponse> = subset.iter()
                .map(|&i| {
                    // Zero nonces — nonce contribution is 0
                    let nonce_secrets = NonceSecrets::from_test_values(
                        Scalar::ZERO,
                        Scalar::ZERO,
                    );
                    let signing_secrets = SigningSecrets::new(
                        spend_shares[i].1,
                        commitment_shares[i].1,
                    );

                    compute_partial_response(
                        &nonce_secrets,
                        &Scalar::ONE,
                        &challenge,
                        &coeffs,
                        &signing_secrets,
                        spend_shares[i].0,
                        &active_ids,
                    )
                })
                .collect();

            let aggregated = aggregate_responses(&partials).unwrap();
            assert_eq!(aggregated, expected, "Subset {:?} failed", active_ids);
        }
    }

    #[test]
    fn test_aggregate_rejects_empty() {
        let result = aggregate_responses(&[]);
        assert_eq!(result, Err(ResponseAggregationError::Empty));
    }

    #[test]
    fn test_aggregate_rejects_duplicates() {
        let p1 = PartialResponse {
            participant_id: ParticipantId(1),
            response: Scalar::from(100u64),
        };
        let p2 = PartialResponse {
            participant_id: ParticipantId(1),
            response: Scalar::from(200u64),
        };

        let result = aggregate_responses(&[p1, p2]);
        assert_eq!(result, Err(ResponseAggregationError::DuplicateParticipant(ParticipantId(1))));
    }

    #[test]
    fn test_partial_response_equality() {
        let p1 = PartialResponse {
            participant_id: ParticipantId(1),
            response: Scalar::from(42u64),
        };
        let p2 = PartialResponse {
            participant_id: ParticipantId(1),
            response: Scalar::from(42u64),
        };
        let p3 = PartialResponse {
            participant_id: ParticipantId(2),
            response: Scalar::from(42u64),
        };

        assert_eq!(p1, p2);
        assert_ne!(p1, p3);
    }
}
