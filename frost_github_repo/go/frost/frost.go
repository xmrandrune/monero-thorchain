// Package frost provides Go bindings for frost-monero-threshold.
//
// This package wraps the Rust FFI for threshold CLSAG signing compatible with Monero.
// Thread-safe: internal handle tables use mutexes.
//
// Memory model:
//   - All byte slices passed to C are copied and freed after use
//   - Handles are single-use and consumed by their respective functions
//   - Returned byte slices are Go-owned copies
//
// Build requirements:
//   - Set CGO_LDFLAGS to point to libfrost_monero_threshold.so location
//   - Or place this package in a directory where ../target/release exists
//   - Example: CGO_LDFLAGS="-L/path/to/target/release -lfrost_monero_threshold"
package frost

/*
#cgo LDFLAGS: -lfrost_monero_threshold -ldl -lm -lpthread
#cgo LDFLAGS: -L${SRCDIR}/../../target/release
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

// Error codes
#define FFI_OK                        0
#define FFI_ERR_NULL_PTR             -1
#define FFI_ERR_INVALID_LEN          -2
#define FFI_ERR_INVALID_DATA         -3
#define FFI_ERR_BUFFER_TOO_SMALL     -4
#define FFI_ERR_HANDLE_NOT_FOUND     -5
#define FFI_ERR_CRYPTO_FAILED        -6
#define FFI_ERR_DUPLICATE_PARTICIPANT -7
#define FFI_ERR_THRESHOLD_NOT_MET    -8

// DKG
extern int32_t ffi_dkg_round1(
    uint16_t participant_id,
    uint16_t threshold,
    uint16_t num_participants,
    const uint8_t *entropy,
    uint64_t *state_handle_out,
    uint8_t *package_out,
    uintptr_t *package_out_len
);

extern int32_t ffi_dkg_round2(
    uint64_t state_handle,
    const uint8_t *r1_packages_buf,
    uintptr_t r1_buf_len,
    uintptr_t r1_count,
    uint64_t *state_handle_out,
    uint8_t *r2_packages_out,
    uintptr_t *r2_packages_out_len
);

extern int32_t ffi_dkg_finalize(
    uint64_t state_handle,
    const uint8_t *r1_packages_buf,
    uintptr_t r1_buf_len,
    uintptr_t r1_count,
    const uint8_t *r2_packages_buf,
    uintptr_t r2_buf_len,
    uintptr_t r2_count,
    uint8_t *result_out,
    uintptr_t *result_out_len
);

// Key Images
extern int32_t ffi_compute_hp(
    const uint8_t *pubkey,
    uint8_t *hp_out
);

extern int32_t ffi_partial_key_image(
    const uint8_t *secret_share,
    uint16_t participant_id,
    const uint16_t *all_participant_ids,
    uintptr_t num_participants,
    const uint8_t *pubkey,
    uint8_t *partial_out
);

extern int32_t ffi_aggregate_key_images(
    const uint8_t *partials,
    const uint16_t *participant_ids,
    uintptr_t num_partials,
    uint8_t *key_image_out
);

extern int32_t ffi_partial_commitment_key_image(
    const uint8_t *z_share,
    uint16_t participant_id,
    const uint16_t *all_participant_ids,
    uintptr_t num_participants,
    const uint8_t *pubkey,
    uint8_t *partial_out
);

extern int32_t ffi_aggregate_commitment_key_images(
    const uint8_t *partials,
    const uint16_t *participant_ids,
    uintptr_t num_partials,
    uint8_t *commitment_ki_out
);

extern int32_t ffi_divide_by_eight(
    const uint8_t *point_in,
    uint8_t *point_out
);

// CLSAG Signing
extern int32_t ffi_nonce_generate(
    uint16_t participant_id,
    const uint8_t *pubkey,
    const uint8_t *entropy,
    uint64_t *nonce_handle_out,
    uint8_t *commitment_out
);

extern int32_t ffi_nonce_aggregate(
    const uint8_t *commitments,
    uintptr_t num_commitments,
    uint8_t *aggregated_out,
    uintptr_t *aggregated_out_len
);

extern int32_t ffi_nonce_free(uint64_t handle);

extern int32_t ffi_compute_binding_coefficient(
    const uint8_t *aggregated_nonce,
    uintptr_t aggregated_nonce_len,
    const uint8_t *message,
    uint8_t *binding_coeff_out
);

extern int32_t ffi_compute_aggregation_coefficients(
    const uint8_t *message,
    const uint8_t *ring,
    uintptr_t ring_size,
    uintptr_t real_index,
    const uint8_t *c_offset,
    const uint8_t *key_image,
    const uint8_t *commitment_ki_div8,
    uint8_t *mu_P_out,
    uint8_t *mu_C_out
);

extern int32_t ffi_compute_challenge_chain(
    const uint8_t *message,
    const uint8_t *ring,
    uintptr_t ring_size,
    uintptr_t real_index,
    const uint8_t *c_offset,
    const uint8_t *aggregated_nonce,
    uintptr_t aggregated_nonce_len,
    const uint8_t *mu_P,
    const uint8_t *mu_C,
    const uint8_t *key_image,
    const uint8_t *commitment_key_image,
    const uint8_t *entropy,
    uint8_t *c1_out,
    uint8_t *c_l_out,
    uint8_t *decoy_responses_out,
    uintptr_t *decoy_responses_out_len
);

extern int32_t ffi_compute_partial_response(
    uint64_t nonce_handle,
    const uint8_t *binding_coeff,
    const uint8_t *challenge,
    const uint8_t *mu_P,
    const uint8_t *mu_C,
    const uint8_t *spend_share,
    const uint8_t *z_share,
    uint16_t participant_id,
    const uint16_t *all_participant_ids,
    uintptr_t num_participants,
    uint8_t *response_out
);

extern int32_t ffi_aggregate_responses(
    const uint8_t *partial_responses,
    const uint16_t *participant_ids,
    uintptr_t num_partials,
    uint8_t *s_real_out
);

extern int32_t ffi_assemble_signature(
    const uint8_t *s_real,
    const uint8_t *decoy_responses,
    uintptr_t num_decoys,
    const uint8_t *c1,
    const uint8_t *D,
    const uint8_t *I,
    uintptr_t ring_size,
    uintptr_t real_index,
    uint8_t *signature_out,
    uintptr_t *signature_out_len
);

extern int32_t ffi_clsag_verify(
    const uint8_t *signature,
    uintptr_t ring_size,
    const uint8_t *key_image,
    const uint8_t *message,
    const uint8_t *ring,
    const uint8_t *c_offset
);

// Commitment
extern void commitment_create(
    const uint8_t *blinding,
    uint64_t amount,
    uint8_t *out
);

extern void commitment_compute_z(
    const uint8_t *input_blinding,
    const uint8_t *pseudo_blinding,
    uint8_t *out
);

extern void commitment_h_generator(uint8_t *out);

extern int32_t commitment_verify_balance(
    const uint8_t *input_commitments,
    uintptr_t input_count,
    const uint8_t *output_commitments,
    uintptr_t output_count,
    uint64_t fee
);
*/
import "C"

import (
	"encoding/binary"
	"errors"
	"fmt"
	"unsafe"
)

// Error codes
var (
	ErrNullPtr              = errors.New("frost: null pointer")
	ErrInvalidLen           = errors.New("frost: invalid length")
	ErrInvalidData          = errors.New("frost: invalid data")
	ErrBufferTooSmall       = errors.New("frost: buffer too small")
	ErrHandleNotFound       = errors.New("frost: handle not found (already consumed?)")
	ErrCryptoFailed         = errors.New("frost: cryptographic operation failed")
	ErrDuplicateParticipant = errors.New("frost: duplicate participant")
	ErrThresholdNotMet      = errors.New("frost: threshold not met")
)

func wrapErr(code C.int32_t) error {
	switch code {
	case C.FFI_OK:
		return nil
	case C.FFI_ERR_NULL_PTR:
		return ErrNullPtr
	case C.FFI_ERR_INVALID_LEN:
		return ErrInvalidLen
	case C.FFI_ERR_INVALID_DATA:
		return ErrInvalidData
	case C.FFI_ERR_BUFFER_TOO_SMALL:
		return ErrBufferTooSmall
	case C.FFI_ERR_HANDLE_NOT_FOUND:
		return ErrHandleNotFound
	case C.FFI_ERR_CRYPTO_FAILED:
		return ErrCryptoFailed
	case C.FFI_ERR_DUPLICATE_PARTICIPANT:
		return ErrDuplicateParticipant
	case C.FFI_ERR_THRESHOLD_NOT_MET:
		return ErrThresholdNotMet
	default:
		return fmt.Errorf("frost: unknown error code %d", code)
	}
}

// ============================================================================
// Types
// ============================================================================

// Scalar is a 32-byte ed25519 scalar
type Scalar [32]byte

// Point is a 32-byte compressed Edwards Y coordinate
type Point [32]byte

// DKGRound1State is an opaque handle for DKG round 1 state (single-use)
type DKGRound1State uint64

// DKGRound2State is an opaque handle for DKG round 2 state (single-use)
type DKGRound2State uint64

// NonceHandle is an opaque handle for nonce secrets (single-use)
type NonceHandle uint64

// DKGResult contains the output of DKG finalization
type DKGResult struct {
	SecretShare   Scalar
	ParticipantID uint16
	GroupPubKey   Point
	Threshold     uint16
	PublicShares  map[uint16]Point // participant_id -> verifying share
}

// RingMember is a public key + commitment pair
type RingMember struct {
	PublicKey  Point
	Commitment Point
}

// DecoyResponse pairs a ring index with its random response scalar
type DecoyResponse struct {
	Index    uint16
	Response Scalar
}

// ============================================================================
// DKG Functions
// ============================================================================

// DKGRound1 initiates DKG for a participant.
// Returns state handle (consumed by DKGRound2) and package to broadcast.
func DKGRound1(participantID, threshold, numParticipants uint16, entropy [32]byte) (DKGRound1State, []byte, error) {
	var handle C.uint64_t
	packageBuf := make([]byte, 4096) // Generous buffer
	packageLen := C.uintptr_t(len(packageBuf))

	rc := C.ffi_dkg_round1(
		C.uint16_t(participantID),
		C.uint16_t(threshold),
		C.uint16_t(numParticipants),
		(*C.uint8_t)(unsafe.Pointer(&entropy[0])),
		&handle,
		(*C.uint8_t)(unsafe.Pointer(&packageBuf[0])),
		&packageLen,
	)
	if err := wrapErr(rc); err != nil {
		return 0, nil, err
	}
	return DKGRound1State(handle), packageBuf[:packageLen], nil
}

// DKGRound2 processes round 1 packages and produces round 2 packages.
// State handle is consumed. Returns new state handle and packages to send.
func DKGRound2(state DKGRound1State, round1Packages [][]byte) (DKGRound2State, [][]byte, error) {
	// Encode packages as length-prefixed
	r1Buf := encodeLengthPrefixed(round1Packages)

	var newHandle C.uint64_t
	r2Buf := make([]byte, 8192)
	r2Len := C.uintptr_t(len(r2Buf))

	rc := C.ffi_dkg_round2(
		C.uint64_t(state),
		(*C.uint8_t)(unsafe.Pointer(&r1Buf[0])),
		C.uintptr_t(len(r1Buf)),
		C.uintptr_t(len(round1Packages)),
		&newHandle,
		(*C.uint8_t)(unsafe.Pointer(&r2Buf[0])),
		&r2Len,
	)
	if err := wrapErr(rc); err != nil {
		return 0, nil, err
	}

	// Decode output packages
	r2Packages := decodeLengthPrefixed(r2Buf[:r2Len])
	return DKGRound2State(newHandle), r2Packages, nil
}

// DKGFinalize completes DKG and produces the key shares.
// State handle is consumed.
func DKGFinalize(state DKGRound2State, round1Packages, round2Packages [][]byte) (*DKGResult, error) {
	r1Buf := encodeLengthPrefixed(round1Packages)
	r2Buf := encodeLengthPrefixed(round2Packages)

	resultBuf := make([]byte, 4096)
	resultLen := C.uintptr_t(len(resultBuf))

	rc := C.ffi_dkg_finalize(
		C.uint64_t(state),
		(*C.uint8_t)(unsafe.Pointer(&r1Buf[0])),
		C.uintptr_t(len(r1Buf)),
		C.uintptr_t(len(round1Packages)),
		(*C.uint8_t)(unsafe.Pointer(&r2Buf[0])),
		C.uintptr_t(len(r2Buf)),
		C.uintptr_t(len(round2Packages)),
		(*C.uint8_t)(unsafe.Pointer(&resultBuf[0])),
		&resultLen,
	)
	if err := wrapErr(rc); err != nil {
		return nil, err
	}

	return parseDKGResult(resultBuf[:resultLen])
}

// ============================================================================
// Key Image Functions
// ============================================================================

// ComputeHp computes Hp(P) - hash to point for key image derivation
func ComputeHp(pubkey Point) (Point, error) {
	var hp Point
	rc := C.ffi_compute_hp(
		(*C.uint8_t)(unsafe.Pointer(&pubkey[0])),
		(*C.uint8_t)(unsafe.Pointer(&hp[0])),
	)
	return hp, wrapErr(rc)
}

// PartialKeyImage computes a participant's partial key image.
// Lagrange coefficient is applied internally.
func PartialKeyImage(secretShare Scalar, participantID uint16, allParticipantIDs []uint16, pubkey Point) (Point, error) {
	var partial Point
	rc := C.ffi_partial_key_image(
		(*C.uint8_t)(unsafe.Pointer(&secretShare[0])),
		C.uint16_t(participantID),
		(*C.uint16_t)(unsafe.Pointer(&allParticipantIDs[0])),
		C.uintptr_t(len(allParticipantIDs)),
		(*C.uint8_t)(unsafe.Pointer(&pubkey[0])),
		(*C.uint8_t)(unsafe.Pointer(&partial[0])),
	)
	return partial, wrapErr(rc)
}

// AggregateKeyImages combines partial key images into the final key image.
func AggregateKeyImages(partials []Point, participantIDs []uint16) (Point, error) {
	if len(partials) != len(participantIDs) {
		return Point{}, ErrInvalidLen
	}
	if len(partials) == 0 {
		return Point{}, ErrInvalidLen
	}

	// Flatten partials
	flatPartials := make([]byte, len(partials)*32)
	for i, p := range partials {
		copy(flatPartials[i*32:], p[:])
	}

	var keyImage Point
	rc := C.ffi_aggregate_key_images(
		(*C.uint8_t)(unsafe.Pointer(&flatPartials[0])),
		(*C.uint16_t)(unsafe.Pointer(&participantIDs[0])),
		C.uintptr_t(len(partials)),
		(*C.uint8_t)(unsafe.Pointer(&keyImage[0])),
	)
	return keyImage, wrapErr(rc)
}

// PartialCommitmentKeyImage computes partial commitment key image (D contribution).
func PartialCommitmentKeyImage(zShare Scalar, participantID uint16, allParticipantIDs []uint16, pubkey Point) (Point, error) {
	var partial Point
	rc := C.ffi_partial_commitment_key_image(
		(*C.uint8_t)(unsafe.Pointer(&zShare[0])),
		C.uint16_t(participantID),
		(*C.uint16_t)(unsafe.Pointer(&allParticipantIDs[0])),
		C.uintptr_t(len(allParticipantIDs)),
		(*C.uint8_t)(unsafe.Pointer(&pubkey[0])),
		(*C.uint8_t)(unsafe.Pointer(&partial[0])),
	)
	return partial, wrapErr(rc)
}

// AggregateCommitmentKeyImages combines partial commitment key images.
func AggregateCommitmentKeyImages(partials []Point, participantIDs []uint16) (Point, error) {
	if len(partials) != len(participantIDs) || len(partials) == 0 {
		return Point{}, ErrInvalidLen
	}

	flatPartials := make([]byte, len(partials)*32)
	for i, p := range partials {
		copy(flatPartials[i*32:], p[:])
	}

	var cki Point
	rc := C.ffi_aggregate_commitment_key_images(
		(*C.uint8_t)(unsafe.Pointer(&flatPartials[0])),
		(*C.uint16_t)(unsafe.Pointer(&participantIDs[0])),
		C.uintptr_t(len(partials)),
		(*C.uint8_t)(unsafe.Pointer(&cki[0])),
	)
	return cki, wrapErr(rc)
}

// DivideByEight divides a point by 8 (for D -> D/8 conversion).
func DivideByEight(point Point) (Point, error) {
	var out Point
	rc := C.ffi_divide_by_eight(
		(*C.uint8_t)(unsafe.Pointer(&point[0])),
		(*C.uint8_t)(unsafe.Pointer(&out[0])),
	)
	return out, wrapErr(rc)
}

// ============================================================================
// CLSAG Signing Functions
// ============================================================================

// NonceGenerate creates nonce secrets and returns commitment to broadcast.
// Returns handle (consumed by ComputePartialResponse) and 130-byte commitment.
func NonceGenerate(participantID uint16, pubkey Point, entropy [32]byte) (NonceHandle, []byte, error) {
	var handle C.uint64_t
	commitment := make([]byte, 130)

	rc := C.ffi_nonce_generate(
		C.uint16_t(participantID),
		(*C.uint8_t)(unsafe.Pointer(&pubkey[0])),
		(*C.uint8_t)(unsafe.Pointer(&entropy[0])),
		&handle,
		(*C.uint8_t)(unsafe.Pointer(&commitment[0])),
	)
	if err := wrapErr(rc); err != nil {
		return 0, nil, err
	}
	return NonceHandle(handle), commitment, nil
}

// NonceAggregate combines nonce commitments from all signers.
func NonceAggregate(commitments [][]byte) ([]byte, error) {
	if len(commitments) == 0 {
		return nil, ErrInvalidLen
	}

	// Flatten - each commitment is 130 bytes
	flat := make([]byte, len(commitments)*130)
	for i, c := range commitments {
		if len(c) != 130 {
			return nil, ErrInvalidLen
		}
		copy(flat[i*130:], c)
	}

	outBuf := make([]byte, 4096)
	outLen := C.uintptr_t(len(outBuf))

	rc := C.ffi_nonce_aggregate(
		(*C.uint8_t)(unsafe.Pointer(&flat[0])),
		C.uintptr_t(len(commitments)),
		(*C.uint8_t)(unsafe.Pointer(&outBuf[0])),
		&outLen,
	)
	if err := wrapErr(rc); err != nil {
		return nil, err
	}
	return outBuf[:outLen], nil
}

// NonceFree releases a nonce handle if signing is aborted.
func NonceFree(handle NonceHandle) error {
	return wrapErr(C.ffi_nonce_free(C.uint64_t(handle)))
}

// ComputeBindingCoefficient computes rho from aggregated nonce and message.
// Must be called before ComputePartialResponse.
func ComputeBindingCoefficient(aggregatedNonce []byte, message [32]byte) (Scalar, error) {
	var rho Scalar
	rc := C.ffi_compute_binding_coefficient(
		(*C.uint8_t)(unsafe.Pointer(&aggregatedNonce[0])),
		C.uintptr_t(len(aggregatedNonce)),
		(*C.uint8_t)(unsafe.Pointer(&message[0])),
		(*C.uint8_t)(unsafe.Pointer(&rho[0])),
	)
	return rho, wrapErr(rc)
}

// ComputeAggregationCoefficients computes mu_P and mu_C for CLSAG.
func ComputeAggregationCoefficients(
	message [32]byte,
	ring []RingMember,
	realIndex int,
	cOffset Point,
	keyImage Point,
	commitmentKIDiv8 Point,
) (muP, muC Scalar, err error) {
	flatRing := flattenRing(ring)

	rc := C.ffi_compute_aggregation_coefficients(
		(*C.uint8_t)(unsafe.Pointer(&message[0])),
		(*C.uint8_t)(unsafe.Pointer(&flatRing[0])),
		C.uintptr_t(len(ring)),
		C.uintptr_t(realIndex),
		(*C.uint8_t)(unsafe.Pointer(&cOffset[0])),
		(*C.uint8_t)(unsafe.Pointer(&keyImage[0])),
		(*C.uint8_t)(unsafe.Pointer(&commitmentKIDiv8[0])),
		(*C.uint8_t)(unsafe.Pointer(&muP[0])),
		(*C.uint8_t)(unsafe.Pointer(&muC[0])),
	)
	return muP, muC, wrapErr(rc)
}

// ChallengeChainResult holds outputs from ComputeChallengeChain
type ChallengeChainResult struct {
	C1             Scalar
	ChallengeAtL   Scalar // c[real_index]
	DecoyResponses []DecoyResponse
}

// ComputeChallengeChain computes the CLSAG challenge chain and decoy responses.
func ComputeChallengeChain(
	message [32]byte,
	ring []RingMember,
	realIndex int,
	cOffset Point,
	aggregatedNonce []byte,
	muP, muC Scalar,
	keyImage Point,
	commitmentKeyImage Point, // Full D, NOT /8
	entropy [32]byte,
) (*ChallengeChainResult, error) {
	flatRing := flattenRing(ring)
	numDecoys := len(ring) - 1

	// Allocate at least 1 byte to avoid nil pointer (ring_size=1 means 0 decoys)
	decoyBufSize := numDecoys * 34
	if decoyBufSize == 0 {
		decoyBufSize = 1
	}
	decoyBuf := make([]byte, decoyBufSize)
	decoyLen := C.uintptr_t(numDecoys * 34)

	var c1, cL Scalar

	rc := C.ffi_compute_challenge_chain(
		(*C.uint8_t)(unsafe.Pointer(&message[0])),
		(*C.uint8_t)(unsafe.Pointer(&flatRing[0])),
		C.uintptr_t(len(ring)),
		C.uintptr_t(realIndex),
		(*C.uint8_t)(unsafe.Pointer(&cOffset[0])),
		(*C.uint8_t)(unsafe.Pointer(&aggregatedNonce[0])),
		C.uintptr_t(len(aggregatedNonce)),
		(*C.uint8_t)(unsafe.Pointer(&muP[0])),
		(*C.uint8_t)(unsafe.Pointer(&muC[0])),
		(*C.uint8_t)(unsafe.Pointer(&keyImage[0])),
		(*C.uint8_t)(unsafe.Pointer(&commitmentKeyImage[0])),
		(*C.uint8_t)(unsafe.Pointer(&entropy[0])),
		(*C.uint8_t)(unsafe.Pointer(&c1[0])),
		(*C.uint8_t)(unsafe.Pointer(&cL[0])),
		(*C.uint8_t)(unsafe.Pointer(&decoyBuf[0])),
		&decoyLen,
	)
	if err := wrapErr(rc); err != nil {
		return nil, err
	}

	// Parse decoy responses
	decoys := make([]DecoyResponse, 0, numDecoys)
	for i := 0; i < int(decoyLen)/34; i++ {
		off := i * 34
		idx := binary.LittleEndian.Uint16(decoyBuf[off:])
		var resp Scalar
		copy(resp[:], decoyBuf[off+2:off+34])
		decoys = append(decoys, DecoyResponse{Index: idx, Response: resp})
	}

	return &ChallengeChainResult{
		C1:             c1,
		ChallengeAtL:   cL,
		DecoyResponses: decoys,
	}, nil
}

// ComputePartialResponse computes this participant's partial CLSAG response.
// Consumes nonce handle.
func ComputePartialResponse(
	nonceHandle NonceHandle,
	bindingCoeff Scalar,
	challenge Scalar,
	muP, muC Scalar,
	spendShare, zShare Scalar,
	participantID uint16,
	allParticipantIDs []uint16,
) (Scalar, error) {
	var response Scalar
	rc := C.ffi_compute_partial_response(
		C.uint64_t(nonceHandle),
		(*C.uint8_t)(unsafe.Pointer(&bindingCoeff[0])),
		(*C.uint8_t)(unsafe.Pointer(&challenge[0])),
		(*C.uint8_t)(unsafe.Pointer(&muP[0])),
		(*C.uint8_t)(unsafe.Pointer(&muC[0])),
		(*C.uint8_t)(unsafe.Pointer(&spendShare[0])),
		(*C.uint8_t)(unsafe.Pointer(&zShare[0])),
		C.uint16_t(participantID),
		(*C.uint16_t)(unsafe.Pointer(&allParticipantIDs[0])),
		C.uintptr_t(len(allParticipantIDs)),
		(*C.uint8_t)(unsafe.Pointer(&response[0])),
	)
	return response, wrapErr(rc)
}

// AggregateResponses combines partial responses into s[real_index].
func AggregateResponses(partials []Scalar, participantIDs []uint16) (Scalar, error) {
	if len(partials) != len(participantIDs) || len(partials) == 0 {
		return Scalar{}, ErrInvalidLen
	}

	flat := make([]byte, len(partials)*32)
	for i, p := range partials {
		copy(flat[i*32:], p[:])
	}

	var sReal Scalar
	rc := C.ffi_aggregate_responses(
		(*C.uint8_t)(unsafe.Pointer(&flat[0])),
		(*C.uint16_t)(unsafe.Pointer(&participantIDs[0])),
		C.uintptr_t(len(partials)),
		(*C.uint8_t)(unsafe.Pointer(&sReal[0])),
	)
	return sReal, wrapErr(rc)
}

// AssembleSignature builds the final CLSAG signature.
// Returns signature bytes: s[0..n] || c1 || D (NO I - passed separately to verify).
func AssembleSignature(
	sReal Scalar,
	decoyResponses []DecoyResponse,
	c1 Scalar,
	dDiv8 Point, // D/8
	keyImage Point, // I (in struct, not serialized)
	ringSize int,
	realIndex int,
) ([]byte, error) {
	// Encode decoys - allocate at least 1 byte to avoid nil pointer
	decoyBufSize := len(decoyResponses) * 34
	if decoyBufSize == 0 {
		decoyBufSize = 1
	}
	decoyBuf := make([]byte, decoyBufSize)
	for i, d := range decoyResponses {
		binary.LittleEndian.PutUint16(decoyBuf[i*34:], d.Index)
		copy(decoyBuf[i*34+2:], d.Response[:])
	}

	sigBuf := make([]byte, ringSize*32+64)
	sigLen := C.uintptr_t(len(sigBuf))

	rc := C.ffi_assemble_signature(
		(*C.uint8_t)(unsafe.Pointer(&sReal[0])),
		(*C.uint8_t)(unsafe.Pointer(&decoyBuf[0])),
		C.uintptr_t(len(decoyResponses)),
		(*C.uint8_t)(unsafe.Pointer(&c1[0])),
		(*C.uint8_t)(unsafe.Pointer(&dDiv8[0])),
		(*C.uint8_t)(unsafe.Pointer(&keyImage[0])),
		C.uintptr_t(ringSize),
		C.uintptr_t(realIndex),
		(*C.uint8_t)(unsafe.Pointer(&sigBuf[0])),
		&sigLen,
	)
	if err := wrapErr(rc); err != nil {
		return nil, err
	}
	return sigBuf[:sigLen], nil
}

// VerifyCLSAG verifies a CLSAG signature.
// Returns true if valid, false if invalid.
func VerifyCLSAG(
	signature []byte,
	ringSize int,
	keyImage Point, // I (separate from signature)
	message [32]byte,
	ring []RingMember,
	cOffset Point,
) (bool, error) {
	flatRing := flattenRing(ring)

	rc := C.ffi_clsag_verify(
		(*C.uint8_t)(unsafe.Pointer(&signature[0])),
		C.uintptr_t(ringSize),
		(*C.uint8_t)(unsafe.Pointer(&keyImage[0])),
		(*C.uint8_t)(unsafe.Pointer(&message[0])),
		(*C.uint8_t)(unsafe.Pointer(&flatRing[0])),
		(*C.uint8_t)(unsafe.Pointer(&cOffset[0])),
	)

	if rc == 1 {
		return true, nil
	} else if rc == 0 {
		return false, nil
	}
	return false, wrapErr(rc)
}

// ============================================================================
// Commitment Functions
// ============================================================================

// CommitmentCreate creates a Pedersen commitment: C = blinding*G + amount*H
func CommitmentCreate(blinding Scalar, amount uint64) Point {
	var out Point
	C.commitment_create(
		(*C.uint8_t)(unsafe.Pointer(&blinding[0])),
		C.uint64_t(amount),
		(*C.uint8_t)(unsafe.Pointer(&out[0])),
	)
	return out
}

// CommitmentComputeZ computes z = input_blinding - pseudo_blinding
func CommitmentComputeZ(inputBlinding, pseudoBlinding Scalar) Scalar {
	var out Scalar
	C.commitment_compute_z(
		(*C.uint8_t)(unsafe.Pointer(&inputBlinding[0])),
		(*C.uint8_t)(unsafe.Pointer(&pseudoBlinding[0])),
		(*C.uint8_t)(unsafe.Pointer(&out[0])),
	)
	return out
}

// CommitmentHGenerator returns the H generator point
func CommitmentHGenerator() Point {
	var out Point
	C.commitment_h_generator((*C.uint8_t)(unsafe.Pointer(&out[0])))
	return out
}

// CommitmentVerifyBalance checks that inputs - outputs - fee*H = 0
func CommitmentVerifyBalance(inputs, outputs []Point, fee uint64) (bool, error) {
	if len(inputs) == 0 || len(outputs) == 0 {
		return false, ErrInvalidLen
	}

	flatInputs := make([]byte, len(inputs)*32)
	for i, p := range inputs {
		copy(flatInputs[i*32:], p[:])
	}
	flatOutputs := make([]byte, len(outputs)*32)
	for i, p := range outputs {
		copy(flatOutputs[i*32:], p[:])
	}

	rc := C.commitment_verify_balance(
		(*C.uint8_t)(unsafe.Pointer(&flatInputs[0])),
		C.uintptr_t(len(inputs)),
		(*C.uint8_t)(unsafe.Pointer(&flatOutputs[0])),
		C.uintptr_t(len(outputs)),
		C.uint64_t(fee),
	)

	if rc == 1 {
		return true, nil
	} else if rc == 0 {
		return false, nil
	}
	return false, wrapErr(rc)
}

// ============================================================================
// Helpers
// ============================================================================

func encodeLengthPrefixed(packages [][]byte) []byte {
	total := 0
	for _, p := range packages {
		total += 4 + len(p)
	}
	buf := make([]byte, total)
	off := 0
	for _, p := range packages {
		binary.LittleEndian.PutUint32(buf[off:], uint32(len(p)))
		copy(buf[off+4:], p)
		off += 4 + len(p)
	}
	return buf
}

func decodeLengthPrefixed(data []byte) [][]byte {
	var result [][]byte
	off := 0
	for off+4 <= len(data) {
		length := int(binary.LittleEndian.Uint32(data[off:]))
		off += 4
		if off+length > len(data) {
			break
		}
		pkg := make([]byte, length)
		copy(pkg, data[off:off+length])
		result = append(result, pkg)
		off += length
	}
	return result
}

func flattenRing(ring []RingMember) []byte {
	flat := make([]byte, len(ring)*64)
	for i, m := range ring {
		copy(flat[i*64:], m.PublicKey[:])
		copy(flat[i*64+32:], m.Commitment[:])
	}
	return flat
}

func parseDKGResult(data []byte) (*DKGResult, error) {
	// Layout: [secret_share:32][participant_id:2][group_pubkey:32][threshold:2][num_shares:2][shares...]
	if len(data) < 70 { // minimum: 32+2+32+2+2
		return nil, ErrInvalidData
	}

	result := &DKGResult{
		PublicShares: make(map[uint16]Point),
	}
	copy(result.SecretShare[:], data[0:32])
	result.ParticipantID = binary.LittleEndian.Uint16(data[32:34])
	copy(result.GroupPubKey[:], data[34:66])
	result.Threshold = binary.LittleEndian.Uint16(data[66:68])
	numShares := int(binary.LittleEndian.Uint16(data[68:70]))

	off := 70
	for i := 0; i < numShares && off+34 <= len(data); i++ {
		pid := binary.LittleEndian.Uint16(data[off:])
		var share Point
		copy(share[:], data[off+2:off+34])
		result.PublicShares[pid] = share
		off += 34
	}

	return result, nil
}
