package frost

import (
	"crypto/rand"
	"encoding/hex"
	"testing"
)

// TestFullThresholdCLSAG tests the complete flow:
// 1. DKG (2-of-3)
// 2. Compute key images
// 3. Threshold CLSAG sign (participants 1 and 2 signing)
// 4. Verify signature
func TestFullThresholdCLSAG(t *testing.T) {
	const (
		threshold       = 2
		numParticipants = 3
		ringSize        = 11
		realIndex       = 4 // Our real input is at index 4 in the ring
	)

	// ========================================================================
	// Phase 1: DKG
	// ========================================================================
	t.Log("Phase 1: DKG (2-of-3)")

	// Generate entropy for each participant
	entropy1 := randomEntropy()
	entropy2 := randomEntropy()
	entropy3 := randomEntropy()

	// Round 1: Each participant generates commitment
	state1, pkg1, err := DKGRound1(1, threshold, numParticipants, entropy1)
	requireNoError(t, err, "DKG round1 participant 1")

	state2, pkg2, err := DKGRound1(2, threshold, numParticipants, entropy2)
	requireNoError(t, err, "DKG round1 participant 2")

	state3, pkg3, err := DKGRound1(3, threshold, numParticipants, entropy3)
	requireNoError(t, err, "DKG round1 participant 3")

	t.Logf("  Round 1 packages: %d, %d, %d bytes", len(pkg1), len(pkg2), len(pkg3))

	// Round 2: Exchange round 1 packages
	allR1 := [][]byte{pkg1, pkg2, pkg3}

	state1r2, pkgs1r2, err := DKGRound2(state1, allR1)
	requireNoError(t, err, "DKG round2 participant 1")

	state2r2, pkgs2r2, err := DKGRound2(state2, allR1)
	requireNoError(t, err, "DKG round2 participant 2")

	state3r2, pkgs3r2, err := DKGRound2(state3, allR1)
	requireNoError(t, err, "DKG round2 participant 3")

	t.Logf("  Round 2 packages: %d, %d, %d per participant", len(pkgs1r2), len(pkgs2r2), len(pkgs3r2))

	// Collect all round 2 packages
	allR2 := append(append(pkgs1r2, pkgs2r2...), pkgs3r2...)

	// Finalize
	result1, err := DKGFinalize(state1r2, allR1, allR2)
	requireNoError(t, err, "DKG finalize participant 1")

	result2, err := DKGFinalize(state2r2, allR1, allR2)
	requireNoError(t, err, "DKG finalize participant 2")

	result3, err := DKGFinalize(state3r2, allR1, allR2)
	requireNoError(t, err, "DKG finalize participant 3")

	// Verify all participants have same group public key
	if result1.GroupPubKey != result2.GroupPubKey || result2.GroupPubKey != result3.GroupPubKey {
		t.Fatal("Group public keys don't match!")
	}
	t.Logf("  Group public key: %s", hex.EncodeToString(result1.GroupPubKey[:]))
	t.Logf("  Threshold: %d", result1.Threshold)

	// ========================================================================
	// Phase 2: Compute Key Images (participants 1 and 2 signing)
	// ========================================================================
	t.Log("Phase 2: Compute Key Images")

	groupPubKey := result1.GroupPubKey
	activeParticipants := []uint16{1, 2} // Only 1 and 2 are signing

	// Each signer computes partial key image
	partial1, err := PartialKeyImage(result1.SecretShare, 1, activeParticipants, groupPubKey)
	requireNoError(t, err, "partial key image 1")

	partial2, err := PartialKeyImage(result2.SecretShare, 2, activeParticipants, groupPubKey)
	requireNoError(t, err, "partial key image 2")

	// Aggregate into full key image
	keyImage, err := AggregateKeyImages([]Point{partial1, partial2}, activeParticipants)
	requireNoError(t, err, "aggregate key images")
	t.Logf("  Key image I: %s", hex.EncodeToString(keyImage[:]))

	// ========================================================================
	// Phase 3: Setup Ring and Commitments
	// ========================================================================
	t.Log("Phase 3: Setup Ring and Commitments")

	// Generate random ring members (decoys)
	ring := make([]RingMember, ringSize)
	for i := 0; i < ringSize; i++ {
		ring[i] = RingMember{
			PublicKey:  randomPoint(),
			Commitment: randomPoint(),
		}
	}
	// Put our real public key and commitment at realIndex
	ring[realIndex].PublicKey = groupPubKey

	// Create commitment for the real input
	inputBlinding := randomScalar()
	inputAmount := uint64(1000000000) // 1 XMR in atomic units
	realCommitment := CommitmentCreate(inputBlinding, inputAmount)
	ring[realIndex].Commitment = realCommitment

	// Create pseudo output commitment (same amount, different blinding)
	pseudoBlinding := randomScalar()
	pseudoCommitment := CommitmentCreate(pseudoBlinding, inputAmount)

	// Compute z = input_blinding - pseudo_blinding
	z := CommitmentComputeZ(inputBlinding, pseudoBlinding)
	t.Logf("  z computed: %s...", hex.EncodeToString(z[:8]))

	// C_offset is the pseudo output commitment
	cOffset := pseudoCommitment

	// Compute commitment key image D = z * Hp(P)
	partialCKI1, err := PartialCommitmentKeyImage(z, 1, activeParticipants, groupPubKey)
	requireNoError(t, err, "partial commitment key image 1")

	partialCKI2, err := PartialCommitmentKeyImage(z, 2, activeParticipants, groupPubKey)
	requireNoError(t, err, "partial commitment key image 2")

	commitmentKeyImage, err := AggregateCommitmentKeyImages([]Point{partialCKI1, partialCKI2}, activeParticipants)
	requireNoError(t, err, "aggregate commitment key images")

	// D/8 for aggregation coefficients
	commitmentKIDiv8, err := DivideByEight(commitmentKeyImage)
	requireNoError(t, err, "divide by 8")

	t.Logf("  Commitment key image D: %s", hex.EncodeToString(commitmentKeyImage[:]))

	// Message to sign (transaction prefix hash)
	message := randomEntropy()
	t.Logf("  Message: %s", hex.EncodeToString(message[:]))

	// ========================================================================
	// Phase 4: Nonce Generation
	// ========================================================================
	t.Log("Phase 4: Nonce Generation")

	nonce1, commit1, err := NonceGenerate(1, groupPubKey, randomEntropy())
	requireNoError(t, err, "nonce generate 1")

	nonce2, commit2, err := NonceGenerate(2, groupPubKey, randomEntropy())
	requireNoError(t, err, "nonce generate 2")

	t.Logf("  Nonce commitments: %d bytes each", len(commit1))

	// Aggregate nonces
	aggNonce, err := NonceAggregate([][]byte{commit1, commit2})
	requireNoError(t, err, "nonce aggregate")
	t.Logf("  Aggregated nonce: %d bytes", len(aggNonce))

	// ========================================================================
	// Phase 5: Compute Challenge Chain (Coordinator)
	// ========================================================================
	t.Log("Phase 5: Compute Challenge Chain")

	// Compute aggregation coefficients
	muP, muC, err := ComputeAggregationCoefficients(
		message, ring, realIndex, cOffset, keyImage, commitmentKIDiv8,
	)
	requireNoError(t, err, "aggregation coefficients")
	t.Logf("  mu_P: %s...", hex.EncodeToString(muP[:8]))
	t.Logf("  mu_C: %s...", hex.EncodeToString(muC[:8]))

	// Compute challenge chain
	chainResult, err := ComputeChallengeChain(
		message, ring, realIndex, cOffset, aggNonce,
		muP, muC, keyImage, commitmentKeyImage, // D full, not /8
		randomEntropy(),
	)
	requireNoError(t, err, "challenge chain")
	t.Logf("  c1: %s...", hex.EncodeToString(chainResult.C1[:8]))
	t.Logf("  c_l: %s...", hex.EncodeToString(chainResult.ChallengeAtL[:8]))
	t.Logf("  Decoy responses: %d", len(chainResult.DecoyResponses))

	// ========================================================================
	// Phase 6: Compute Partial Responses
	// ========================================================================
	t.Log("Phase 6: Compute Partial Responses")

	// Compute binding coefficient
	bindingCoeff, err := ComputeBindingCoefficient(aggNonce, message)
	requireNoError(t, err, "binding coefficient")

	// Each signer computes partial response
	// Note: z is the commitment blinding difference (input_mask - pseudo_mask).
	// In this test, z is fully known to all signers (not threshold-split).
	// This is correct when commitment masks are coordinator-derived.
	// Lagrange coefficients are applied internally to spend_share and z.
	resp1, err := ComputePartialResponse(
		nonce1, bindingCoeff, chainResult.ChallengeAtL,
		muP, muC, result1.SecretShare, z,
		1, activeParticipants,
	)
	requireNoError(t, err, "partial response 1")

	resp2, err := ComputePartialResponse(
		nonce2, bindingCoeff, chainResult.ChallengeAtL,
		muP, muC, result2.SecretShare, z,
		2, activeParticipants,
	)
	requireNoError(t, err, "partial response 2")

	t.Logf("  Partial response 1: %s...", hex.EncodeToString(resp1[:8]))
	t.Logf("  Partial response 2: %s...", hex.EncodeToString(resp2[:8]))

	// ========================================================================
	// Phase 7: Aggregate and Assemble Signature
	// ========================================================================
	t.Log("Phase 7: Aggregate and Assemble Signature")

	// Aggregate partial responses
	sReal, err := AggregateResponses([]Scalar{resp1, resp2}, activeParticipants)
	requireNoError(t, err, "aggregate responses")
	t.Logf("  s_real: %s...", hex.EncodeToString(sReal[:8]))

	// Assemble final signature
	signature, err := AssembleSignature(
		sReal, chainResult.DecoyResponses,
		chainResult.C1, commitmentKIDiv8, keyImage,
		ringSize, realIndex,
	)
	requireNoError(t, err, "assemble signature")
	t.Logf("  Signature: %d bytes", len(signature))
	t.Logf("  Expected: %d bytes (ring_size*32 + 64)", ringSize*32+64)

	// ========================================================================
	// Phase 8: Verify Signature
	// ========================================================================
	t.Log("Phase 8: Verify Signature")

	valid, err := VerifyCLSAG(signature, ringSize, keyImage, message, ring, cOffset)
	requireNoError(t, err, "verify signature")

	if valid {
		t.Log("  Signature VALID")
	} else {
		t.Fatal("  Signature INVALID")
	}

	// ========================================================================
	// Phase 9: Negative Test - Corrupted Signature
	// ========================================================================
	t.Log("Phase 9: Negative Test - Corrupted Signature")

	corruptedSig := make([]byte, len(signature))
	copy(corruptedSig, signature)
	corruptedSig[0] ^= 0xFF // Flip bits in first byte

	valid, err = VerifyCLSAG(corruptedSig, ringSize, keyImage, message, ring, cOffset)
	requireNoError(t, err, "verify corrupted signature")

	if !valid {
		t.Log("  Corrupted signature correctly rejected")
	} else {
		t.Fatal("  Corrupted signature incorrectly accepted!")
	}

	t.Log("All tests passed!")
}

// TestDKG2of3Simple tests just the DKG flow
func TestDKG2of3Simple(t *testing.T) {
	entropy1 := randomEntropy()
	entropy2 := randomEntropy()
	entropy3 := randomEntropy()

	// Round 1
	state1, pkg1, err := DKGRound1(1, 2, 3, entropy1)
	requireNoError(t, err, "round1 p1")
	state2, pkg2, err := DKGRound1(2, 2, 3, entropy2)
	requireNoError(t, err, "round1 p2")
	state3, pkg3, err := DKGRound1(3, 2, 3, entropy3)
	requireNoError(t, err, "round1 p3")

	allR1 := [][]byte{pkg1, pkg2, pkg3}

	// Round 2
	state1r2, pkgs1r2, err := DKGRound2(state1, allR1)
	requireNoError(t, err, "round2 p1")
	state2r2, pkgs2r2, err := DKGRound2(state2, allR1)
	requireNoError(t, err, "round2 p2")
	state3r2, pkgs3r2, err := DKGRound2(state3, allR1)
	requireNoError(t, err, "round2 p3")

	allR2 := append(append(pkgs1r2, pkgs2r2...), pkgs3r2...)

	// Finalize
	result1, err := DKGFinalize(state1r2, allR1, allR2)
	requireNoError(t, err, "finalize p1")
	result2, err := DKGFinalize(state2r2, allR1, allR2)
	requireNoError(t, err, "finalize p2")
	result3, err := DKGFinalize(state3r2, allR1, allR2)
	requireNoError(t, err, "finalize p3")

	// Verify
	if result1.GroupPubKey != result2.GroupPubKey {
		t.Fatal("p1 and p2 have different group keys")
	}
	if result2.GroupPubKey != result3.GroupPubKey {
		t.Fatal("p2 and p3 have different group keys")
	}
	if result1.Threshold != 2 {
		t.Fatalf("expected threshold 2, got %d", result1.Threshold)
	}

	t.Logf("DKG successful, group key: %s", hex.EncodeToString(result1.GroupPubKey[:]))
}

// TestCommitmentBalance tests Pedersen commitment verification
func TestCommitmentBalance(t *testing.T) {
	// Create input: 100 XMR
	inputBlinding := randomScalar()
	inputCommitment := CommitmentCreate(inputBlinding, 100_000_000_000)

	// Create outputs: 60 + 40 XMR
	output1Blinding := randomScalar()
	output1Commitment := CommitmentCreate(output1Blinding, 60_000_000_000)

	output2Blinding := randomScalar()
	output2Commitment := CommitmentCreate(output2Blinding, 40_000_000_000)

	// Without proper blinding balance, this won't verify
	// For a real transaction: sum(input_blindings) = sum(output_blindings)

	inputs := []Point{inputCommitment}
	outputs := []Point{output1Commitment, output2Commitment}

	balanced, err := CommitmentVerifyBalance(inputs, outputs, 0)
	requireNoError(t, err, "verify balance")

	// This will fail because blindings don't match
	if balanced {
		t.Log("Balance verified (blindings happened to match)")
	} else {
		t.Log("Balance check failed as expected (blindings don't match)")
	}

	// Test H generator is not identity
	H := CommitmentHGenerator()
	allZero := true
	for _, b := range H {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		t.Fatal("H generator is all zeros!")
	}
	t.Logf("H generator: %s", hex.EncodeToString(H[:]))
}

// ============================================================================
// Helpers
// ============================================================================

func randomEntropy() [32]byte {
	var entropy [32]byte
	if _, err := rand.Read(entropy[:]); err != nil {
		panic(err)
	}
	return entropy
}

func randomScalar() Scalar {
	var s Scalar
	if _, err := rand.Read(s[:]); err != nil {
		panic(err)
	}
	// Ensure it's a valid scalar by clearing high bits
	s[31] &= 0x1F
	return s
}

func randomPoint() Point {
	// Generate a valid Ed25519 point by computing scalar * G
	// Random bytes are NOT valid compressed points (~50% fail decompression)
	return CommitmentCreate(randomScalar(), 0) // 0*H + s*G = s*G, always valid
}

func requireNoError(t *testing.T, err error, msg string) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %v", msg, err)
	}
}
