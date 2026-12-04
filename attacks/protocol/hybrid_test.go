package xproto_test

import (
	"bytes"
	"testing"

	"github.com/cookiengineer/x25519/protocol"
	"github.com/cookiengineer/x25519/testutil"
)

// TestX25519_PROTO_010_FlawedHybridCombiner demonstrates
// X25519-PROTO-010.
func TestX25519_PROTO_010_FlawedHybridCombiner(t *testing.T) {
	xSecret := make([]byte, 32) // e.g. a low-order X25519 contribution
	pqSecret := testutil.Bytes(110, 32)
	context := []byte("hybrid context")

	flawed := protocol.FlawedX25519OnlyCombiner(xSecret, pqSecret, context)
	if !bytes.Equal(flawed, xSecret) {
		t.Fatal("flawed combiner did not collapse to the X25519 secret")
	}
	// An attacker who knows the X25519 contribution (here all-zero) knows the
	// entire flawed hybrid key, regardless of the PQ contribution.
	attackerGuess := make([]byte, 32)
	if !bytes.Equal(flawed, attackerGuess) {
		t.Fatal("attacker does not know the flawed hybrid key")
	}

	correct1, err := protocol.CorrectHybridCombiner(xSecret, pqSecret, context)
	if err != nil {
		t.Fatal(err)
	}
	correct2, err := protocol.CorrectHybridCombiner(xSecret, testutil.Bytes(111, 32), context)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(correct1, correct2) {
		t.Fatal("correct combiner ignored the PQ component")
	}
	if bytes.Equal(correct1, xSecret) {
		t.Fatal("correct combiner leaked the raw X25519 secret")
	}
}
