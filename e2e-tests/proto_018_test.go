package e2e_test

import (
	"bytes"
	"github.com/cookiengineer/x25519/protocol"
	"github.com/cookiengineer/x25519/testutil"
	"testing"
)

// TestE2E_PROTO_018_MissingKeyConfirmation demonstrates X25519-PROTO-018.
func TestE2E_PROTO_018_MissingKeyConfirmation(t *testing.T) {
	shared := testutil.Bytes(7212, 32)
	keyAlice, err := protocol.DeriveKey(shared, protocol.Transcript("hs", []byte("alice-view")), "handshake", 32)
	if err != nil {
		t.Fatal(err)
	}
	keyBob, err := protocol.DeriveKey(shared, protocol.Transcript("hs", []byte("bob-view")), "handshake", 32)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(keyAlice, keyBob) {
		t.Fatal("different transcripts unexpectedly produced the same key")
	}
	aliceChannel, _ := protocol.NewChannel(keyAlice)
	bobChannel, _ := protocol.NewChannel(keyBob)
	message := []byte("no confirmation")
	ct, err := aliceChannel.Seal(message)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bobChannel.Open(ct); err == nil {
		t.Fatal("mismatched keys still decrypted")
	}
	t.Log("both sides could believe the handshake succeeded, but their keys differed and traffic failed")
}
