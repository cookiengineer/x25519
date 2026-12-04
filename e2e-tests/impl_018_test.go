package e2e_test

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"github.com/cookiengineer/x25519/protocol"
	"github.com/cookiengineer/x25519/testutil"
	"testing"
)

// TestE2E_IMPL_018_KeyTypeConfusion demonstrates X25519-IMPL-018.
func TestE2E_IMPL_018_KeyTypeConfusion(t *testing.T) {
	seed := testutil.Bytes(8202, ed25519.SeedSize)
	edPub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)

	// The same 32 bytes are accepted as an X25519 public key.
	c := ecdh.X25519()
	xPub, err := c.NewPublicKey(edPub)
	if err != nil {
		t.Fatalf("crypto/ecdh rejected a 32-byte Ed25519 public key: %v", err)
	}
	peer, err := c.GenerateKey(testutil.Reader(8203))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := peer.ECDH(xPub); err != nil {
		t.Fatalf("ECDH failed for the confused key type: %v", err)
	}
	if _, err := protocol.SharedSecret(peer.Bytes(), edPub); err != nil {
		t.Fatalf("protocol layer rejected the confused key type: %v", err)
	}
	t.Log("a 32-byte Ed25519 public key was silently accepted as an X25519 public key")
}
