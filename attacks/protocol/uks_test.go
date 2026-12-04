package xproto_test

import (
	"bytes"
	"crypto/ed25519"
	"testing"

	"github.com/cookiengineer/x25519/curve"
	"github.com/cookiengineer/x25519/protocol"
	"github.com/cookiengineer/x25519/testutil"
)

// TestX25519_PROTO_003_UKS demonstrates X25519-PROTO-003.
func TestX25519_PROTO_003_UKS(t *testing.T) {
	aliceID, err := protocol.NewIdentity(testutil.Reader(50))
	if err != nil {
		t.Fatal(err)
	}
	bobID, err := protocol.NewIdentity(testutil.Reader(60))
	if err != nil {
		t.Fatal(err)
	}
	malloryID, err := protocol.NewIdentity(testutil.Reader(64))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(malloryID.Public, aliceID.Public) {
		t.Fatal("test setup error: Mallory and Alice share a key")
	}

	// No identity binding: signatures cover only the ephemeral keys.
	alice, err := protocol.NewSignedECDH(aliceID, "Alice", "Bob", "uks-test", false, testutil.Reader(51))
	if err != nil {
		t.Fatal(err)
	}
	// Bob believes the initiator is Mallory. The attacker-controlled directory
	// maps "Mallory" to Alice's real key, so Bob accepts Alice's signature.
	bob, err := protocol.NewSignedECDH(bobID, "Bob", "Mallory", "uks-test", false, testutil.Reader(61))
	if err != nil {
		t.Fatal(err)
	}
	directory := map[string]ed25519.PublicKey{"Mallory": aliceID.Public}

	init := alice.InitMessage()
	resp, bobKey, err := bob.Respond(init, directory["Mallory"])
	if err != nil {
		t.Fatal(err)
	}
	aliceKey, err := alice.Finish(resp, bobID.Public)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(aliceKey, bobKey) {
		t.Fatal("UKS setup did not produce the same key")
	}
	// Alice believes she is talking to Bob; Bob believes he is talking to
	// Mallory. Both accept the same key.
}

// TestX25519_PROTO_003_UKSMitigation demonstrates the identity-binding
// mitigation.
func TestX25519_PROTO_003_UKSMitigation(t *testing.T) {
	aliceID, err := protocol.NewIdentity(testutil.Reader(52))
	if err != nil {
		t.Fatal(err)
	}
	bobID, err := protocol.NewIdentity(testutil.Reader(62))
	if err != nil {
		t.Fatal(err)
	}
	malloryID, err := protocol.NewIdentity(testutil.Reader(65))
	if err != nil {
		t.Fatal(err)
	}
	alice, err := protocol.NewSignedECDH(aliceID, "Alice", "Bob", "uks-test", true, testutil.Reader(53))
	if err != nil {
		t.Fatal(err)
	}
	bob, err := protocol.NewSignedECDH(bobID, "Bob", "Mallory", "uks-test", true, testutil.Reader(63))
	if err != nil {
		t.Fatal(err)
	}
	directory := map[string]ed25519.PublicKey{"Mallory": malloryID.Public}
	init := alice.InitMessage()
	if _, _, err := bob.Respond(init, directory["Mallory"]); err == nil {
		t.Fatal("identity-binding handshake accepted a mismatched peer identity")
	}
}

// TestX25519_PROTO_004_EquivalentKeyUKS demonstrates X25519-PROTO-004.
func TestX25519_PROTO_004_EquivalentKeyUKS(t *testing.T) {
	alice, err := protocol.NewRawECDH(testutil.Reader(70))
	if err != nil {
		t.Fatal(err)
	}
	bob, err := protocol.NewRawECDH(testutil.Reader(71))
	if err != nil {
		t.Fatal(err)
	}
	bobPublic := bob.PublicKey()
	equivalent, err := curve.EquivalentPublicKeyExample(bobPublic)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(equivalent, bobPublic) {
		t.Fatal("equivalent key is not distinct")
	}

	sharedBob, err := protocol.SharedSecret(alice.KeyPair.Private, bobPublic)
	if err != nil {
		t.Fatal(err)
	}
	sharedEquivalent, err := protocol.SharedSecret(alice.KeyPair.Private, equivalent)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sharedBob, sharedEquivalent) {
		t.Fatal("equivalent public key produced a different shared secret")
	}

	// Bob computes the same value using his private key and Alice's public
	// key, even though Alice used a different public key byte string as
	// "Mallory's" identity.
	bobSide, err := protocol.SharedSecret(bob.KeyPair.Private, alice.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bobSide, sharedEquivalent) {
		t.Fatal("Bob and Alice do not agree under key substitution")
	}
}
