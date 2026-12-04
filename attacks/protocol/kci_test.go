package xproto_test

import (
	"bytes"
	"testing"

	"github.com/cookiengineer/x25519/protocol"
	"github.com/cookiengineer/x25519/testutil"
)

// TestX25519_PROTO_002_KCI demonstrates X25519-PROTO-002.
func TestX25519_PROTO_002_KCI(t *testing.T) {
	alice, err := protocol.NewStaticIdentity(testutil.Reader(10))
	if err != nil {
		t.Fatal(err)
	}
	bob, err := protocol.NewStaticIdentity(testutil.Reader(20))
	if err != nil {
		t.Fatal(err)
	}
	label := "static-dh|alice|bob"

	aliceKey, aliceTag, err := alice.Compute(bob.PublicKey(), label)
	if err != nil {
		t.Fatal(err)
	}
	bobKey, bobTag, err := bob.Compute(alice.PublicKey(), label)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(aliceKey, bobKey) || !bytes.Equal(aliceTag, bobTag) {
		t.Fatal("honest static DH does not agree")
	}

	// Alice's long-term private key is compromised. The attacker can compute
	// the same key with Bob's public key.
	attackerKey, attackerTag, err := protocol.StaticDHKeyAndTag(alice.KeyPair.Private, bob.PublicKey(), label)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(attackerKey, aliceKey) {
		t.Fatal("attacker did not recover the static-DH key")
	}
	if !protocol.VerifyStaticTag(aliceKey, attackerTag, label) {
		t.Fatal("Alice rejected the attacker's valid tag")
	}

	// A stronger impersonation uses an attacker-chosen peer key: Alice
	// computes the same value with the rogue key and accepts the tag.
	rogue, err := protocol.NewRawECDH(testutil.Reader(21))
	if err != nil {
		t.Fatal(err)
	}
	rogueKey, rogueTag, err := protocol.StaticDHKeyAndTag(alice.KeyPair.Private, rogue.PublicKey(), label)
	if err != nil {
		t.Fatal(err)
	}
	aliceRogueKey, _, err := alice.Compute(rogue.PublicKey(), label)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(rogueKey, aliceRogueKey) {
		t.Fatal("attacker did not match Alice's rogue-key computation")
	}
	if !protocol.VerifyStaticTag(aliceRogueKey, rogueTag, label) {
		t.Fatal("Alice rejected the attacker's rogue-key tag")
	}
}

// TestX25519_PROTO_013_SignedECDHMitigation demonstrates X25519-PROTO-013.
func TestX25519_PROTO_013_SignedECDHMitigation(t *testing.T) {
	aliceID, err := protocol.NewIdentity(testutil.Reader(30))
	if err != nil {
		t.Fatal(err)
	}
	bobID, err := protocol.NewIdentity(testutil.Reader(40))
	if err != nil {
		t.Fatal(err)
	}

	alice, err := protocol.NewSignedECDH(aliceID, "Alice", "Bob", "signed-ecdh-test", true, testutil.Reader(31))
	if err != nil {
		t.Fatal(err)
	}
	bob, err := protocol.NewSignedECDH(bobID, "Bob", "Alice", "signed-ecdh-test", true, testutil.Reader(41))
	if err != nil {
		t.Fatal(err)
	}

	init := alice.InitMessage()
	resp, bobKey, err := bob.Respond(init, aliceID.Public)
	if err != nil {
		t.Fatal(err)
	}
	aliceKey, err := alice.Finish(resp, bobID.Public)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(aliceKey, bobKey) {
		t.Fatal("signed handshake keys do not agree")
	}

	// A MITM using Alice's compromised signing key still cannot sign as Bob.
	attacker, err := protocol.NewSignedECDH(aliceID, "Bob", "Alice", "signed-ecdh-test", true, testutil.Reader(32))
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = attacker.Respond(init, aliceID.Public)
	if err != nil {
		t.Fatalf("attacker failed to create a response with Alice's key: %v", err)
	}
	// The attacker's response is signed by Alice, not Bob, so Alice rejects it.
	rogueInit, err := protocol.NewSignedECDH(aliceID, "Alice", "Bob", "signed-ecdh-test", true, testutil.Reader(33))
	if err != nil {
		t.Fatal(err)
	}
	msg := rogueInit.InitMessage()
	rogueResp, _, err := attacker.Respond(msg, aliceID.Public)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rogueInit.Finish(rogueResp, bobID.Public); err == nil {
		t.Fatal("Alice accepted a response signed with the wrong identity")
	}
}

// TestX25519_PROTO_013_RejectsMalformedIdentityKeys demonstrates
// X25519-PROTO-013. Malformed public keys must return an error rather than
// reaching ed25519.Verify, which panics on the wrong length.
func TestX25519_PROTO_013_RejectsMalformedIdentityKeys(t *testing.T) {
	if _, err := protocol.NewSignedECDH(nil, "Alice", "Bob", "signed-ecdh-test", true, testutil.Reader(33)); err == nil {
		t.Fatal("NewSignedECDH accepted a nil identity")
	}
	aliceID, err := protocol.NewIdentity(testutil.Reader(34))
	if err != nil {
		t.Fatal(err)
	}
	bobID, err := protocol.NewIdentity(testutil.Reader(35))
	if err != nil {
		t.Fatal(err)
	}
	alice, err := protocol.NewSignedECDH(aliceID, "Alice", "Bob", "signed-ecdh-test", true, testutil.Reader(36))
	if err != nil {
		t.Fatal(err)
	}
	bob, err := protocol.NewSignedECDH(bobID, "Bob", "Alice", "signed-ecdh-test", true, testutil.Reader(37))
	if err != nil {
		t.Fatal(err)
	}

	init := alice.InitMessage()
	if _, _, err := bob.Respond(init, []byte{1, 2, 3}); err == nil {
		t.Fatal("Respond accepted a malformed initiator identity key")
	}

	resp, bobKey, err := bob.Respond(init, aliceID.Public)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := alice.Finish(resp, []byte{1, 2, 3}); err == nil {
		t.Fatal("Finish accepted a malformed responder identity key")
	}
	aliceKey, err := alice.Finish(resp, bobID.Public)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(aliceKey, bobKey) {
		t.Fatal("valid handshake keys do not agree")
	}
}
