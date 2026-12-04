package e2e_test

import (
	"bytes"
	"github.com/cookiengineer/x25519/protocol"
	"github.com/cookiengineer/x25519/testutil"
	"testing"
)

// TestE2E_PROTO_002_KCI demonstrates X25519-PROTO-002.
func TestE2E_PROTO_002_KCI(t *testing.T) {
	alice, err := protocol.NewStaticIdentity(testutil.Reader(7201))
	if err != nil {
		t.Fatal(err)
	}
	bob, err := protocol.NewStaticIdentity(testutil.Reader(7202))
	if err != nil {
		t.Fatal(err)
	}
	label := "static-dh|alice|bob"
	aliceKey, aliceTag, err := alice.Compute(bob.PublicKey(), label)
	if err != nil {
		t.Fatal(err)
	}
	if !protocol.VerifyStaticTag(aliceKey, aliceTag, label) {
		t.Fatal("honest static-DH tag did not verify")
	}
	if _, _, err := bob.Compute(alice.PublicKey(), label); err != nil {
		t.Fatal(err)
	}
	// Alice's static key is compromised; the attacker computes the tag with
	// Bob's public key and is accepted as Bob.
	attackerKey, attackerTag, err := protocol.StaticDHKeyAndTag(alice.KeyPair.Private, bob.PublicKey(), label)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(attackerKey, aliceKey) || !protocol.VerifyStaticTag(aliceKey, attackerTag, label) {
		t.Fatal("KCI attacker was not accepted")
	}

	// The stronger impersonation uses an attacker-chosen peer key. Alice
	// derives the same rogue key and accepts the attacker's tag.
	rogue, err := protocol.NewRawECDH(testutil.Reader(7215))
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
	if !bytes.Equal(rogueKey, aliceRogueKey) || !protocol.VerifyStaticTag(aliceRogueKey, rogueTag, label) {
		t.Fatal("KCI attacker was not accepted under a rogue peer key")
	}
	t.Log("compromise of Alice's static key allowed impersonation with Bob's or a rogue key")
}
