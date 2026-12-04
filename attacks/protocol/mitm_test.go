package xproto_test

import (
	"bytes"
	"testing"

	"github.com/cookiengineer/x25519/protocol"
	"github.com/cookiengineer/x25519/testutil"
)

// TestX25519_PROTO_001_MITM demonstrates X25519-PROTO-001.
func TestX25519_PROTO_001_MITM(t *testing.T) {
	alice, err := protocol.NewRawECDH(testutil.Reader(1))
	if err != nil {
		t.Fatal(err)
	}
	bob, err := protocol.NewRawECDH(testutil.Reader(2))
	if err != nil {
		t.Fatal(err)
	}
	attackerToBob, err := protocol.NewRawECDH(testutil.Reader(3))
	if err != nil {
		t.Fatal(err)
	}
	attackerToAlice, err := protocol.NewRawECDH(testutil.Reader(4))
	if err != nil {
		t.Fatal(err)
	}

	// Alice talks to attackerToAlice; Bob talks to attackerToBob.
	aliceKey, err := alice.SessionKey(attackerToAlice.PublicKey(), nil)
	if err != nil {
		t.Fatal(err)
	}
	bobKey, err := bob.SessionKey(attackerToBob.PublicKey(), nil)
	if err != nil {
		t.Fatal(err)
	}
	attackerKeyForAlice, err := attackerToAlice.SessionKey(alice.PublicKey(), nil)
	if err != nil {
		t.Fatal(err)
	}
	attackerKeyForBob, err := attackerToBob.SessionKey(bob.PublicKey(), nil)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(aliceKey, attackerKeyForAlice) {
		t.Fatal("attacker did not recover Alice's session key")
	}
	if !bytes.Equal(bobKey, attackerKeyForBob) {
		t.Fatal("attacker did not recover Bob's session key")
	}
	if bytes.Equal(aliceKey, bobKey) {
		t.Fatal("test setup error: Alice and Bob unexpectedly share a key")
	}
}
