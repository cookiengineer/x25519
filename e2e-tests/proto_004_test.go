package e2e_test

import (
	"bytes"
	"github.com/cookiengineer/x25519/curve"
	"github.com/cookiengineer/x25519/protocol"
	"github.com/cookiengineer/x25519/testutil"
	"testing"
)

// TestE2E_PROTO_004_EquivalentKeySubstitution demonstrates
// X25519-PROTO-004.
func TestE2E_PROTO_004_EquivalentKeySubstitution(t *testing.T) {
	alice, err := protocol.NewRawECDH(testutil.Reader(7203))
	if err != nil {
		t.Fatal(err)
	}
	bob, err := protocol.NewRawECDH(testutil.Reader(7204))
	if err != nil {
		t.Fatal(err)
	}
	equivalent, err := curve.EquivalentPublicKeyExample(bob.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	shared1, err := protocol.SharedSecret(alice.KeyPair.Private, bob.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	shared2, err := protocol.SharedSecret(alice.KeyPair.Private, equivalent)
	if err != nil {
		t.Fatal(err)
	}
	bobSide, err := protocol.SharedSecret(bob.KeyPair.Private, alice.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(shared1, shared2) || !bytes.Equal(shared1, bobSide) {
		t.Fatal("equivalent public key did not preserve the shared secret")
	}
	t.Logf("substituted equivalent key %x", equivalent)
}
