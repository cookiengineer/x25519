package e2e_test

import (
	"bytes"
	"github.com/cookiengineer/x25519/protocol"
	"github.com/cookiengineer/x25519/testutil"
	"testing"
)

// TestE2E_PROTO_001_UnauthenticatedECDH_MITM shows that raw X25519 provides no
// authentication: an active attacker terminates both sides.
func TestE2E_PROTO_001_UnauthenticatedECDH_MITM(t *testing.T) {
	alice, _ := protocol.NewRawECDH(testutil.Reader(1001))
	bob, _ := protocol.NewRawECDH(testutil.Reader(1002))
	malloryToAlice, _ := protocol.NewRawECDH(testutil.Reader(1003))
	malloryToBob, _ := protocol.NewRawECDH(testutil.Reader(1004))

	aliceKey, err := alice.SessionKey(malloryToAlice.PublicKey(), nil)
	if err != nil {
		t.Fatal(err)
	}
	bobKey, err := bob.SessionKey(malloryToBob.PublicKey(), nil)
	if err != nil {
		t.Fatal(err)
	}
	attackerAliceKey, err := malloryToAlice.SessionKey(alice.PublicKey(), nil)
	if err != nil {
		t.Fatal(err)
	}
	attackerBobKey, err := malloryToBob.SessionKey(bob.PublicKey(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(aliceKey, attackerAliceKey) || !bytes.Equal(bobKey, attackerBobKey) {
		t.Fatal("MITM could not recover both session keys")
	}
	t.Log("attacker recovered both unauthenticated session keys")
}
