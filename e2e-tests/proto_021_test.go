package e2e_test

import (
	"bytes"
	"github.com/cookiengineer/x25519/lab"
	"github.com/cookiengineer/x25519/protocol"
	"github.com/cookiengineer/x25519/testutil"
	"testing"
)

// TestE2E_PROTO_021_HarvestNowDecryptLater demonstrates X25519-PROTO-021.
func TestE2E_PROTO_021_HarvestNowDecryptLater(t *testing.T) {
	alice, err := protocol.NewRawECDH(testutil.Reader(8103))
	if err != nil {
		t.Fatal(err)
	}
	bob, err := protocol.NewRawECDH(testutil.Reader(8104))
	if err != nil {
		t.Fatal(err)
	}
	key, err := alice.SessionKey(bob.PublicKey(), nil)
	if err != nil {
		t.Fatal(err)
	}
	ch, err := protocol.NewChannel(key)
	if err != nil {
		t.Fatal(err)
	}
	message := []byte("harvested traffic")
	ct, err := ch.Seal(message)
	if err != nil {
		t.Fatal(err)
	}

	// A future quantum attacker recovers the recorded private key. This is a
	// model, not a present-day break of X25519.
	recoveredPrivate := lab.FutureQuantumBreak(alice.KeyPair.Private)
	attackerSession, err := protocol.RawECDHFromPrivate(recoveredPrivate)
	if err != nil {
		t.Fatal(err)
	}
	attackerKey, err := attackerSession.SessionKey(bob.PublicKey(), nil)
	if err != nil {
		t.Fatal(err)
	}
	attacker, err := protocol.NewChannel(attackerKey)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := attacker.Open(ct)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pt, message) {
		t.Fatalf("attacker recovered %q, want %q", pt, message)
	}
	t.Log("simulated future quantum break decrypted recorded X25519 traffic; hybrid KEMs are the mitigation")
}
