package e2e_test

import (
	"bytes"
	"github.com/cookiengineer/x25519/lab"
	"github.com/cookiengineer/x25519/protocol"
	"github.com/cookiengineer/x25519/testutil"
	"testing"
)

// TestE2E_IMPL_016_WeakPassphrase demonstrates X25519-IMPL-016.
func TestE2E_IMPL_016_WeakPassphrase(t *testing.T) {
	const target = "hunter2"
	targetPublic, err := lab.WeakPassphrasePublic(target)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := protocol.NewRawECDH(testutil.Reader(7303))
	if err != nil {
		t.Fatal(err)
	}
	dictionary := []string{"password", "123456", "letmein", "hunter2"}
	passphrase, privateKey, err := lab.BruteForcePassphrase(targetPublic, dictionary)
	if err != nil {
		t.Fatal(err)
	}
	if passphrase != target {
		t.Fatalf("recovered %q, want %q", passphrase, target)
	}
	shared, err := protocol.SharedSecret(privateKey, peer.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	peerShared, err := protocol.SharedSecret(peer.KeyPair.Private, targetPublic)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(shared, peerShared) {
		t.Fatal("attacker did not recover the shared secret")
	}
	ch, _ := protocol.NewChannel(shared)
	attacker, _ := protocol.NewChannel(shared)
	message := []byte("weak passphrase")
	ct, err := ch.Seal(message)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := attacker.Open(ct)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pt, message) {
		t.Fatal("attacker could not decrypt")
	}
	t.Logf("offline dictionary recovered passphrase %q", passphrase)
}
