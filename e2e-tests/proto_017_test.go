package e2e_test

import (
	"bytes"
	"github.com/cookiengineer/x25519/protocol"
	"github.com/cookiengineer/x25519/testutil"
	"testing"
)

// TestE2E_PROTO_017_KeyShareReplay demonstrates X25519-PROTO-017.
func TestE2E_PROTO_017_KeyShareReplay(t *testing.T) {
	alicePriv := testutil.Bytes(7210, 32)
	bobPriv := testutil.Bytes(7211, 32)
	alice, err := protocol.RawECDHFromPrivate(alicePriv)
	if err != nil {
		t.Fatal(err)
	}
	bob, err := protocol.RawECDHFromPrivate(bobPriv)
	if err != nil {
		t.Fatal(err)
	}
	key1, err := alice.SessionKey(bob.PublicKey(), nil)
	if err != nil {
		t.Fatal(err)
	}
	alice2, _ := protocol.RawECDHFromPrivate(alicePriv)
	bob2, _ := protocol.RawECDHFromPrivate(bobPriv)
	key2, err := alice2.SessionKey(bob2.PublicKey(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(key1, key2) {
		t.Fatal("replayed key shares produced different keys")
	}
	ch1, _ := protocol.NewChannel(key1)
	ch2, _ := protocol.NewChannel(key2)
	message := []byte("replayed key share")
	ct, err := ch1.Seal(message)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := ch2.Open(ct)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pt, message) {
		t.Fatal("replayed ciphertext did not open")
	}
	t.Log("replayed key shares reused the same session key")
}
