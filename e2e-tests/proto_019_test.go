package e2e_test

import (
	"bytes"
	"github.com/cookiengineer/x25519/protocol"
	"github.com/cookiengineer/x25519/testutil"
	"testing"
)

// TestE2E_PROTO_019_RawSharedSecretDowngrade demonstrates X25519-PROTO-019.
func TestE2E_PROTO_019_RawSharedSecretDowngrade(t *testing.T) {
	offered := []protocol.KEMSuite{protocol.SuiteRawSharedSecret, protocol.SuiteX25519}
	supported := []protocol.KEMSuite{protocol.SuiteRawSharedSecret}
	selected, err := protocol.Negotiate(offered, supported)
	if err != nil {
		t.Fatal(err)
	}
	if selected != protocol.SuiteRawSharedSecret {
		t.Fatalf("selected %q, want raw downgrade", selected)
	}
	alice, _ := protocol.NewRawECDH(testutil.Reader(7213))
	bob, _ := protocol.NewRawECDH(testutil.Reader(7214))
	shared1, err := alice.Shared(bob.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	shared2, err := alice.Shared(bob.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(shared1, shared2) {
		t.Fatal("raw shared secret is not deterministic")
	}
	ch1, err := protocol.NewChannel(shared1)
	if err != nil {
		t.Fatal(err)
	}
	ch2, err := protocol.NewChannel(shared2)
	if err != nil {
		t.Fatal(err)
	}
	message := []byte("raw shared secret")
	ct, err := ch1.Seal(message)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := ch2.Open(ct)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pt, message) {
		t.Fatal("raw-mode replay failed")
	}
	t.Log("downgrade to raw X25519 output removed transcript/domain separation")
}
