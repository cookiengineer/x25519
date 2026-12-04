package e2e_test

import (
	"bytes"
	"github.com/cookiengineer/x25519/curve"
	"github.com/cookiengineer/x25519/testutil"
	"golang.org/x/crypto/nacl/box"
	"testing"
)

// TestE2E_IMPL_004_BoxLowOrder shows a real x/crypto/nacl/box confidentiality failure
// when a low-order recipient public key is accepted.
func TestE2E_IMPL_004_BoxLowOrder(t *testing.T) {
	var recipient [32]byte
	copy(recipient[:], curve.KnownLowOrderU()[0])
	_, sender, _ := box.GenerateKey(testutil.Reader(1201))
	_, attacker, _ := box.GenerateKey(testutil.Reader(1202))
	message := []byte("confidential")
	var nonce [24]byte
	nonce[0] = 7
	ct := box.Seal(nil, message, &nonce, &recipient, sender)
	got, ok := box.Open(nil, ct, &nonce, &recipient, attacker)
	if !ok || !bytes.Equal(got, message) {
		t.Fatal("attacker could not open the low-order box")
	}
	t.Log("attacker decrypted a box encrypted to a low-order recipient key")
}
