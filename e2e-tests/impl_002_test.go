package e2e_test

import (
	"bytes"
	"github.com/cookiengineer/x25519/curve"
	"github.com/cookiengineer/x25519/testutil"
	"golang.org/x/crypto/nacl/box"
	"testing"
)

// TestE2E_IMPL_002_NonCanonicalBlocklistBypass demonstrates
// X25519-IMPL-002.
func TestE2E_IMPL_002_NonCanonicalBlocklistBypass(t *testing.T) {
	canonicalLowOrder := curve.KnownLowOrderU()[0]
	blocklisted := func(u []byte) bool {
		for _, low := range curve.KnownLowOrderU() {
			if bytes.Equal(u, low) {
				return true
			}
		}
		return false
	}
	if !blocklisted(canonicalLowOrder) {
		t.Fatal("canonical low-order point is not blocklisted")
	}
	var bypass []byte
	for _, variant := range curve.NonCanonicalVariants(canonicalLowOrder) {
		if !blocklisted(variant) && curve.IsZero(curve.X25519Raw(curve.ClampScalar(testutil.Bytes(1, 32)), variant)) {
			bypass = variant
			break
		}
	}
	if bypass == nil {
		t.Fatal("no non-canonical bypass found")
	}

	var recipient [32]byte
	copy(recipient[:], bypass)
	_, sender, err := box.GenerateKey(testutil.Reader(7301))
	if err != nil {
		t.Fatal(err)
	}
	_, attacker, err := box.GenerateKey(testutil.Reader(7302))
	if err != nil {
		t.Fatal(err)
	}
	message := []byte("bypass")
	var nonce [24]byte
	nonce[0] = 1
	ct := box.Seal(nil, message, &nonce, &recipient, sender)
	got, ok := box.Open(nil, ct, &nonce, &recipient, attacker)
	if !ok || !bytes.Equal(got, message) {
		t.Fatal("attacker could not use the non-canonical low-order key")
	}
	t.Logf("canonical blocklist missed low-order variant %x", bypass)
}
