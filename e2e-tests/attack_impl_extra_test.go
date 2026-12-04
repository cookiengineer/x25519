package e2e_test

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/cookiengineer/x25519/curve"
	"github.com/cookiengineer/x25519/lab"
	"github.com/cookiengineer/x25519/protocol"
	"github.com/cookiengineer/x25519/testutil"
	"golang.org/x/crypto/nacl/box"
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

// TestE2E_IMPL_015_GenericInvalidCurve demonstrates X25519-IMPL-015.
func TestE2E_IMPL_015_GenericInvalidCurve(t *testing.T) {
	secret := int64(42)
	recovered, leaks, err := lab.InvalidCurveAttack(big.NewInt(secret))
	if err != nil {
		t.Fatal(err)
	}
	if recovered.Int64() != secret {
		t.Fatalf("recovered %s, want %d", recovered, secret)
	}
	t.Logf("generic invalid-curve fallback recovered scalar %d from %d leaks", recovered.Int64(), len(leaks))
}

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
