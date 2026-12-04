package ximpl_test

import (
	"bytes"
	"testing"

	"github.com/cookiengineer/x25519/curve"
	"github.com/cookiengineer/x25519/testutil"
	"golang.org/x/crypto/nacl/box"
)

// TestX25519_IMPL_002_BlocklistBypass demonstrates X25519-IMPL-002.
func TestX25519_IMPL_002_BlocklistBypass(t *testing.T) {
	blocklist := func(u []byte) bool {
		for _, low := range curve.KnownLowOrderU() {
			if bytes.Equal(u, low) {
				return true
			}
		}
		return false
	}

	for _, low := range curve.KnownLowOrderU() {
		if !blocklist(low) {
			t.Fatalf("canonical low-order point %x is not in the blocklist", low)
		}
		bypasses := 0
		for i, variant := range curve.NonCanonicalVariants(low) {
			if i == 0 {
				continue
			}
			if blocklist(variant) {
				continue // some variants are identical to a canonical entry
			}
			if !curve.IsZero(curve.X25519Raw(curve.ClampScalar(testutil.Bytes(1, 32)), variant)) {
				t.Fatalf("non-canonical variant %x is not low order", variant)
			}
			bypasses++
			t.Logf("blocklist bypass: %x -> %x", low, variant)
		}
		if bypasses == 0 {
			t.Fatalf("no non-canonical bypass found for low-order point %x", low)
		}
	}
}

// TestX25519_IMPL_004_BoxLowOrder demonstrates X25519-IMPL-004.
func TestX25519_IMPL_004_BoxLowOrder(t *testing.T) {
	low := curve.KnownLowOrderU()[0]
	var recipientPublic [32]byte
	copy(recipientPublic[:], low)

	_, senderPrivate, err := box.GenerateKey(testutil.Reader(11))
	if err != nil {
		t.Fatal(err)
	}
	_, attackerPrivate, err := box.GenerateKey(testutil.Reader(12))
	if err != nil {
		t.Fatal(err)
	}

	message := []byte("this message is supposed to be confidential")
	var nonce [24]byte
	nonce[0] = 1
	ciphertext := box.Seal(nil, message, &nonce, &recipientPublic, senderPrivate)

	// The attacker only knows the recipient's low-order public key and any
	// private key. The shared X25519 value is always zero.
	got, ok := box.Open(nil, ciphertext, &nonce, &recipientPublic, attackerPrivate)
	if !ok {
		t.Fatal("attacker could not open a box encrypted to a low-order key")
	}
	if !bytes.Equal(got, message) {
		t.Fatalf("attacker recovered %q, want %q", got, message)
	}
}

// TestX25519_IMPL_004_BoxNonCanonicalBypass demonstrates that a canonical
// blocklist does not prevent the nacl/box issue.
func TestX25519_IMPL_004_BoxNonCanonicalBypass(t *testing.T) {
	low := curve.KnownLowOrderU()[1]
	_, senderPrivate, err := box.GenerateKey(testutil.Reader(21))
	if err != nil {
		t.Fatal(err)
	}
	_, attackerPrivate, err := box.GenerateKey(testutil.Reader(22))
	if err != nil {
		t.Fatal(err)
	}
	message := []byte("non-canonical low-order key")
	var nonce [24]byte
	nonce[0] = 2

	accepted := 0
	for i, variant := range curve.NonCanonicalVariants(low) {
		if i == 0 {
			continue
		}
		var pub [32]byte
		copy(pub[:], variant)
		ct := box.Seal(nil, message, &nonce, &pub, senderPrivate)
		got, ok := box.Open(nil, ct, &nonce, &pub, attackerPrivate)
		if ok && bytes.Equal(got, message) {
			accepted++
			t.Logf("non-canonical low-order key accepted: %x", variant)
		}
	}
	if accepted == 0 {
		t.Fatal("no non-canonical low-order encoding was accepted")
	}
}
