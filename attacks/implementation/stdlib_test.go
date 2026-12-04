package ximpl_test

import (
	"bytes"
	"crypto/ecdh"
	"testing"

	"github.com/cookiengineer/x25519/curve"
	"github.com/cookiengineer/x25519/testutil"
	"golang.org/x/crypto/curve25519"
)

// TestX25519_IMPL_013_ECDHRejectsLowOrder demonstrates X25519-IMPL-013.
func TestX25519_IMPL_013_ECDHRejectsLowOrder(t *testing.T) {
	c := ecdh.X25519()
	priv, err := c.GenerateKey(testutil.Reader(1))
	if err != nil {
		t.Fatal(err)
	}
	for _, low := range curve.KnownLowOrderU() {
		for _, variant := range curve.NonCanonicalVariants(low) {
			pub, err := c.NewPublicKey(variant)
			if err != nil {
				t.Fatalf("NewPublicKey rejected a 32-byte low-order variant: %v", err)
			}
			if _, err := priv.ECDH(pub); err == nil {
				t.Fatalf("ECDH accepted low-order variant %x", variant)
			}
		}
	}
}

// TestX25519_IMPL_014_ECDHAcceptsNonCanonical demonstrates X25519-IMPL-014.
func TestX25519_IMPL_014_ECDHAcceptsNonCanonical(t *testing.T) {
	c := ecdh.X25519()
	priv, err := c.GenerateKey(testutil.Reader(2))
	if err != nil {
		t.Fatal(err)
	}
	u := testutil.MustHex(t, "0900000000000000000000000000000000000000000000000000000000000000")
	wantPub, err := c.NewPublicKey(u)
	if err != nil {
		t.Fatal(err)
	}
	want, err := priv.ECDH(wantPub)
	if err != nil {
		t.Fatal(err)
	}
	for _, variant := range curve.NonCanonicalVariants(u) {
		pub, err := c.NewPublicKey(variant)
		if err != nil {
			t.Fatalf("NewPublicKey rejected non-canonical encoding %x: %v", variant, err)
		}
		got, err := priv.ECDH(pub)
		if err != nil {
			t.Fatalf("ECDH rejected non-canonical encoding %x: %v", variant, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("non-canonical encoding %x produced a different secret", variant)
		}
	}
}

// TestX25519_IMPL_001_LegacyScalarMult demonstrates X25519-IMPL-001.
func TestX25519_IMPL_001_LegacyScalarMult(t *testing.T) {
	var scalar, point, out [32]byte
	copy(scalar[:], curve.ClampScalar(testutil.Bytes(3, 32)))
	copy(point[:], curve.KnownLowOrderU()[1])

	curve25519.ScalarMult(&out, &scalar, &point)
	if !curve.IsZero(out[:]) {
		t.Fatalf("legacy ScalarMult produced %x, want zero", out)
	}

	if _, err := curve25519.X25519(scalar[:], point[:]); err == nil {
		t.Fatal("curve25519.X25519 accepted a low-order point")
	}
}
