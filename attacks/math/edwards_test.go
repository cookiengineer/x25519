package xmath_test

import (
	"bytes"
	"crypto/ed25519"
	"testing"

	"github.com/cookiengineer/x25519/curve"
	"github.com/cookiengineer/x25519/testutil"
)

// TestX25519_MATH_008_BasePointConversion checks the standard base point.
func TestX25519_MATH_008_BasePointConversion(t *testing.T) {
	edBase := testutil.MustHex(t, "5866666666666666666666666666666666666666666666666666666666666666")
	x, err := curve.Ed25519PublicKeyToX25519(edBase)
	if err != nil {
		t.Fatal(err)
	}
	want := make([]byte, 32)
	want[0] = curve.BaseU
	if !bytes.Equal(x, want) {
		t.Fatalf("edwards25519 base point mapped to %x, want %x", x, want)
	}
	back, err := curve.X25519PublicKeyToEd25519(want)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(back, edBase) {
		t.Fatalf("Montgomery base point mapped to %x, want %x", back, edBase)
	}
}

// TestX25519_MATH_008_EdwardsConversion demonstrates X25519-MATH-008.
func TestX25519_MATH_008_EdwardsConversion(t *testing.T) {
	seed := testutil.Bytes(777, ed25519.SeedSize)
	edPriv := ed25519.NewKeyFromSeed(seed)
	edPub := edPriv.Public().(ed25519.PublicKey)

	xPriv, xPub, err := curve.X25519KeyPairFromEd25519Seed(seed)
	if err != nil {
		t.Fatal(err)
	}
	converted, err := curve.Ed25519PublicKeyToX25519(edPub)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(converted, xPub) {
		t.Fatalf("converted Ed25519 public key does not match X25519 public key\n got %x\nwant %x", converted, xPub)
	}

	// The X25519 private key is the clamped first half of SHA-512(seed).
	clamped := curve.DecodeScalar(xPriv)
	if clamped.Bit(254) != 1 || clamped.Bit(0) != 0 {
		t.Fatal("derived X25519 private key is not clamped")
	}

	// Flipping the Ed25519 sign bit yields a different valid Ed25519 key
	// with the same X25519 u-coordinate.
	flipped := append([]byte(nil), edPub...)
	flipped[31] ^= 0x80
	convertedFlipped, err := curve.Ed25519PublicKeyToX25519(flipped)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(convertedFlipped, converted) {
		t.Fatal("sign-bit-flipped Ed25519 key mapped to a different X25519 key")
	}

	// Round-trip a random u-coordinate.
	u := testutil.Bytes(778, 32)
	u[31] &= 0x7f
	ed, err := curve.X25519PublicKeyToEd25519(u)
	if err != nil {
		t.Fatal(err)
	}
	back, err := curve.Ed25519PublicKeyToX25519(ed)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(back, curve.EncodeU(curve.DecodeU(u))) {
		t.Fatalf("u -> Edwards -> u round trip failed\n got %x\nwant %x", back, curve.EncodeU(curve.DecodeU(u)))
	}
}
