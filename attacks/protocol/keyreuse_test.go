package xproto_test

import (
	"bytes"
	"crypto/ed25519"
	"testing"

	"github.com/cookiengineer/x25519/curve"
	"github.com/cookiengineer/x25519/testutil"
)

// TestX25519_PROTO_011_KeyReuse demonstrates X25519-PROTO-011.
func TestX25519_PROTO_011_KeyReuse(t *testing.T) {
	seed := testutil.Bytes(1300, ed25519.SeedSize)
	edPriv := ed25519.NewKeyFromSeed(seed)
	edPub := edPriv.Public().(ed25519.PublicKey)

	_, xPub, err := curve.X25519KeyPairFromEd25519Seed(seed)
	if err != nil {
		t.Fatal(err)
	}
	converted, err := curve.Ed25519PublicKeyToX25519(edPub)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(xPub, converted) {
		t.Fatal("Ed25519 and X25519 keys derived from the same seed are not linked")
	}

	// Flipping the Ed25519 sign bit yields another valid Ed25519 public key
	// with the same X25519 identity. A revocation list keyed by the X25519
	// value therefore affects both keys, while a list keyed by Ed25519 bytes
	// affects only one.
	alias := append([]byte(nil), edPub...)
	alias[31] ^= 0x80
	aliasX, err := curve.Ed25519PublicKeyToX25519(alias)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(aliasX, converted) {
		t.Fatal("sign-bit alias mapped to a different X25519 key")
	}
	if bytes.Equal(alias, edPub) {
		t.Fatal("alias is not distinct as an Ed25519 key")
	}
}
