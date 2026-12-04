package ximpl_test

import (
	"bytes"
	"testing"

	"github.com/cookiengineer/x25519/curve"
	"github.com/cookiengineer/x25519/protocol"
	"github.com/cookiengineer/x25519/testutil"
)

// TestX25519_IMPL_003_EquivalentKeyProofReuse demonstrates X25519-IMPL-003.
//
// Bob proves possession of his private key by proving knowledge of
// X25519(b, A). Because an equivalent public key B' = B+T yields the same
// shared secret, Bob's proof is also valid for B', even though B' is a
// different public key byte string.
func TestX25519_IMPL_003_EquivalentKeyProofReuse(t *testing.T) {
	alice, err := protocol.NewRawECDH(testutil.Reader(1401))
	if err != nil {
		t.Fatal(err)
	}
	bob, err := protocol.NewRawECDH(testutil.Reader(1402))
	if err != nil {
		t.Fatal(err)
	}
	equivalent, err := curve.EquivalentPublicKeyExample(bob.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(equivalent, bob.PublicKey()) {
		t.Fatal("equivalent key is not distinct")
	}

	keyBob, err := protocol.SharedSecret(bob.KeyPair.Private, alice.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	proof := protocol.HMACSHA256(keyBob, []byte("proof-of-ownership"))

	keyAlice, err := protocol.SharedSecret(alice.KeyPair.Private, bob.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	keyAliceEquivalent, err := protocol.SharedSecret(alice.KeyPair.Private, equivalent)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(keyAlice, keyAliceEquivalent) {
		t.Fatal("equivalent key produced a different shared secret")
	}
	if !protocol.VerifyStaticTag(keyAliceEquivalent, proof, "proof-of-ownership") {
		t.Fatal("Bob's proof for B was not accepted for the equivalent key B'")
	}
}
