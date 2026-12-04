package xproto_test

import (
	"bytes"
	"crypto/ecdh"
	"crypto/sha256"
	"math/big"
	"testing"

	"github.com/cookiengineer/x25519/p256"
	"github.com/cookiengineer/x25519/testutil"
)

// TestP256_PROTO_001_MITM demonstrates P256-PROTO-001.
func TestP256_PROTO_001_MITM(t *testing.T) {
	c := ecdh.P256()
	alice, err := c.GenerateKey(testutil.Reader(9101))
	if err != nil {
		t.Fatal(err)
	}
	bob, err := c.GenerateKey(testutil.Reader(9102))
	if err != nil {
		t.Fatal(err)
	}
	attackerToAlice, err := c.GenerateKey(testutil.Reader(9103))
	if err != nil {
		t.Fatal(err)
	}
	attackerToBob, err := c.GenerateKey(testutil.Reader(9104))
	if err != nil {
		t.Fatal(err)
	}

	aliceKey, err := alice.ECDH(attackerToAlice.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	attackerAliceKey, err := attackerToAlice.ECDH(alice.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	bobKey, err := bob.ECDH(attackerToBob.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	attackerBobKey, err := attackerToBob.ECDH(bob.PublicKey())
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(aliceKey, attackerAliceKey) || !bytes.Equal(bobKey, attackerBobKey) {
		t.Fatal("P-256 MITM could not recover both session keys")
	}
	if bytes.Equal(aliceKey, bobKey) {
		t.Fatal("test setup error: Alice and Bob unexpectedly share a key")
	}
}

// TestP256_PROTO_002_SignatureMalleability demonstrates P256-PROTO-002.
func TestP256_PROTO_002_SignatureMalleability(t *testing.T) {
	d := new(big.Int).SetBytes(testutil.Bytes(9105, 32))
	d.Mod(d, p256.Order())
	if d.Sign() == 0 {
		d.SetInt64(1)
	}
	pub, err := p256.BasePoint().ScalarMult(d)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256([]byte("P-256 malleability"))
	nonce := new(big.Int).SetBytes(testutil.Bytes(9106, 32))
	nonce.Mod(nonce, p256.Order())
	if nonce.Sign() == 0 {
		nonce.SetInt64(1)
	}

	r, s, err := p256.SignWithNonce(d, hash[:], nonce)
	if err != nil {
		t.Fatal(err)
	}
	if !p256.Verify(pub, hash[:], r, s) {
		t.Fatal("valid P-256 signature did not verify")
	}
	negS := new(big.Int).Sub(p256.Order(), s)
	if !p256.Verify(pub, hash[:], r, negS) {
		t.Fatal("malleated (r, n-s) signature did not verify")
	}
	if s.Cmp(negS) == 0 {
		t.Fatal("test setup error: s and n-s are equal")
	}
}
