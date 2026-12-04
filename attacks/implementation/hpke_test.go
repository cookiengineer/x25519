package ximpl_test

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/mlkem"
	"testing"

	"github.com/cookiengineer/x25519/curve"
	"github.com/cookiengineer/x25519/protocol"
)

// TestX25519_IMPL_005_HPKEDHKEM demonstrates X25519-IMPL-005.
func TestX25519_IMPL_005_HPKEDHKEM(t *testing.T) {
	priv, pub, err := protocol.HPKEDHKEMGenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	info := []byte("hpke-dhkem-test")
	msg := []byte("hello hpke")
	ct, err := protocol.HPKEDHKEMSeal(pub, info, msg)
	if err != nil {
		t.Fatal(err)
	}
	got, err := protocol.HPKEDHKEMOpen(priv, info, ct)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("got %q, want %q", got, msg)
	}

	// A low-order X25519 recipient key must be rejected by the KEM.
	for _, low := range curve.KnownLowOrderU() {
		if _, err := protocol.HPKEDHKEMSeal(low, info, msg); err == nil {
			t.Fatalf("HPKE accepted low-order recipient key %x", low)
		}
	}
}

// TestX25519_IMPL_006_HPKEHybrid demonstrates X25519-IMPL-006.
func TestX25519_IMPL_006_HPKEHybrid(t *testing.T) {
	priv, pub, err := protocol.HPKEHybridGenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	info := []byte("hpke-hybrid-test")
	msg := []byte("hello hybrid")
	ct, err := protocol.HPKEHybridSeal(pub, info, msg)
	if err != nil {
		t.Fatal(err)
	}
	got, err := protocol.HPKEHybridOpen(priv, info, ct)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("got %q, want %q", got, msg)
	}

	// Build a hybrid public key with a valid ML-KEM component and a
	// low-order X25519 component. The KEM must reject it.
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	pqPub := dk.EncapsulationKey().Bytes()
	low := curve.KnownLowOrderU()[0]
	pk, err := protocol.HPKEHybridPublicKey(pqPub, low)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hpke.Seal(pk, hpke.HKDFSHA256(), hpke.AES256GCM(), info, msg); err == nil {
		t.Fatal("HPKE hybrid accepted a low-order X25519 component")
	}
	combined := append(append([]byte(nil), pqPub...), low...)
	if _, err := protocol.HPKEHybridSeal(combined, info, msg); err == nil {
		t.Fatal("protocol.HPKEHybridSeal accepted a low-order X25519 component")
	}
}

// TestX25519_IMPL_005_DHKEMPublicKeyInjection demonstrates the lower-level
// behaviour of hpke.NewDHKEMPublicKey.
func TestX25519_IMPL_005_DHKEMPublicKeyInjection(t *testing.T) {
	xpub, err := ecdh.X25519().NewPublicKey(curve.KnownLowOrderU()[0])
	if err != nil {
		t.Fatal(err)
	}
	pk, err := hpke.NewDHKEMPublicKey(xpub)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hpke.Seal(pk, hpke.HKDFSHA256(), hpke.AES256GCM(), nil, []byte("x")); err == nil {
		t.Fatal("hpke.Seal accepted a low-order DHKEM public key")
	}
}
