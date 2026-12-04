package e2e_test

import (
	"crypto/hpke"
	"github.com/cookiengineer/x25519/curve"
	"github.com/cookiengineer/x25519/protocol"
	"testing"
)

// TestE2E_IMPL_006_HPKEHybrid shows the safe HPKE DHKEM and hybrid paths.
func TestE2E_IMPL_006_HPKEHybrid(t *testing.T) {
	priv, pub, err := protocol.HPKEDHKEMGenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	ct, err := protocol.HPKEDHKEMSeal(pub, []byte("info"), []byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	pt, err := protocol.HPKEDHKEMOpen(priv, []byte("info"), ct)
	if err != nil {
		t.Fatal(err)
	}
	if string(pt) != "hello" {
		t.Fatal("DHKEM round trip failed")
	}

	hpriv, hpub, err := protocol.HPKEHybridGenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	hct, err := protocol.HPKEHybridSeal(hpub, []byte("info"), []byte("hello pq"))
	if err != nil {
		t.Fatal(err)
	}
	hpt, err := protocol.HPKEHybridOpen(hpriv, []byte("info"), hct)
	if err != nil {
		t.Fatal(err)
	}
	if string(hpt) != "hello pq" {
		t.Fatal("hybrid round trip failed")
	}

	// Low-order X25519 components are rejected.
	if _, err := protocol.HPKEDHKEMSeal(curve.KnownLowOrderU()[0], nil, []byte("x")); err == nil {
		t.Fatal("DHKEM accepted a low-order key")
	}
	if _, err := hpke.Seal(mustHybridLowOrder(t), hpke.HKDFSHA256(), hpke.AES256GCM(), nil, []byte("x")); err == nil {
		t.Fatal("hybrid KEM accepted a low-order X25519 component")
	}
}

func mustHybridLowOrder(t *testing.T) hpke.PublicKey {
	t.Helper()
	_, pub, err := protocol.HPKEHybridGenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	// The X25519 component is the final 32 bytes of the hybrid public key.
	pq := pub[:len(pub)-32]
	pk, err := protocol.HPKEHybridPublicKey(pq, curve.KnownLowOrderU()[0])
	if err != nil {
		t.Fatal(err)
	}
	return pk
}
