// Package e2e_test contains end-to-end reproductions of the audit scenarios.
// Run these with: go test ./e2e-tests/...
package e2e_test

import (
	"bytes"
	"crypto/hpke"
	"testing"

	"github.com/cookiengineer/x25519/curve"
	"github.com/cookiengineer/x25519/protocol"
	"github.com/cookiengineer/x25519/testutil"
	"golang.org/x/crypto/nacl/box"
)

// TestE2E_UnauthenticatedECDH_MITM shows that raw X25519 provides no
// authentication: an active attacker terminates both sides.
func TestE2E_UnauthenticatedECDH_MITM(t *testing.T) {
	alice, _ := protocol.NewRawECDH(testutil.Reader(1001))
	bob, _ := protocol.NewRawECDH(testutil.Reader(1002))
	malloryToAlice, _ := protocol.NewRawECDH(testutil.Reader(1003))
	malloryToBob, _ := protocol.NewRawECDH(testutil.Reader(1004))

	aliceKey, err := alice.SessionKey(malloryToAlice.PublicKey(), nil)
	if err != nil {
		t.Fatal(err)
	}
	bobKey, err := bob.SessionKey(malloryToBob.PublicKey(), nil)
	if err != nil {
		t.Fatal(err)
	}
	attackerAliceKey, err := malloryToAlice.SessionKey(alice.PublicKey(), nil)
	if err != nil {
		t.Fatal(err)
	}
	attackerBobKey, err := malloryToBob.SessionKey(bob.PublicKey(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(aliceKey, attackerAliceKey) || !bytes.Equal(bobKey, attackerBobKey) {
		t.Fatal("MITM could not recover both session keys")
	}
	t.Log("attacker recovered both unauthenticated session keys")
}

// TestE2E_SignedECDH shows the authenticated mitigation and a UKS failure
// when identity binding is omitted.
func TestE2E_SignedECDH(t *testing.T) {
	aliceID, _ := protocol.NewIdentity(testutil.Reader(1101))
	bobID, _ := protocol.NewIdentity(testutil.Reader(1102))

	alice, _ := protocol.NewSignedECDH(aliceID, "Alice", "Bob", "e2e-signed", true, testutil.Reader(1103))
	bob, _ := protocol.NewSignedECDH(bobID, "Bob", "Alice", "e2e-signed", true, testutil.Reader(1104))
	init := alice.InitMessage()
	resp, bobKey, err := bob.Respond(init, aliceID.Public)
	if err != nil {
		t.Fatal(err)
	}
	aliceKey, err := alice.Finish(resp, bobID.Public)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(aliceKey, bobKey) {
		t.Fatal("signed handshake keys do not match")
	}

	// Without identity binding, Bob can be made to believe he is talking to
	// Mallory while Alice believes she is talking to Bob.
	alice2, _ := protocol.NewSignedECDH(aliceID, "Alice", "Bob", "e2e-uks", false, testutil.Reader(1105))
	bob2, _ := protocol.NewSignedECDH(bobID, "Bob", "Mallory", "e2e-uks", false, testutil.Reader(1106))
	init2 := alice2.InitMessage()
	resp2, bobKey2, err := bob2.Respond(init2, aliceID.Public)
	if err != nil {
		t.Fatal(err)
	}
	aliceKey2, err := alice2.Finish(resp2, bobID.Public)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(aliceKey2, bobKey2) {
		t.Fatal("UKS scenario did not produce a shared key")
	}
	t.Log("identity binding omitted: Alice<->Bob and Bob<->Mallory views accepted")
}

// TestE2E_BoxLowOrder shows a real x/crypto/nacl/box confidentiality failure
// when a low-order recipient public key is accepted.
func TestE2E_BoxLowOrder(t *testing.T) {
	var recipient [32]byte
	copy(recipient[:], curve.KnownLowOrderU()[0])
	_, sender, _ := box.GenerateKey(testutil.Reader(1201))
	_, attacker, _ := box.GenerateKey(testutil.Reader(1202))
	message := []byte("confidential")
	var nonce [24]byte
	nonce[0] = 7
	ct := box.Seal(nil, message, &nonce, &recipient, sender)
	got, ok := box.Open(nil, ct, &nonce, &recipient, attacker)
	if !ok || !bytes.Equal(got, message) {
		t.Fatal("attacker could not open the low-order box")
	}
	t.Log("attacker decrypted a box encrypted to a low-order recipient key")
}

// TestE2E_HPKEHybrid shows the safe HPKE DHKEM and hybrid paths.
func TestE2E_HPKEHybrid(t *testing.T) {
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
