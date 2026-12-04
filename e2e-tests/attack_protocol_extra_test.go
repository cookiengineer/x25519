package e2e_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"testing"

	"github.com/cookiengineer/x25519/curve"
	"github.com/cookiengineer/x25519/protocol"
	"github.com/cookiengineer/x25519/testutil"
)

// TestE2E_PROTO_002_KCI demonstrates X25519-PROTO-002.
func TestE2E_PROTO_002_KCI(t *testing.T) {
	alice, err := protocol.NewStaticIdentity(testutil.Reader(7201))
	if err != nil {
		t.Fatal(err)
	}
	bob, err := protocol.NewStaticIdentity(testutil.Reader(7202))
	if err != nil {
		t.Fatal(err)
	}
	label := "static-dh|alice|bob"
	aliceKey, aliceTag, err := alice.Compute(bob.PublicKey(), label)
	if err != nil {
		t.Fatal(err)
	}
	if !protocol.VerifyStaticTag(aliceKey, aliceTag, label) {
		t.Fatal("honest static-DH tag did not verify")
	}
	if _, _, err := bob.Compute(alice.PublicKey(), label); err != nil {
		t.Fatal(err)
	}
	// Alice's static key is compromised; the attacker computes the tag with
	// Bob's public key and is accepted as Bob.
	attackerKey, attackerTag, err := protocol.StaticDHKeyAndTag(alice.KeyPair.Private, bob.PublicKey(), label)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(attackerKey, aliceKey) || !protocol.VerifyStaticTag(aliceKey, attackerTag, label) {
		t.Fatal("KCI attacker was not accepted")
	}
	t.Log("compromise of Alice's static key allowed impersonation of Bob")
}

// TestE2E_PROTO_004_EquivalentKeySubstitution demonstrates
// X25519-PROTO-004.
func TestE2E_PROTO_004_EquivalentKeySubstitution(t *testing.T) {
	alice, err := protocol.NewRawECDH(testutil.Reader(7203))
	if err != nil {
		t.Fatal(err)
	}
	bob, err := protocol.NewRawECDH(testutil.Reader(7204))
	if err != nil {
		t.Fatal(err)
	}
	equivalent, err := curve.EquivalentPublicKeyExample(bob.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	shared1, err := protocol.SharedSecret(alice.KeyPair.Private, bob.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	shared2, err := protocol.SharedSecret(alice.KeyPair.Private, equivalent)
	if err != nil {
		t.Fatal(err)
	}
	bobSide, err := protocol.SharedSecret(bob.KeyPair.Private, alice.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(shared1, shared2) || !bytes.Equal(shared1, bobSide) {
		t.Fatal("equivalent public key did not preserve the shared secret")
	}
	t.Logf("substituted equivalent key %x", equivalent)
}

// TestE2E_PROTO_005_LowOrderZeroSecret demonstrates X25519-PROTO-005.
func TestE2E_PROTO_005_LowOrderZeroSecret(t *testing.T) {
	client, err := protocol.NewRawECDH(testutil.Reader(7205))
	if err != nil {
		t.Fatal(err)
	}
	low := curve.KnownLowOrderU()[1]
	if _, err := protocol.SharedSecret(client.KeyPair.Private, low); err == nil {
		t.Fatal("safe client accepted the low-order server key")
	}
	shared := curve.X25519Raw(client.KeyPair.Private, low)
	if !curve.IsZero(shared) {
		t.Fatal("expected zero shared secret")
	}
	clientKey, err := protocol.DeriveKey(shared, nil, "low-order-server", 32)
	if err != nil {
		t.Fatal(err)
	}
	attackerKey, err := protocol.DeriveKey(make([]byte, 32), nil, "low-order-server", 32)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(clientKey, attackerKey) {
		t.Fatal("attacker cannot predict the flawed client key")
	}
	t.Log("flawed client derived a known zero key from a low-order server response")
}

// TestE2E_PROTO_009_Reflection demonstrates X25519-PROTO-009.
func TestE2E_PROTO_009_Reflection(t *testing.T) {
	master := testutil.Bytes(7206, 32)
	duplex, err := protocol.NewReflectableDuplex(master)
	if err != nil {
		t.Fatal(err)
	}
	message := []byte("reflected")
	ct, err := duplex.Send.Seal(message)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := duplex.Recv.Open(ct)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pt, message) {
		t.Fatal("reflection did not return the original message")
	}

	kAB, err := protocol.DeriveKey(master, nil, "a-to-b", 32)
	if err != nil {
		t.Fatal(err)
	}
	kBA, err := protocol.DeriveKey(master, nil, "b-to-a", 32)
	if err != nil {
		t.Fatal(err)
	}
	send, err := protocol.NewChannel(kAB)
	if err != nil {
		t.Fatal(err)
	}
	recv, err := protocol.NewChannel(kBA)
	if err != nil {
		t.Fatal(err)
	}
	ct, err = send.Seal(message)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := recv.Open(ct); err == nil {
		t.Fatal("direction-separated channel accepted a reflection")
	}
	t.Log("same-key channel accepted a reflection; direction-separated keys rejected it")
}

// TestE2E_PROTO_015_HybridDowngrade demonstrates X25519-PROTO-015.
func TestE2E_PROTO_015_HybridDowngrade(t *testing.T) {
	offered := []protocol.KEMSuite{protocol.SuiteMLKEM768X25519, protocol.SuiteX25519}
	supported := offered
	selected, err := protocol.Negotiate(offered, supported)
	if err != nil {
		t.Fatal(err)
	}
	if !protocol.IsPostQuantum(selected) {
		t.Fatal("honest negotiation did not select the hybrid")
	}
	downgraded, err := protocol.Negotiate(protocol.StripHybrid(offered), supported)
	if err != nil {
		t.Fatal(err)
	}
	if protocol.IsPostQuantum(downgraded) || downgraded != protocol.SuiteX25519 {
		t.Fatalf("downgrade selected %q", downgraded)
	}
	xSecret := testutil.Bytes(7207, 32)
	pqSecret := testutil.Bytes(7208, 32)
	combined := protocol.FlawedX25519OnlyCombiner(xSecret, pqSecret, nil)
	if !bytes.Equal(combined, xSecret) {
		t.Fatal("flawed combiner did not collapse to X25519")
	}
	t.Log("attacker stripped the hybrid offer and forced X25519-only")
}

// TestE2E_PROTO_016_CrossProtocolKeyReuse demonstrates X25519-PROTO-016.
func TestE2E_PROTO_016_CrossProtocolKeyReuse(t *testing.T) {
	seed := testutil.Bytes(7209, ed25519.SeedSize)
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
	if !bytes.Equal(converted, xPub) {
		t.Fatal("Ed25519 and X25519 keys are not linked")
	}

	alias := append([]byte(nil), edPub...)
	alias[31] ^= 0x80
	aliasX, err := curve.Ed25519PublicKeyToX25519(alias)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(aliasX, converted) {
		t.Fatal("sign-bit alias does not share the X25519 identity")
	}
	revocation := map[string]bool{hex.EncodeToString(edPub): true}
	if revocation[hex.EncodeToString(alias)] {
		t.Fatal("alias unexpectedly revoked")
	}
	t.Log("same seed linked Ed25519 and X25519; sign-bit alias bypassed a byte-keyed revocation list")
}

// TestE2E_PROTO_017_KeyShareReplay demonstrates X25519-PROTO-017.
func TestE2E_PROTO_017_KeyShareReplay(t *testing.T) {
	alicePriv := testutil.Bytes(7210, 32)
	bobPriv := testutil.Bytes(7211, 32)
	alice, err := protocol.RawECDHFromPrivate(alicePriv)
	if err != nil {
		t.Fatal(err)
	}
	bob, err := protocol.RawECDHFromPrivate(bobPriv)
	if err != nil {
		t.Fatal(err)
	}
	key1, err := alice.SessionKey(bob.PublicKey(), nil)
	if err != nil {
		t.Fatal(err)
	}
	alice2, _ := protocol.RawECDHFromPrivate(alicePriv)
	bob2, _ := protocol.RawECDHFromPrivate(bobPriv)
	key2, err := alice2.SessionKey(bob2.PublicKey(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(key1, key2) {
		t.Fatal("replayed key shares produced different keys")
	}
	ch1, _ := protocol.NewChannel(key1)
	ch2, _ := protocol.NewChannel(key2)
	message := []byte("replayed key share")
	ct, err := ch1.Seal(message)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := ch2.Open(ct)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pt, message) {
		t.Fatal("replayed ciphertext did not open")
	}
	t.Log("replayed key shares reused the same session key")
}

// TestE2E_PROTO_018_MissingKeyConfirmation demonstrates X25519-PROTO-018.
func TestE2E_PROTO_018_MissingKeyConfirmation(t *testing.T) {
	shared := testutil.Bytes(7212, 32)
	keyAlice, err := protocol.DeriveKey(shared, protocol.Transcript("hs", []byte("alice-view")), "handshake", 32)
	if err != nil {
		t.Fatal(err)
	}
	keyBob, err := protocol.DeriveKey(shared, protocol.Transcript("hs", []byte("bob-view")), "handshake", 32)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(keyAlice, keyBob) {
		t.Fatal("different transcripts unexpectedly produced the same key")
	}
	aliceChannel, _ := protocol.NewChannel(keyAlice)
	bobChannel, _ := protocol.NewChannel(keyBob)
	message := []byte("no confirmation")
	ct, err := aliceChannel.Seal(message)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bobChannel.Open(ct); err == nil {
		t.Fatal("mismatched keys still decrypted")
	}
	t.Log("both sides could believe the handshake succeeded, but their keys differed and traffic failed")
}

// TestE2E_PROTO_019_RawSharedSecretDowngrade demonstrates X25519-PROTO-019.
func TestE2E_PROTO_019_RawSharedSecretDowngrade(t *testing.T) {
	offered := []protocol.KEMSuite{protocol.SuiteRawSharedSecret, protocol.SuiteX25519}
	supported := []protocol.KEMSuite{protocol.SuiteRawSharedSecret}
	selected, err := protocol.Negotiate(offered, supported)
	if err != nil {
		t.Fatal(err)
	}
	if selected != protocol.SuiteRawSharedSecret {
		t.Fatalf("selected %q, want raw downgrade", selected)
	}
	alice, _ := protocol.NewRawECDH(testutil.Reader(7213))
	bob, _ := protocol.NewRawECDH(testutil.Reader(7214))
	shared1, err := alice.Shared(bob.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	shared2, err := alice.Shared(bob.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(shared1, shared2) {
		t.Fatal("raw shared secret is not deterministic")
	}
	ch1, err := protocol.NewChannel(shared1)
	if err != nil {
		t.Fatal(err)
	}
	ch2, err := protocol.NewChannel(shared2)
	if err != nil {
		t.Fatal(err)
	}
	message := []byte("raw shared secret")
	ct, err := ch1.Seal(message)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := ch2.Open(ct)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pt, message) {
		t.Fatal("raw-mode replay failed")
	}
	t.Log("downgrade to raw X25519 output removed transcript/domain separation")
}
