package e2e_test

import (
	"bytes"
	"github.com/cookiengineer/x25519/lab"
	"github.com/cookiengineer/x25519/protocol"
	"github.com/cookiengineer/x25519/testutil"
	"testing"
)

// TestE2E_RNG_001_WeakEphemeralRNG demonstrates X25519-RNG-001.
func TestE2E_RNG_001_WeakEphemeralRNG(t *testing.T) {
	const seed uint16 = 0x0ABC // 12 bits of entropy
	const seedBits = 12

	alicePriv := lab.WeakEphemeralPrivate(seed)
	alicePub, err := lab.WeakEphemeralPublic(seed)
	if err != nil {
		t.Fatal(err)
	}
	bob, err := protocol.NewRawECDH(testutil.Reader(7001))
	if err != nil {
		t.Fatal(err)
	}

	aliceKey, err := protocol.SharedSecret(alicePriv, bob.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	bobKey, err := protocol.SharedSecret(bob.KeyPair.Private, alicePub)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(aliceKey, bobKey) {
		t.Fatal("honest parties do not agree")
	}

	recoveredSeed, recoveredPrivate, err := lab.BruteForceWeakEphemeral(alicePub, seedBits)
	if err != nil {
		t.Fatal(err)
	}
	if recoveredSeed != seed {
		t.Fatalf("recovered seed %#x, want %#x", recoveredSeed, seed)
	}
	attackerKey, err := protocol.SharedSecret(recoveredPrivate, bob.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(attackerKey, aliceKey) {
		t.Fatal("attacker did not recover the session key")
	}

	aliceChannel, err := protocol.NewChannel(aliceKey)
	if err != nil {
		t.Fatal(err)
	}
	attackerChannel, err := protocol.NewChannel(attackerKey)
	if err != nil {
		t.Fatal(err)
	}
	message := []byte("weak RNG secret")
	ct, err := aliceChannel.Seal(message)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := attackerChannel.Open(ct)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pt, message) {
		t.Fatalf("attacker recovered %q, want %q", pt, message)
	}
	t.Logf("recovered %d-bit seed %#x and decrypted the session", seedBits, recoveredSeed)
}
