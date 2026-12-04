package e2e_test

import (
	"bytes"
	"testing"

	"github.com/cookiengineer/x25519/lab"
	"github.com/cookiengineer/x25519/protocol"
	"github.com/cookiengineer/x25519/testutil"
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

// TestE2E_RNG_002_ForkSnapshotReuse demonstrates X25519-RNG-002.
func TestE2E_RNG_002_ForkSnapshotReuse(t *testing.T) {
	alicePriv := testutil.Bytes(7002, 32)
	bobPriv := testutil.Bytes(7003, 32)

	session1Alice, err := protocol.RawECDHFromPrivate(alicePriv)
	if err != nil {
		t.Fatal(err)
	}
	session1Bob, err := protocol.RawECDHFromPrivate(bobPriv)
	if err != nil {
		t.Fatal(err)
	}
	key1, err := session1Alice.SessionKey(session1Bob.PublicKey(), nil)
	if err != nil {
		t.Fatal(err)
	}

	// A VM snapshot or fork restores the RNG state, so the second session
	// generates exactly the same ephemeral key pair.
	session2Alice, err := protocol.RawECDHFromPrivate(alicePriv)
	if err != nil {
		t.Fatal(err)
	}
	session2Bob, err := protocol.RawECDHFromPrivate(bobPriv)
	if err != nil {
		t.Fatal(err)
	}
	key2, err := session2Alice.SessionKey(session2Bob.PublicKey(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(key1, key2) {
		t.Fatal("forked sessions did not reuse the same session key")
	}

	// Recorded session-1 traffic decrypts with session-2 state.
	ch1, err := protocol.NewChannel(key1)
	if err != nil {
		t.Fatal(err)
	}
	ch2, err := protocol.NewChannel(key2)
	if err != nil {
		t.Fatal(err)
	}
	message := []byte("recorded before snapshot")
	ct, err := ch1.Seal(message)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := ch2.Open(ct)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pt, message) {
		t.Fatalf("replayed message %q, want %q", pt, message)
	}
	t.Log("forked sessions produced identical keys; recorded traffic was replayed")
}
