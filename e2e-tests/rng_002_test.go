package e2e_test

import (
	"bytes"
	"github.com/cookiengineer/x25519/protocol"
	"github.com/cookiengineer/x25519/testutil"
	"testing"
)

// TestE2E_RNG_002_ForkSnapshotReuse demonstrates X25519-RNG-002.
func TestE2E_RNG_002_ForkSnapshotReuse(t *testing.T) {
	// A VM snapshot or fork restores the RNG state, so the next "random"
	// private keys repeat. Supplying the same private-key bytes models that
	// state reuse directly, without depending on crypto/ecdh's reader mixing.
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

	session2Alice, err := protocol.RawECDHFromPrivate(alicePriv)
	if err != nil {
		t.Fatal(err)
	}
	session2Bob, err := protocol.RawECDHFromPrivate(bobPriv)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(session1Alice.PublicKey(), session2Alice.PublicKey()) {
		t.Fatal("repeated RNG state did not repeat Alice's ephemeral key")
	}
	if !bytes.Equal(session1Bob.PublicKey(), session2Bob.PublicKey()) {
		t.Fatal("repeated RNG state did not repeat Bob's ephemeral key")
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
