package xproto_test

import (
	"testing"

	"github.com/cookiengineer/x25519/protocol"
	"github.com/cookiengineer/x25519/testutil"
)

// TestX25519_PROTO_009_Reflection demonstrates X25519-PROTO-009.
func TestX25519_PROTO_009_Reflection(t *testing.T) {
	master := testutil.Bytes(100, 32)
	duplex, err := protocol.NewReflectableDuplex(master)
	if err != nil {
		t.Fatal(err)
	}
	message := []byte("reflected message")
	ct, err := duplex.Send.Seal(message)
	if err != nil {
		t.Fatal(err)
	}
	got, err := duplex.Recv.Open(ct)
	if err != nil {
		t.Fatalf("reflection was not accepted: %v", err)
	}
	if string(got) != string(message) {
		t.Fatalf("got %q, want %q", got, message)
	}

	// Direction-separated keys prevent the reflection.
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
		t.Fatal("direction-separated channel accepted a reflected ciphertext")
	}
}

// TestX25519_PROTO_009_DuplexInteroperability demonstrates X25519-PROTO-009 and
// checks that the role-based duplex key schedule is actually interoperable.
func TestX25519_PROTO_009_DuplexInteroperability(t *testing.T) {
	master := testutil.Bytes(101, 32)
	alice, err := protocol.NewDuplex(master, "alice", "bob")
	if err != nil {
		t.Fatal(err)
	}
	bob, err := protocol.NewDuplex(master, "bob", "alice")
	if err != nil {
		t.Fatal(err)
	}

	msgAToB := []byte("alice to bob")
	ct, err := alice.Send.Seal(msgAToB)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := bob.Recv.Open(ct)
	if err != nil {
		t.Fatalf("bob could not open alice's message: %v", err)
	}
	if string(pt) != string(msgAToB) {
		t.Fatalf("got %q, want %q", pt, msgAToB)
	}

	msgBToA := []byte("bob to alice")
	ct, err = bob.Send.Seal(msgBToA)
	if err != nil {
		t.Fatal(err)
	}
	pt, err = alice.Recv.Open(ct)
	if err != nil {
		t.Fatalf("alice could not open bob's message: %v", err)
	}
	if string(pt) != string(msgBToA) {
		t.Fatalf("got %q, want %q", pt, msgBToA)
	}

	if _, err := protocol.NewDuplex(master, "same", "same"); err == nil {
		t.Fatal("duplex accepted identical self and peer roles")
	}
}
