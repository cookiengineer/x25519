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
