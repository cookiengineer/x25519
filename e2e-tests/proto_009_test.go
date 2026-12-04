package e2e_test

import (
	"bytes"
	"github.com/cookiengineer/x25519/protocol"
	"github.com/cookiengineer/x25519/testutil"
	"testing"
)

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
