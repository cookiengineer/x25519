package xproto_test

import (
	"bytes"
	"testing"

	"github.com/cookiengineer/x25519/curve"
	"github.com/cookiengineer/x25519/protocol"
	"github.com/cookiengineer/x25519/testutil"
)

// TestX25519_PROTO_005_LowOrderServer demonstrates X25519-PROTO-005.
func TestX25519_PROTO_005_LowOrderServer(t *testing.T) {
	client, err := protocol.NewRawECDH(testutil.Reader(80))
	if err != nil {
		t.Fatal(err)
	}
	low := curve.KnownLowOrderU()[0]

	// A safe client rejects the malicious server key.
	if _, err := protocol.SharedSecret(client.KeyPair.Private, low); err == nil {
		t.Fatal("safe client accepted a low-order server key")
	}

	// A flawed client using the raw ladder accepts it and derives the known
	// all-zero secret. The attacker knows that secret without any private key.
	flawedShared := curve.X25519Raw(client.KeyPair.Private, low)
	if !curve.IsZero(flawedShared) {
		t.Fatal("expected zero shared secret")
	}
	clientKey, err := protocol.DeriveKey(flawedShared, nil, "flawed-server-auth", 32)
	if err != nil {
		t.Fatal(err)
	}
	attackerKey, err := protocol.DeriveKey(make([]byte, 32), nil, "flawed-server-auth", 32)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(clientKey, attackerKey) {
		t.Fatal("attacker cannot predict the flawed client's key")
	}
}

// TestX25519_PROTO_006_LowOrderClient demonstrates X25519-PROTO-006.
func TestX25519_PROTO_006_LowOrderClient(t *testing.T) {
	server, err := protocol.NewRawECDH(testutil.Reader(81))
	if err != nil {
		t.Fatal(err)
	}
	low := curve.KnownLowOrderU()[1]

	if _, err := protocol.SharedSecret(server.KeyPair.Private, low); err == nil {
		t.Fatal("safe server accepted a low-order client key")
	}

	flawedShared := curve.X25519Raw(server.KeyPair.Private, low)
	if !curve.IsZero(flawedShared) {
		t.Fatal("expected zero shared secret")
	}
	serverKey, err := protocol.DeriveKey(flawedShared, nil, "flawed-client-auth", 32)
	if err != nil {
		t.Fatal(err)
	}
	attackerKey, err := protocol.DeriveKey(make([]byte, 32), nil, "flawed-client-auth", 32)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(serverKey, attackerKey) {
		t.Fatal("malicious client cannot predict the flawed server's key")
	}
}
