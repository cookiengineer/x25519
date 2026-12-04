package e2e_test

import (
	"bytes"
	"github.com/cookiengineer/x25519/curve"
	"github.com/cookiengineer/x25519/protocol"
	"github.com/cookiengineer/x25519/testutil"
	"testing"
)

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
