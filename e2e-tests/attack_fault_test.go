package e2e_test

import (
	"bytes"
	"testing"

	"github.com/cookiengineer/x25519/curve"
	"github.com/cookiengineer/x25519/lab"
	"github.com/cookiengineer/x25519/protocol"
	"github.com/cookiengineer/x25519/testutil"
)

// TestE2E_FAULT_001_ZeroCheckBypass demonstrates X25519-FAULT-001.
func TestE2E_FAULT_001_ZeroCheckBypass(t *testing.T) {
	alice, err := protocol.NewRawECDH(testutil.Reader(7101))
	if err != nil {
		t.Fatal(err)
	}
	low := curve.KnownLowOrderU()[0]
	shared := curve.X25519Raw(alice.KeyPair.Private, low)
	if !curve.IsZero(shared) {
		t.Fatal("expected a zero shared secret")
	}
	if lab.FaultyZeroCheck(shared, false) {
		t.Fatal("safe check accepted the zero shared secret")
	}
	if !lab.FaultyZeroCheck(shared, true) {
		t.Fatal("faulted check did not bypass validation")
	}

	key, err := protocol.DeriveKey(shared, nil, "faulted-zero-check", 32)
	if err != nil {
		t.Fatal(err)
	}
	attackerKey, err := protocol.DeriveKey(make([]byte, 32), nil, "faulted-zero-check", 32)
	if err != nil {
		t.Fatal(err)
	}
	ch, err := protocol.NewChannel(key)
	if err != nil {
		t.Fatal(err)
	}
	attacker, err := protocol.NewChannel(attackerKey)
	if err != nil {
		t.Fatal(err)
	}
	message := []byte("accepted zero secret")
	ct, err := ch.Seal(message)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := attacker.Open(ct)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pt, message) {
		t.Fatalf("attacker recovered %q, want %q", pt, message)
	}
	t.Log("a faulted zero-check accepted a low-order key; attacker decrypted the session")
}

// TestE2E_FAULT_002_ScalarFaultRecovery demonstrates X25519-FAULT-002.
func TestE2E_FAULT_002_ScalarFaultRecovery(t *testing.T) {
	const secret = uint64(77)
	const faultBit = 3
	raw := make([]byte, 32)
	raw[0] = byte(secret)
	base := make([]byte, 32)
	base[0] = curve.BaseU
	correct := lab.UnclampedX25519(raw, base)
	faulty := lab.FaultyX25519(raw, base, faultBit)
	got, err := lab.RecoverSmallScalarFromFaults(correct, faulty, faultBit, 255)
	if err != nil {
		t.Fatal(err)
	}
	if got != secret {
		t.Fatalf("recovered %d, want %d", got, secret)
	}
	t.Logf("recovered scalar %d from a correct/faulty output pair", got)
}
