package e2e_test

import (
	"github.com/cookiengineer/x25519/curve"
	"github.com/cookiengineer/x25519/lab"
	"testing"
)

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
