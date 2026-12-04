package xlab_test

import (
	"testing"

	"github.com/cookiengineer/x25519/lab"
)

// TestX25519_IMPL_011_FaultInjection demonstrates X25519-IMPL-011.
func TestX25519_IMPL_011_FaultInjection(t *testing.T) {
	const secret = uint64(77)
	const faultBit = 3
	raw := make([]byte, 32)
	raw[0] = byte(secret)
	base := make([]byte, 32)
	base[0] = 9
	correct := lab.UnclampedX25519(raw, base)
	faulty := lab.FaultyX25519(raw, base, faultBit)
	if len(correct) != 32 || len(faulty) != 32 {
		t.Fatal("unexpected output length")
	}
	if string(correct) == string(faulty) {
		t.Fatal("fault did not change the output")
	}
	got, err := lab.RecoverSmallScalarFromFaults(correct, faulty, faultBit, 255)
	if err != nil {
		t.Fatal(err)
	}
	if got != secret {
		t.Fatalf("recovered %d, want %d", got, secret)
	}
}
