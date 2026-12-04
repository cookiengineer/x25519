package e2e_test

import (
	"github.com/cookiengineer/x25519/lab"
	"testing"
)

// TestE2E_FAULT_004_SafeError demonstrates X25519-FAULT-004.
func TestE2E_FAULT_004_SafeError(t *testing.T) {
	secret := uint8(0xA5)
	got := lab.RecoverBitsFromSafeError(func(bit int) bool {
		return lab.SafeErrorObservable(secret, bit)
	}, 8)
	if got != secret {
		t.Fatalf("recovered %08b, want %08b", got, secret)
	}
	t.Logf("safe-error oracle recovered %08b", got)
}
