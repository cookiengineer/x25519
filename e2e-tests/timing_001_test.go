package e2e_test

import (
	"github.com/cookiengineer/x25519/lab"
	"testing"
)

// TestE2E_SIDE_001_LeakyLadderBitRecovery demonstrates X25519-SIDE-001.
func TestE2E_SIDE_001_LeakyLadderBitRecovery(t *testing.T) {
	secret := uint8(0xA5)
	traces := lab.LeakyLadderStepTrace(secret, 0, 30)
	got := lab.RecoverBitsFromStepTrace(traces, 8)
	if got != secret {
		t.Fatalf("recovered %08b, want %08b (averages: %v)", got, secret, lab.StepTraceBitAverages(traces))
	}
	t.Logf("recovered secret %08b from per-bit timings: %v", got, lab.StepTraceBitAverages(traces))
}
