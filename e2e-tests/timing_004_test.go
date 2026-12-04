package e2e_test

import (
	"github.com/cookiengineer/x25519/lab"
	"github.com/cookiengineer/x25519/timing"
	"testing"
	"time"
)

// TestE2E_SIDE_004_ChosenInputRecovery demonstrates X25519-SIDE-004.
func TestE2E_SIDE_004_ChosenInputRecovery(t *testing.T) {
	secret := uint8(0xA5)
	noise := timing.Noise{
		GaussianSigma: 4 * time.Microsecond,
		UniformJitter: 1 * time.Microsecond,
	}
	var counter uint64
	oracle := func(input uint8) time.Duration {
		counter++
		base := lab.ChosenInputCost(secret, input)
		seed := counter*0x9e3779b97f4a7c15 + uint64(input)
		return timing.Simulate([]time.Duration{base}, noise, seed)[0]
	}
	got := lab.RecoverChosenInputSecret(oracle, 8, 500)
	if got != secret {
		t.Fatalf("recovered %08b, want %08b", got, secret)
	}
	t.Logf("recovered secret %08b from noisy chosen-input timings", got)
}
