package e2e_test

import (
	"github.com/cookiengineer/x25519/lab"
	"github.com/cookiengineer/x25519/timing"
	"testing"
	"time"
)

// TestE2E_SIDE_003_WindowTableLookup demonstrates X25519-SIDE-003.
func TestE2E_SIDE_003_WindowTableLookup(t *testing.T) {
	secret := uint16(0xBEEF)
	expected := lab.WindowTableExpectedDurations()
	noise := timing.Noise{
		GaussianSigma: 2 * time.Microsecond,
		UniformJitter: 1 * time.Microsecond,
	}
	traces := make([][]time.Duration, 200)
	for i := range traces {
		traces[i] = timing.Simulate(lab.WindowTableDurations(secret), noise, uint64(i)+7000)
	}
	got := lab.RecoverWindowNibbles(traces, expected)
	if got != secret {
		t.Fatalf("recovered %04x, want %04x", got, secret)
	}
	// Show that the real spin-based target also exposes a visible per-nibble
	// timing spread. This is a local observation, not the deterministic model.
	realTrace := lab.StepTraceBitMedians(lab.LeakyWindowTableTrace(secret, 0, 10))
	t.Logf("recovered secret %04x from noisy table timings; real trace medians: %v", got, realTrace)
}
