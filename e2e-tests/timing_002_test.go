package e2e_test

import (
	"github.com/cookiengineer/x25519/lab"
	"github.com/cookiengineer/x25519/timing"
	"testing"
	"time"
)

// TestE2E_SIDE_002_HammingWeightLeak demonstrates X25519-SIDE-002.
func TestE2E_SIDE_002_HammingWeightLeak(t *testing.T) {
	noise := timing.Noise{
		GaussianSigma: 2 * time.Microsecond,
		UniformJitter: 1 * time.Microsecond,
		Quantization:  time.Microsecond,
	}
	for _, secret := range []uint8{0x00, 0x01, 0x03, 0x5A, 0xFF} {
		weight := lab.HammingWeight(secret)
		samples := make([]time.Duration, 200)
		for i := range samples {
			samples[i] = lab.DoubleAndAddCost(secret)
		}
		measured := timing.Simulate(samples, noise, uint64(secret)+42)
		mean := averageDuration(measured)
		recovered := lab.RecoverHammingWeightFromDuration(mean)
		if recovered != weight {
			t.Fatalf("secret %08b: recovered Hamming weight %d, want %d (mean %v)", secret, recovered, weight, mean)
		}
	}

	// Show the key-space reduction for the weight-4 example.
	const secret = uint8(0x5A)
	recovered := lab.HammingWeight(secret)
	candidates := lab.CandidatesWithHammingWeight(8, recovered)
	if len(candidates) != 70 {
		t.Fatalf("expected C(8,4)=70 candidates, got %d", len(candidates))
	}
	found := false
	for _, c := range candidates {
		if c == secret {
			found = true
		}
	}
	if !found {
		t.Fatalf("secret %08b missing from the reduced candidate set", secret)
	}
	t.Logf("total-time leak recovered Hamming weight %d; key space reduced from 256 to %d", recovered, len(candidates))
}
