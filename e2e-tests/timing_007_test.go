package e2e_test

import (
	"github.com/cookiengineer/x25519/timing"
	"testing"
	"time"
)

// TestE2E_SIDE_007_HarnessValidation demonstrates X25519-SIDE-007.
func TestE2E_SIDE_007_HarnessValidation(t *testing.T) {
	const trials = 50
	const n = 200
	noise := timing.Noise{
		GaussianSigma: 5 * time.Microsecond,
		UniformJitter: 2 * time.Microsecond,
	}

	falsePositives := 0
	for trial := 0; trial < trials; trial++ {
		samples := make([]timing.Sample, 0, n*2)
		for i := 0; i < n; i++ {
			a := timing.Simulate([]time.Duration{100 * time.Microsecond}, noise, uint64(trial*10000+i*2))
			b := timing.Simulate([]time.Duration{100 * time.Microsecond}, noise, uint64(trial*10000+i*2+1))
			samples = append(samples,
				timing.Sample{Class: 0, Duration: a[0]},
				timing.Sample{Class: 1, Duration: b[0]},
			)
		}
		res, err := timing.Compute(samples, timing.Config{
			Seed:                uint64(trial),
			Threshold:           10,
			BootstrapIterations: 100,
		})
		if err != nil {
			t.Fatal(err)
		}
		if res.LeakDetected {
			falsePositives++
		}
	}
	if falsePositives > 5 {
		t.Fatalf("A/A false-positive rate too high: %d/%d", falsePositives, trials)
	}

	detected := 0
	for trial := 0; trial < trials; trial++ {
		samples := make([]timing.Sample, 0, n*2)
		for i := 0; i < n; i++ {
			a := timing.Simulate([]time.Duration{100 * time.Microsecond}, noise, uint64(trial*20000+i*2))
			b := timing.Simulate([]time.Duration{110 * time.Microsecond}, noise, uint64(trial*20000+i*2+1))
			samples = append(samples,
				timing.Sample{Class: 0, Duration: a[0]},
				timing.Sample{Class: 1, Duration: b[0]},
			)
		}
		res, err := timing.Compute(samples, timing.Config{
			Seed:                uint64(trial + 1000),
			Threshold:           10,
			BootstrapIterations: 100,
		})
		if err != nil {
			t.Fatal(err)
		}
		if res.LeakDetected {
			detected++
		}
	}
	if detected < trials*9/10 {
		t.Fatalf("A/B detection rate too low: %d/%d", detected, trials)
	}
	t.Logf("harness validation: A/A false positives=%d/%d, A/B detections=%d/%d",
		falsePositives, trials, detected, trials)
}
