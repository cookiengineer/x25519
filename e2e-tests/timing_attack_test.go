package e2e_test

import (
	"testing"
	"time"

	"github.com/cookiengineer/x25519/lab"
	"github.com/cookiengineer/x25519/timing"
)

// TestE2E_TIMING_001_LeakyLadderBitRecovery demonstrates X25519-SIDE-001.
func TestE2E_TIMING_001_LeakyLadderBitRecovery(t *testing.T) {
	secret := uint8(0xA5)
	traces := lab.LeakyLadderStepTrace(secret, 0, 30)
	got := lab.RecoverBitsFromStepTrace(traces, 8)
	if got != secret {
		t.Fatalf("recovered %08b, want %08b (averages: %v)", got, secret, lab.StepTraceBitAverages(traces))
	}
	t.Logf("recovered secret %08b from per-bit timings: %v", got, lab.StepTraceBitAverages(traces))
}

// TestE2E_TIMING_002_HammingWeightLeak demonstrates X25519-SIDE-002.
func TestE2E_TIMING_002_HammingWeightLeak(t *testing.T) {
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

// TestE2E_TIMING_003_WindowTableLookup demonstrates X25519-SIDE-003.
func TestE2E_TIMING_003_WindowTableLookup(t *testing.T) {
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

// TestE2E_TIMING_004_ChosenInputRecovery demonstrates X25519-SIDE-004.
func TestE2E_TIMING_004_ChosenInputRecovery(t *testing.T) {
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

// TestE2E_TIMING_005_ConstantTimeControl demonstrates X25519-SIDE-005.
func TestE2E_TIMING_005_ConstantTimeControl(t *testing.T) {
	secret := uint8(0xA5)
	leaky := lab.StepTraceBitMedians(lab.LeakyLadderStepTrace(secret, 0, 30))
	constant := lab.StepTraceBitMedians(lab.ConstantTimeStepTrace(secret, 0, 30))

	leakySpread := durationSpread(leaky)
	constantSpread := durationSpread(constant)
	if leakySpread < durationMean(leaky)/2 {
		t.Fatalf("leaky trace did not show a clear spread: spread=%v mean=%v", leakySpread, durationMean(leaky))
	}
	if constantSpread > durationMean(constant)/2 {
		t.Fatalf("constant-time trace showed a large spread: spread=%v mean=%v", constantSpread, durationMean(constant))
	}
	t.Logf("leaky spread=%v constant-time spread=%v", leakySpread, constantSpread)
}

// TestE2E_TIMING_007_HarnessValidation demonstrates X25519-SIDE-007.
func TestE2E_TIMING_007_HarnessValidation(t *testing.T) {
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

func averageDuration(v []time.Duration) time.Duration {
	if len(v) == 0 {
		return 0
	}
	var sum time.Duration
	for _, d := range v {
		sum += d
	}
	return sum / time.Duration(len(v))
}

func durationMean(v []time.Duration) time.Duration { return averageDuration(v) }

func durationSpread(v []time.Duration) time.Duration {
	if len(v) == 0 {
		return 0
	}
	min, max := v[0], v[0]
	for _, d := range v[1:] {
		if d < min {
			min = d
		}
		if d > max {
			max = d
		}
	}
	return max - min
}
