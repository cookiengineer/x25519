package xlab_test

import (
	"math/big"
	"testing"
	"time"

	"github.com/cookiengineer/x25519/lab"
)

// TestX25519_IMPL_012_BranchTrace demonstrates X25519-IMPL-012.
func TestX25519_IMPL_012_BranchTrace(t *testing.T) {
	a := big.NewInt(0b1010101010101010)
	b := big.NewInt(0b0101010101010101)
	leakyA := lab.LadderBranchTrace(a, 16, false)
	leakyB := lab.LadderBranchTrace(b, 16, false)
	if equalStrings(leakyA, leakyB) {
		t.Fatal("leaky ladder trace is independent of the scalar")
	}
	ctA := lab.LadderBranchTrace(a, 16, true)
	ctB := lab.LadderBranchTrace(b, 16, true)
	if !equalStrings(ctA, ctB) {
		t.Fatal("constant-time ladder trace depends on the scalar")
	}
}

// TestX25519_IMPL_012_BitRecoveryAllWeights demonstrates X25519-IMPL-012 with
// deterministic traces for every non-constant 8-bit secret.
func TestX25519_IMPL_012_BitRecoveryAllWeights(t *testing.T) {
	tracesFor := func(secret uint8) [][]time.Duration {
		traces := make([][]time.Duration, 4)
		for r := range traces {
			trace := make([]time.Duration, 8)
			for bit := range trace {
				trace[bit] = 4 * time.Microsecond
				if secret&(1<<bit) != 0 {
					trace[bit] = 16 * time.Microsecond
				}
			}
			traces[r] = trace
		}
		return traces
	}

	for secret := 1; secret < 255; secret++ {
		got := lab.RecoverBitsFromStepTrace(tracesFor(uint8(secret)), 8)
		if got != uint8(secret) {
			t.Fatalf("recovered %08b, want %08b", got, secret)
		}
	}

	// The all-zero and all-one traces have no internal contrast; with a known
	// threshold both cases are still recoverable.
	for _, secret := range []uint8{0x00, 0xFF} {
		got := lab.RecoverBitsFromStepTraceWithThreshold(tracesFor(secret), 8, 10*time.Microsecond)
		if got != secret {
			t.Fatalf("threshold recovery for %08b returned %08b", secret, got)
		}
	}
}

// TestX25519_IMPL_012_TimingHarness is a diagnostic, not a pass/fail
// constant-time assertion. It always logs its result.
func TestX25519_IMPL_012_TimingHarness(t *testing.T) {
	if testing.Short() {
		t.Skip("timing harness skipped in -short mode")
	}
	result, err := lab.MeasureX25519(500)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("X25519 timing: A=%v (sd=%.0fns) B=%v (sd=%.0fns) t=%.3f p=%g d=%.3f samples=%d",
		result.MeanA, result.StdA, result.MeanB, result.StdB, result.WelchT, result.PValue, result.CohensD, result.N)
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
