package xlab_test

import (
	"math/big"
	"testing"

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
