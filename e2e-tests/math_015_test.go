package e2e_test

import (
	"github.com/cookiengineer/x25519/curve"
	"github.com/cookiengineer/x25519/testutil"
	"testing"
)

// TestE2E_MATH_015_XOnlyInvalidCurve demonstrates X25519-MATH-015.
func TestE2E_MATH_015_XOnlyInvalidCurve(t *testing.T) {
	foundTwist := false
	for seed := uint64(1); seed <= 100; seed++ {
		u := testutil.Bytes(seed, 32)
		onCurve, onTwist := curve.UIsOnCurve(u)
		if !onCurve && !onTwist {
			t.Fatalf("u=%x is on neither the curve nor the twist", u)
		}
		if onCurve {
			if _, err := curve.FromU(curve.CurveE(), curve.DecodeU(u)); err != nil {
				t.Fatalf("curve input %x failed to lift: %v", u, err)
			}
		}
		if onTwist {
			foundTwist = true
			if onCurve {
				continue
			}
			if _, err := curve.FromU(curve.CurveTwist(), curve.DecodeU(u)); err != nil {
				t.Fatalf("twist input %x failed to lift: %v", u, err)
			}
		}
	}
	if !foundTwist {
		t.Fatal("no twist inputs sampled")
	}
	t.Log("every x-only input is on Curve25519 or its quadratic twist; no unrelated curve is reachable")
}
