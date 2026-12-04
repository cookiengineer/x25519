package e2e_test

import (
	"github.com/cookiengineer/x25519/curve"
	"github.com/cookiengineer/x25519/lab"
	"testing"
)

// TestE2E_MATH_016_LowOrderLeakBound demonstrates X25519-MATH-016.
func TestE2E_MATH_016_LowOrderLeakBound(t *testing.T) {
	secret := make([]byte, 32)
	secret[0] = 0xA5
	points, err := curve.LowOrderPoints()
	if err != nil {
		t.Fatal(err)
	}
	var candidates []int
	for _, p := range points {
		if !p.Twist && p.Order == 8 {
			candidates, err = lab.SmallSubgroupCandidates(secret, p.U, 8)
			if err != nil {
				t.Fatal(err)
			}
			break
		}
	}
	if len(candidates) == 0 || len(candidates) > 4 {
		t.Fatalf("unexpected candidate count %v", candidates)
	}
	// The x-only output identifies k mod 8 only up to sign.
	foundA := false
	foundB := false
	for _, c := range candidates {
		if c == 0xA5%8 {
			foundA = true
		}
		if c == (8-0xA5%8)%8 {
			foundB = true
		}
	}
	if !foundA || !foundB {
		t.Fatalf("candidates %v do not contain the ±k residues", candidates)
	}
	t.Logf("order-8 x-only leak gives candidate set %v, not the full scalar", candidates)
}
