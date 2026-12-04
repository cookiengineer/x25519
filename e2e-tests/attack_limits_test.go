package e2e_test

import (
	"math/big"
	"testing"

	"github.com/cookiengineer/x25519/curve"
	"github.com/cookiengineer/x25519/lab"
	"github.com/cookiengineer/x25519/testutil"
)

// TestE2E_LIMIT_001_PrimitiveBreakInfeasible demonstrates X25519-MATH-014.
func TestE2E_LIMIT_001_PrimitiveBreakInfeasible(t *testing.T) {
	l := curve.SubgroupOrder()
	n := curve.GroupOrder()
	twist := curve.TwistOrder()
	if l.BitLen() < 250 {
		t.Fatalf("subgroup order is unexpectedly small: %d bits", l.BitLen())
	}
	if n.Cmp(new(big.Int).Mul(l, big.NewInt(curve.Cofactor))) != 0 {
		t.Fatal("group order mismatch")
	}
	rhoBits := l.BitLen() / 2
	if rhoBits < 120 {
		t.Fatalf("Pollard rho estimate %d bits is too small", rhoBits)
	}
	// The clamped scalar space is 2^251; do not attempt to enumerate it.
	space := new(big.Int).Lsh(big.NewInt(1), 251)
	if space.BitLen() != 252 {
		t.Fatal("unexpected scalar-space size")
	}
	t.Logf("subgroup=%d bits, twist=%d bits, scalar space=2^251, rho≈2^%d: no feasible primitive break",
		l.BitLen(), twist.BitLen(), rhoBits)
}

// TestE2E_LIMIT_002_XOnlyInvalidCurve demonstrates X25519-MATH-015.
func TestE2E_LIMIT_002_XOnlyInvalidCurve(t *testing.T) {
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

// TestE2E_LIMIT_003_LowOrderLeakBound demonstrates X25519-MATH-016.
func TestE2E_LIMIT_003_LowOrderLeakBound(t *testing.T) {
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
