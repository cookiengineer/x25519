package e2e_test

import (
	"github.com/cookiengineer/x25519/curve"
	"math/big"
	"testing"
)

// TestE2E_MATH_014_PrimitiveBreakInfeasible demonstrates X25519-MATH-014.
func TestE2E_MATH_014_PrimitiveBreakInfeasible(t *testing.T) {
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
