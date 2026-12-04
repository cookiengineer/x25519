package xlab_test

import (
	"math/big"
	"testing"

	"github.com/cookiengineer/x25519/curve"
	"github.com/cookiengineer/x25519/lab"
)

// TestX25519_IMPL_009_UnclampedSmallSubgroup demonstrates X25519-IMPL-009.
func TestX25519_IMPL_009_UnclampedSmallSubgroup(t *testing.T) {
	scalar := make([]byte, 32)
	scalar[0] = 43
	points, err := curve.LowOrderPoints()
	if err != nil {
		t.Fatal(err)
	}

	// The order-8 curve point reveals k modulo 8 only up to the x-coordinate
	// sign. For k=43 the candidates are {3,5}.
	var curveCandidates []int
	for _, p := range points {
		if !p.Twist && p.Order == 8 {
			curveCandidates, err = lab.SmallSubgroupCandidates(scalar, p.U, 8)
			if err != nil {
				t.Fatal(err)
			}
			break
		}
	}
	if !containsInt(curveCandidates, 43%8) || !containsInt(curveCandidates, (8-43%8)%8) {
		t.Fatalf("order-8 candidates = %v, want both 3 and 5", curveCandidates)
	}

	// The twist order-4 point reveals only the parity: {1,3}.
	var twistCandidates []int
	for _, p := range points {
		if p.Twist && p.Order == 4 {
			twistCandidates, err = lab.SmallSubgroupCandidates(scalar, p.U, 4)
			if err != nil {
				t.Fatal(err)
			}
			break
		}
	}
	if !containsInt(twistCandidates, 43%4) || !containsInt(twistCandidates, (4-43%4)%4) {
		t.Fatalf("order-4 candidates = %v, want both 1 and 3", twistCandidates)
	}

	// With clamping, the same low-order points leak nothing: the output is
	// always the all-zero value.
	clamped := curve.ClampScalar(scalar)
	for _, p := range curve.KnownLowOrderU() {
		if out := curve.X25519Unclamped(clamped, p); !curve.IsZero(out) {
			t.Fatalf("clamped scalar on low-order point produced %x", out)
		}
	}
}

// TestX25519_MATH_012_ReducedKeySpace demonstrates X25519-MATH-012.
func TestX25519_MATH_012_ReducedKeySpace(t *testing.T) {
	const secret = uint64(12345)
	pub := lab.UnclampedPublic(secret)
	got, err := lab.BruteForceUnclamped(pub, 20000)
	if err != nil {
		t.Fatal(err)
	}
	if got != secret {
		t.Fatalf("recovered %d, want %d", got, secret)
	}

	// The real clamped scalar space is 2^251. This loop is intentionally not
	// performed; it is a lower bound on the search effort.
	space := new(big.Int).Lsh(big.NewInt(1), 251)
	if space.BitLen() != 252 {
		t.Fatal("unexpected scalar-space size")
	}
}

func containsInt(xs []int, want int) bool {
	for _, x := range xs {
		if x == want {
			return true
		}
	}
	return false
}
