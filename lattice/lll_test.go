package lattice_test

import (
	"math/big"
	"testing"

	"github.com/cookiengineer/x25519/lattice"
)

func TestLLLReducesTwoDimensionalBasis(t *testing.T) {
	basis := lattice.FromInt64([][]int64{{3, 1}, {2, 1}})
	reduced, err := lattice.LLL(basis, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(reduced) != 2 {
		t.Fatalf("got %d rows, want 2", len(reduced))
	}

	minNorm := int64(1 << 62)
	for _, row := range reduced {
		x := row[0].Num().Int64()
		y := row[1].Num().Int64()
		if row[0].Denom().Cmp(big.NewInt(1)) != 0 || row[1].Denom().Cmp(big.NewInt(1)) != 0 {
			t.Fatalf("reduced row is not integral: %v", row)
		}
		norm := x*x + y*y
		if norm < minNorm {
			minNorm = norm
		}
	}
	if minNorm > 1 {
		t.Fatalf("LLL did not find the unit vector: minimum squared norm %d, rows %v", minNorm, reduced)
	}
}

func TestLLLPreservesDeterminant(t *testing.T) {
	basis := lattice.FromInt64([][]int64{
		{10, 3, 1},
		{4, 7, 2},
		{1, 2, 9},
	})
	before := det(basis)
	reduced, err := lattice.LLL(basis, nil)
	if err != nil {
		t.Fatal(err)
	}
	after := det(reduced)
	if before.Cmp(after) != 0 {
		t.Fatalf("determinant changed: before %s, after %s", before.RatString(), after.RatString())
	}
}

func TestLLLLeavesIdentityAlone(t *testing.T) {
	basis := lattice.FromInt64([][]int64{
		{1, 0, 0},
		{0, 1, 0},
		{0, 0, 1},
	})
	reduced, err := lattice.LLL(basis, nil)
	if err != nil {
		t.Fatal(err)
	}
	// The rows may be permuted or sign-flipped, but each must be a unit
	// coordinate vector.
	for _, row := range reduced {
		nonzero := 0
		for _, x := range row {
			if x.Sign() != 0 {
				nonzero++
				if x.Num().CmpAbs(big.NewInt(1)) != 0 {
					t.Fatalf("unexpected entry %s", x.RatString())
				}
			}
		}
		if nonzero != 1 {
			t.Fatalf("row is not a unit coordinate vector: %v", row)
		}
	}
}

func TestNearestIntegerBoundary(t *testing.T) {
	// Exercise LLL with a basis that forces size reduction on a half-integer
	// multiple. The exact reduced basis is not important; convergence is.
	basis := lattice.FromInt64([][]int64{{2, 0}, {1, 1}})
	if _, err := lattice.LLL(basis, nil); err != nil {
		t.Fatal(err)
	}
}

func det(m lattice.Matrix) *big.Rat {
	n := len(m)
	work := m.Copy()
	sign := big.NewRat(1, 1)
	for i := 0; i < n; i++ {
		pivot := -1
		for r := i; r < n; r++ {
			if work[r][i].Sign() != 0 {
				pivot = r
				break
			}
		}
		if pivot < 0 {
			return new(big.Rat)
		}
		if pivot != i {
			work[i], work[pivot] = work[pivot], work[i]
			sign.Neg(sign)
		}
		p := new(big.Rat).Set(work[i][i])
		for r := i + 1; r < n; r++ {
			factor := new(big.Rat).Quo(work[r][i], p)
			for c := i; c < n; c++ {
				work[r][c].Sub(work[r][c], new(big.Rat).Mul(factor, work[i][c]))
			}
		}
	}
	out := new(big.Rat).Set(sign)
	for i := 0; i < n; i++ {
		out.Mul(out, work[i][i])
	}
	return out.Abs(out)
}
