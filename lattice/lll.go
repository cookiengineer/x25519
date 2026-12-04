// Package lattice provides a small, dependency-free LLL implementation used
// by the audit's hidden-number-problem experiments. It is deliberately
// generic and exact: all arithmetic uses math/big.Rat so that the reduced
// basis does not depend on floating-point rounding.
package lattice

import (
	"errors"
	"math/big"
)

// Matrix is a row-major matrix of exact rational numbers.
type Matrix [][]*big.Rat

// NewMatrix returns a rows-by-cols zero matrix.
func NewMatrix(rows, cols int) Matrix {
	m := make(Matrix, rows)
	for i := range m {
		m[i] = make([]*big.Rat, cols)
		for j := range m[i] {
			m[i][j] = new(big.Rat)
		}
	}
	return m
}

// FromInt64 builds a matrix from signed integers.
func FromInt64(rows [][]int64) Matrix {
	m := make(Matrix, len(rows))
	for i := range rows {
		m[i] = make([]*big.Rat, len(rows[i]))
		for j := range rows[i] {
			m[i][j] = new(big.Rat).SetInt64(rows[i][j])
		}
	}
	return m
}

// Rows returns the number of rows.
func (m Matrix) Rows() int { return len(m) }

// Cols returns the number of columns.
func (m Matrix) Cols() int {
	if len(m) == 0 {
		return 0
	}
	return len(m[0])
}

// Copy returns a deep copy of the matrix.
func (m Matrix) Copy() Matrix {
	out := make(Matrix, len(m))
	for i := range m {
		out[i] = make([]*big.Rat, len(m[i]))
		for j := range m[i] {
			out[i][j] = new(big.Rat).Set(m[i][j])
		}
	}
	return out
}

// LLL reduces basis with the Lenstra-Lenstra-Lovasz algorithm. delta must be
// strictly between 1/4 and 1; nil selects 3/4. The returned basis spans the
// same lattice as the input.
func LLL(basis Matrix, delta *big.Rat) (Matrix, error) {
	if len(basis) == 0 {
		return nil, errors.New("lattice: empty basis")
	}
	cols := len(basis[0])
	for _, row := range basis {
		if len(row) != cols {
			return nil, errors.New("lattice: ragged matrix")
		}
	}
	if delta == nil {
		delta = big.NewRat(3, 4)
	}
	quarter := big.NewRat(1, 4)
	one := big.NewRat(1, 1)
	if delta.Cmp(quarter) <= 0 || delta.Cmp(one) >= 0 {
		return nil, errors.New("lattice: delta must be in (1/4, 1)")
	}

	b := basis.Copy()
	bStar := make([][]*big.Rat, len(b))
	norms := make([]*big.Rat, len(b))
	for i := range b {
		bStar[i] = make([]*big.Rat, cols)
		for c := range bStar[i] {
			bStar[i][c] = new(big.Rat)
		}
		norms[i] = new(big.Rat)
	}
	for i := range b {
		if err := computeRow(b, bStar, norms, i); err != nil {
			return nil, err
		}
	}

	half := big.NewRat(1, 2)
	const maxIterations = 200000
	iterations := 0

	k := 1
	for k < len(b) {
		iterations++
		if iterations > maxIterations {
			return nil, errors.New("lattice: LLL did not converge")
		}

		// bStar[k] may be stale after a previous size reduction of b[k-1].
		if err := computeRow(b, bStar, norms, k); err != nil {
			return nil, err
		}

		// Size-reduce b[k] against b[0..k-1]. The earlier Gram-Schmidt
		// vectors do not depend on b[k], so they remain valid while b[k]
		// changes.
		for j := k - 1; j >= 0; j-- {
			mu := dot(b[k], bStar[j])
			mu.Quo(mu, norms[j])
			if absRat(mu).Cmp(half) > 0 {
				q := nearestInteger(mu)
				for c := 0; c < cols; c++ {
					b[k][c].Sub(b[k][c], new(big.Rat).Mul(q, b[j][c]))
				}
			}
		}
		if err := computeRow(b, bStar, norms, k); err != nil {
			return nil, err
		}

		mu := dot(b[k], bStar[k-1])
		mu.Quo(mu, norms[k-1])
		lhs := new(big.Rat).Set(norms[k])
		rhs := new(big.Rat).Mul(mu, mu)
		rhs.Sub(delta, rhs)
		rhs.Mul(rhs, norms[k-1])

		if lhs.Cmp(rhs) >= 0 {
			k++
			continue
		}

		b[k], b[k-1] = b[k-1], b[k]
		if err := computeRow(b, bStar, norms, k-1); err != nil {
			return nil, err
		}
		if k < len(b) {
			if err := computeRow(b, bStar, norms, k); err != nil {
				return nil, err
			}
		}
		if k > 1 {
			k--
		}
	}
	return b, nil
}

func computeRow(b Matrix, bStar [][]*big.Rat, norms []*big.Rat, i int) error {
	for c := range bStar[i] {
		bStar[i][c].Set(b[i][c])
	}
	for j := 0; j < i; j++ {
		if norms[j].Sign() == 0 {
			return errors.New("lattice: linearly dependent basis")
		}
		mu := dot(b[i], bStar[j])
		mu.Quo(mu, norms[j])
		for c := range bStar[i] {
			bStar[i][c].Sub(bStar[i][c], new(big.Rat).Mul(mu, bStar[j][c]))
		}
	}
	norms[i].Set(dot(bStar[i], bStar[i]))
	if norms[i].Sign() == 0 {
		return errors.New("lattice: linearly dependent basis")
	}
	return nil
}

func dot(a, b []*big.Rat) *big.Rat {
	sum := new(big.Rat)
	tmp := new(big.Rat)
	for i := range a {
		tmp.Mul(a[i], b[i])
		sum.Add(sum, tmp)
	}
	return sum
}

func absRat(x *big.Rat) *big.Rat {
	return new(big.Rat).Abs(x)
}

// nearestInteger rounds x to the nearest integer, with ties away from zero.
func nearestInteger(x *big.Rat) *big.Rat {
	num := new(big.Int).Set(x.Num())
	den := new(big.Int).Set(x.Denom())
	q := new(big.Int)
	r := new(big.Int)
	q.QuoRem(num, den, r)

	twiceRem := new(big.Int).Lsh(new(big.Int).Abs(r), 1)
	if twiceRem.Cmp(den) >= 0 {
		if num.Sign() >= 0 {
			q.Add(q, big.NewInt(1))
		} else {
			q.Sub(q, big.NewInt(1))
		}
	}
	return new(big.Rat).SetInt(q)
}
