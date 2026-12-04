package p256

import (
	"errors"
	"math/big"
)

var (
	// ErrNilPoint is returned for nil point operands.
	ErrNilPoint = errors.New("p256: nil point")
	// ErrNotOnCurve is returned when a point does not satisfy the curve equation.
	ErrNotOnCurve = errors.New("p256: point is not on the curve")
	// ErrInfinity is returned when a non-infinity point is required.
	ErrInfinity = errors.New("p256: point at infinity")
	// ErrNonCanonicalCoordinate is returned for coordinates outside [0, p).
	ErrNonCanonicalCoordinate = errors.New("p256: non-canonical coordinate")
)

// Point is an affine point on y^2 = x^3 + a*x + b over F_p.
type Point struct {
	X        *big.Int
	Y        *big.Int
	Infinity bool
}

// NewPoint constructs a point and reduces its coordinates.
func NewPoint(x, y *big.Int) *Point {
	return &Point{X: mod(x), Y: mod(y)}
}

// Identity returns the point at infinity.
func Identity() *Point { return &Point{Infinity: true} }

// Clone returns a deep copy of p.
func (p *Point) Clone() *Point {
	if p == nil {
		return nil
	}
	if p.Infinity {
		return Identity()
	}
	return &Point{X: new(big.Int).Set(p.X), Y: new(big.Int).Set(p.Y)}
}

// Equal reports whether p and q are the same point.
func (p *Point) Equal(q *Point) bool {
	if p == nil || q == nil {
		return p == q
	}
	if p.Infinity || q.Infinity {
		return p.Infinity == q.Infinity
	}
	return mod(p.X).Cmp(mod(q.X)) == 0 && mod(p.Y).Cmp(mod(q.Y)) == 0
}

// OnCurve reports whether p satisfies y^2 = x^3 + a*x + b.
func (p *Point) OnCurve() bool {
	if p == nil || p.Infinity {
		return p != nil && p.Infinity
	}
	if p.X == nil || p.Y == nil {
		return false
	}
	x := mod(p.X)
	y := mod(p.Y)
	lhs := mod(new(big.Int).Mul(y, y))
	rhs := mod(new(big.Int).Exp(x, big.NewInt(3), fieldP))
	rhs = mod(new(big.Int).Add(rhs, new(big.Int).Mul(CurveA(), x)))
	rhs = mod(new(big.Int).Add(rhs, curveB))
	return lhs.Cmp(rhs) == 0
}

// Validate checks that p is a finite, canonical point on the curve. Because
// P-256 has cofactor 1 and prime order, every non-identity curve point is in
// the prime-order group; no separate subgroup check is needed.
func (p *Point) Validate() error {
	if p == nil {
		return ErrNilPoint
	}
	if p.Infinity {
		return ErrInfinity
	}
	if p.X == nil || p.Y == nil {
		return ErrNilPoint
	}
	if p.X.Sign() < 0 || p.X.Cmp(fieldP) >= 0 || p.Y.Sign() < 0 || p.Y.Cmp(fieldP) >= 0 {
		return ErrNonCanonicalCoordinate
	}
	if !p.OnCurve() {
		return ErrNotOnCurve
	}
	return nil
}

// Neg returns -p.
func (p *Point) Neg() *Point {
	if p == nil || p.Infinity {
		return p.Clone()
	}
	return &Point{X: mod(p.X), Y: mod(new(big.Int).Neg(p.Y))}
}

// Add returns p+q.
func (p *Point) Add(q *Point) (*Point, error) {
	if p == nil || q == nil {
		return nil, ErrNilPoint
	}
	if p.Infinity {
		return q.Clone(), nil
	}
	if q.Infinity {
		return p.Clone(), nil
	}

	x1, y1 := mod(p.X), mod(p.Y)
	x2, y2 := mod(q.X), mod(q.Y)
	if x1.Cmp(x2) == 0 {
		if y1.Cmp(y2) != 0 || y1.Sign() == 0 {
			return Identity(), nil
		}
		return p.Double()
	}

	num := mod(new(big.Int).Sub(y2, y1))
	den := mod(new(big.Int).Sub(x2, x1))
	inv := new(big.Int).ModInverse(den, fieldP)
	if inv == nil {
		return nil, errors.New("p256: non-invertible denominator")
	}
	lambda := mod(new(big.Int).Mul(num, inv))

	x3 := mod(new(big.Int).Sub(new(big.Int).Sub(new(big.Int).Mul(lambda, lambda), x1), x2))
	y3 := mod(new(big.Int).Sub(new(big.Int).Mul(lambda, new(big.Int).Sub(x1, x3)), y1))
	return &Point{X: x3, Y: y3}, nil
}

// Double returns 2p.
func (p *Point) Double() (*Point, error) {
	if p == nil {
		return nil, ErrNilPoint
	}
	if p.Infinity {
		return Identity(), nil
	}
	x, y := mod(p.X), mod(p.Y)
	if y.Sign() == 0 {
		return Identity(), nil
	}

	num := mod(new(big.Int).Add(new(big.Int).Mul(big.NewInt(3), new(big.Int).Mul(x, x)), CurveA()))
	den := mod(new(big.Int).Mul(big.NewInt(2), y))
	inv := new(big.Int).ModInverse(den, fieldP)
	if inv == nil {
		return nil, errors.New("p256: non-invertible denominator")
	}
	lambda := mod(new(big.Int).Mul(num, inv))

	x3 := mod(new(big.Int).Sub(new(big.Int).Mul(lambda, lambda), new(big.Int).Mul(big.NewInt(2), x)))
	y3 := mod(new(big.Int).Sub(new(big.Int).Mul(lambda, new(big.Int).Sub(x, x3)), y))
	return &Point{X: x3, Y: y3}, nil
}

// ScalarMult returns k*p.
func (p *Point) ScalarMult(k *big.Int) (*Point, error) {
	if p == nil || k == nil {
		return nil, errors.New("p256: nil scalar or point")
	}
	if k.Sign() < 0 {
		n, err := p.Neg().ScalarMult(new(big.Int).Neg(k))
		return n, err
	}
	if k.Sign() == 0 || p.Infinity {
		return Identity(), nil
	}

	result := Identity()
	addend := p.Clone()
	for i := 0; i < k.BitLen(); i++ {
		if k.Bit(i) == 1 {
			var err error
			result, err = result.Add(addend)
			if err != nil {
				return nil, err
			}
		}
		var err error
		addend, err = addend.Double()
		if err != nil {
			return nil, err
		}
	}
	return result, nil
}

// HasOrderDividing reports whether k*p is the identity.
func (p *Point) HasOrderDividing(k *big.Int) (bool, error) {
	q, err := p.ScalarMult(k)
	if err != nil {
		return false, err
	}
	return q.Infinity, nil
}

func mod(x *big.Int) *big.Int {
	if x == nil {
		return nil
	}
	return new(big.Int).Mod(x, fieldP)
}
