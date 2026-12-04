package curve

import (
	"errors"
	"fmt"
	"math/big"
)

// Curve identifies a Montgomery curve B*v^2 = u^3 + A*u^2 + u.
//
// Curve25519 itself has B=1. Its quadratic twist is represented with B=2,
// which is a non-square modulo p.
type Curve struct {
	Name string
	B    *big.Int
}

// Clone returns a deep copy of c.
func (c *Curve) Clone() *Curve {
	if c == nil {
		return nil
	}
	return &Curve{Name: c.Name, B: new(big.Int).Set(c.B)}
}

func (c *Curve) String() string {
	if c == nil {
		return "<nil>"
	}
	return c.Name
}

// Point is an affine point on a Montgomery curve.
type Point struct {
	X        *big.Int
	Y        *big.Int
	Infinity bool
	Curve    *Curve
}

// NewPoint constructs a point and reduces its coordinates.
func NewPoint(c *Curve, x, y *big.Int) *Point {
	return &Point{
		X:     Mod(x),
		Y:     Mod(y),
		Curve: c.Clone(),
	}
}

// Identity returns the point at infinity for c.
func Identity(c *Curve) *Point {
	return &Point{Infinity: true, Curve: c.Clone()}
}

// Clone returns a deep copy of p.
func (p *Point) Clone() *Point {
	if p == nil {
		return nil
	}
	if p.Infinity {
		return Identity(p.Curve)
	}
	return &Point{
		X:     new(big.Int).Set(p.X),
		Y:     new(big.Int).Set(p.Y),
		Curve: p.Curve.Clone(),
	}
}

// Equal reports whether p and q are the same point.
func (p *Point) Equal(q *Point) bool {
	if p == nil || q == nil {
		return p == q
	}
	if p.Infinity || q.Infinity {
		return p.Infinity == q.Infinity
	}
	if p.Curve != nil && q.Curve != nil && p.Curve.Name != q.Curve.Name {
		return false
	}
	return Mod(p.X).Cmp(Mod(q.X)) == 0 && Mod(p.Y).Cmp(Mod(q.Y)) == 0
}

// U returns the u-coordinate of p. The result is undefined for the identity.
func (p *Point) U() *big.Int {
	if p == nil || p.Infinity {
		return nil
	}
	return Mod(p.X)
}

// OnCurve reports whether p satisfies B*v^2 = u^3 + A*u^2 + u.
func (p *Point) OnCurve() bool {
	if p == nil {
		return false
	}
	if p.Infinity {
		return true
	}
	if p.Curve == nil || p.Curve.B == nil {
		return false
	}
	lhs := MulMod(p.Curve.B, MulMod(p.Y, p.Y))
	rhs := AddMod(Mod(new(big.Int).Mul(p.X, p.X)), new(big.Int).Mul(curveA, p.X))
	rhs = Mod(rhs.Mul(rhs, p.X))
	rhs = AddMod(rhs, p.X)
	return lhs.Cmp(rhs) == 0
}

// Neg returns -p.
func (p *Point) Neg() *Point {
	if p == nil || p.Infinity {
		return p.Clone()
	}
	return &Point{
		X:     Mod(p.X),
		Y:     SubMod(big.NewInt(0), p.Y),
		Curve: p.Curve.Clone(),
	}
}

// Add returns p+q.
func (p *Point) Add(q *Point) (*Point, error) {
	if p == nil || q == nil {
		return nil, errors.New("curve: nil point")
	}
	if p.Curve == nil || q.Curve == nil || p.Curve.Name != q.Curve.Name {
		return nil, fmt.Errorf("curve: cannot add points on %v and %v", p.Curve, q.Curve)
	}
	if p.Infinity {
		return q.Clone(), nil
	}
	if q.Infinity {
		return p.Clone(), nil
	}

	x1, y1 := Mod(p.X), Mod(p.Y)
	x2, y2 := Mod(q.X), Mod(q.Y)
	if x1.Cmp(x2) == 0 {
		if y1.Cmp(y2) != 0 {
			// P + (-P) = O
			return Identity(p.Curve), nil
		}
		return p.Double()
	}

	num := SubMod(y2, y1)
	den := SubMod(x2, x1)
	lambda, err := DivMod(num, den)
	if err != nil {
		return nil, err
	}

	// x3 = B*lambda^2 - A - x1 - x2
	x3 := MulMod(p.Curve.B, MulMod(lambda, lambda))
	x3 = SubMod(x3, curveA)
	x3 = SubMod(x3, x1)
	x3 = SubMod(x3, x2)

	// y3 = lambda*(x1-x3) - y1
	y3 := MulMod(lambda, SubMod(x1, x3))
	y3 = SubMod(y3, y1)

	return &Point{X: x3, Y: y3, Curve: p.Curve.Clone()}, nil
}

// Double returns 2p.
func (p *Point) Double() (*Point, error) {
	if p == nil {
		return nil, errors.New("curve: nil point")
	}
	if p.Infinity {
		return p.Clone(), nil
	}
	if Mod(p.Y).Sign() == 0 {
		return Identity(p.Curve), nil
	}

	x, y := Mod(p.X), Mod(p.Y)

	// lambda = (3*x^2 + 2*A*x + 1) / (2*B*y)
	num := MulMod(big.NewInt(3), MulMod(x, x))
	num = AddMod(num, MulMod(big.NewInt(2), MulMod(curveA, x)))
	num = AddMod(num, big.NewInt(1))
	den := MulMod(big.NewInt(2), MulMod(p.Curve.B, y))
	lambda, err := DivMod(num, den)
	if err != nil {
		return nil, err
	}

	// x3 = B*lambda^2 - A - 2*x
	x3 := MulMod(p.Curve.B, MulMod(lambda, lambda))
	x3 = SubMod(x3, curveA)
	x3 = SubMod(x3, MulMod(big.NewInt(2), x))

	// y3 = lambda*(x-x3) - y
	y3 := MulMod(lambda, SubMod(x, x3))
	y3 = SubMod(y3, y)

	return &Point{X: x3, Y: y3, Curve: p.Curve.Clone()}, nil
}

// ScalarMult returns k*p.
func (p *Point) ScalarMult(k *big.Int) (*Point, error) {
	if p == nil || k == nil {
		return nil, errors.New("curve: nil scalar or point")
	}
	if k.Sign() < 0 {
		return p.Neg().ScalarMult(new(big.Int).Neg(k))
	}
	if k.Sign() == 0 || p.Infinity {
		return Identity(p.Curve), nil
	}

	result := Identity(p.Curve)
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

// FromU lifts a u-coordinate to a point on c, choosing the non-negative
// square root when possible.
func FromU(c *Curve, u *big.Int) (*Point, error) {
	if c == nil || c.B == nil {
		return nil, errors.New("curve: nil curve")
	}
	u = Mod(u)

	// rhs = u^3 + A*u^2 + u
	rhs := MulMod(u, MulMod(u, u))
	rhs = AddMod(rhs, MulMod(curveA, MulMod(u, u)))
	rhs = AddMod(rhs, u)

	// B*v^2 = rhs, so v^2 = rhs / B.
	invB, err := InvMod(c.B)
	if err != nil {
		return nil, err
	}
	v2 := MulMod(rhs, invB)
	v, ok := SqrtMod(v2)
	if !ok {
		return nil, fmt.Errorf("curve: u=%s is not on %s", u, c.Name)
	}
	return &Point{X: u, Y: v, Curve: c.Clone()}, nil
}

// HasOrderDividing reports whether k*p is the identity.
func (p *Point) HasOrderDividing(k *big.Int) (bool, error) {
	q, err := p.ScalarMult(k)
	if err != nil {
		return false, err
	}
	return q.Infinity, nil
}

// OrderOfPoint returns the exact order of p if it is at most max, otherwise 0.
func (p *Point) OrderOfPoint(max int) (int, error) {
	if p == nil || p.Infinity {
		return 1, nil
	}
	for i := 1; i <= max; i++ {
		q, err := p.ScalarMult(big.NewInt(int64(i)))
		if err != nil {
			return 0, err
		}
		if q.Infinity {
			return i, nil
		}
	}
	return 0, nil
}
