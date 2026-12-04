package lab

import (
	"errors"
	"fmt"
	"math/big"
)

// WPoint is an affine point on a short Weierstrass curve.
type WPoint struct {
	X        *big.Int
	Y        *big.Int
	Infinity bool
}

// NewWPoint constructs a point.
func NewWPoint(x, y int64) *WPoint {
	return &WPoint{X: big.NewInt(x), Y: big.NewInt(y)}
}

// Equal reports whether p and q are the same point.
func (p *WPoint) Equal(q *WPoint) bool {
	if p == nil || q == nil {
		return p == q
	}
	if p.Infinity || q.Infinity {
		return p.Infinity == q.Infinity
	}
	return p.X.Cmp(q.X) == 0 && p.Y.Cmp(q.Y) == 0
}

// WCurve is a short Weierstrass curve y^2 = x^3 + a*x + b over F_p.
type WCurve struct {
	P *big.Int
	A *big.Int
	B *big.Int
}

// NewWCurve constructs a toy curve.
func NewWCurve(p, a, b int64) *WCurve {
	return &WCurve{P: big.NewInt(p), A: big.NewInt(a), B: big.NewInt(b)}
}

func (c *WCurve) mod(x *big.Int) *big.Int {
	return new(big.Int).Mod(x, c.P)
}

// OnCurve reports whether p satisfies y^2 = x^3 + a*x + b.
func (c *WCurve) OnCurve(p *WPoint) bool {
	if p == nil {
		return false
	}
	if p.Infinity {
		return true
	}
	lhs := c.mod(new(big.Int).Mul(p.Y, p.Y))
	rhs := c.mod(new(big.Int).Exp(p.X, big.NewInt(3), c.P))
	rhs = c.mod(new(big.Int).Add(rhs, new(big.Int).Mul(c.A, p.X)))
	rhs = c.mod(new(big.Int).Add(rhs, c.B))
	return lhs.Cmp(rhs) == 0
}

func (c *WCurve) identity() *WPoint { return &WPoint{Infinity: true} }

// Add returns p+q. The formulas intentionally do not use B, which is the
// property exploited by invalid-curve attacks.
func (c *WCurve) Add(p, q *WPoint) (*WPoint, error) {
	if p == nil || q == nil {
		return nil, errors.New("lab: nil point")
	}
	if p.Infinity {
		return q, nil
	}
	if q.Infinity {
		return p, nil
	}
	if c.mod(p.X).Cmp(c.mod(q.X)) == 0 {
		if c.mod(p.Y).Cmp(c.mod(q.Y)) != 0 || c.mod(p.Y).Sign() == 0 {
			return c.identity(), nil
		}
		return c.Double(p)
	}
	num := c.mod(new(big.Int).Sub(q.Y, p.Y))
	den := c.mod(new(big.Int).Sub(q.X, p.X))
	inv := new(big.Int).ModInverse(den, c.P)
	if inv == nil {
		return nil, errors.New("lab: non-invertible denominator")
	}
	lambda := c.mod(new(big.Int).Mul(num, inv))
	x3 := c.mod(new(big.Int).Sub(new(big.Int).Sub(new(big.Int).Mul(lambda, lambda), p.X), q.X))
	y3 := c.mod(new(big.Int).Sub(new(big.Int).Mul(lambda, new(big.Int).Sub(p.X, x3)), p.Y))
	return &WPoint{X: x3, Y: y3}, nil
}

// Double returns 2p. The formula does not use B.
func (c *WCurve) Double(p *WPoint) (*WPoint, error) {
	if p == nil {
		return nil, errors.New("lab: nil point")
	}
	if p.Infinity || c.mod(p.Y).Sign() == 0 {
		return c.identity(), nil
	}
	num := c.mod(new(big.Int).Add(new(big.Int).Mul(big.NewInt(3), new(big.Int).Mul(p.X, p.X)), c.A))
	den := c.mod(new(big.Int).Mul(big.NewInt(2), p.Y))
	inv := new(big.Int).ModInverse(den, c.P)
	if inv == nil {
		return nil, errors.New("lab: non-invertible denominator")
	}
	lambda := c.mod(new(big.Int).Mul(num, inv))
	x3 := c.mod(new(big.Int).Sub(new(big.Int).Mul(lambda, lambda), new(big.Int).Mul(big.NewInt(2), p.X)))
	y3 := c.mod(new(big.Int).Sub(new(big.Int).Mul(lambda, new(big.Int).Sub(p.X, x3)), p.Y))
	return &WPoint{X: x3, Y: y3}, nil
}

// ScalarMult returns k*p.
func (c *WCurve) ScalarMult(k *big.Int, p *WPoint) (*WPoint, error) {
	if k == nil || p == nil {
		return nil, errors.New("lab: nil scalar or point")
	}
	if k.Sign() < 0 {
		return nil, errors.New("lab: negative scalar")
	}
	result := c.identity()
	addend := p
	for i := 0; i < k.BitLen(); i++ {
		if k.Bit(i) == 1 {
			var err error
			result, err = c.Add(result, addend)
			if err != nil {
				return nil, err
			}
		}
		var err error
		addend, err = c.Double(addend)
		if err != nil {
			return nil, err
		}
	}
	return result, nil
}

// AllPoints enumerates all affine points plus the identity.
func (c *WCurve) AllPoints() []*WPoint {
	out := []*WPoint{c.identity()}
	for x := int64(0); x < c.P.Int64(); x++ {
		rhs := c.mod(new(big.Int).Exp(big.NewInt(x), big.NewInt(3), c.P))
		rhs = c.mod(new(big.Int).Add(rhs, new(big.Int).Mul(c.A, big.NewInt(x))))
		rhs = c.mod(new(big.Int).Add(rhs, c.B))
		y := new(big.Int).ModSqrt(rhs, c.P)
		if y == nil {
			continue
		}
		out = append(out, &WPoint{X: big.NewInt(x), Y: y})
		if y.Sign() != 0 {
			out = append(out, &WPoint{X: big.NewInt(x), Y: c.mod(new(big.Int).Neg(y))})
		}
	}
	return out
}

// GroupOrder returns #E(F_p) by enumeration. Only suitable for tiny p.
func (c *WCurve) GroupOrder() int { return len(c.AllPoints()) }

// OrderOfPoint returns the exact order of p, or 0 if it exceeds max.
func (c *WCurve) OrderOfPoint(p *WPoint, max int) (int, error) {
	for i := 1; i <= max; i++ {
		q, err := c.ScalarMult(big.NewInt(int64(i)), p)
		if err != nil {
			return 0, err
		}
		if q.Infinity {
			return i, nil
		}
	}
	return 0, nil
}

// FindPointOfOrder finds a point of the exact given order.
func (c *WCurve) FindPointOfOrder(order int) (*WPoint, error) {
	for _, p := range c.AllPoints() {
		if p.Infinity {
			continue
		}
		got, err := c.OrderOfPoint(p, order)
		if err != nil {
			return nil, err
		}
		if got == order {
			return p, nil
		}
	}
	return nil, fmt.Errorf("lab: no point of order %d on curve a=%s b=%s", order, c.A, c.B)
}

// ScalarMultNoValidation performs scalar multiplication using only the curve
// coefficient a, ignoring b. It models a victim that does not validate that an
// incoming point is on the expected curve.
func ScalarMultNoValidation(p, a *big.Int, point *WPoint, k *big.Int) (*WPoint, error) {
	c := &WCurve{P: p, A: a, B: big.NewInt(0)}
	return c.ScalarMult(k, point)
}

// InvalidCurveLeak is one recovered residue.
type InvalidCurveLeak struct {
	B       int64
	Order   int
	Residue int
}

// InvalidCurveTarget is one smooth-order curve used by the toy invalid-curve
// attack. B is the curve coefficient and Order is the order of the point sent
// to the victim.
type InvalidCurveTarget struct {
	B     int64
	Order int
}

// InvalidCurveAttack recovers a small secret scalar by sending points from
// curves with smooth orders that share the same a coefficient. The toy field
// is p=97 and the toy curve is y^2 = x^3 + x + b.
//
// The recovered value is the secret modulo lcm(3,5,7,13,2) = 2730. For a toy
// secret below that bound the value is exact; larger secrets are only recovered
// modulo 2730.
func InvalidCurveAttack(secret *big.Int) (*big.Int, []InvalidCurveLeak, error) {
	return invalidCurveAttack(secret, big.NewInt(97), big.NewInt(1), []InvalidCurveTarget{
		{B: 7, Order: 3},
		{B: 11, Order: 5},
		{B: 11, Order: 7},
		{B: 2, Order: 13},
		{B: 2, Order: 2},
	})
}

// P256StyleInvalidCurveAttack models the same attack with a=-3, matching
// P-256's curve coefficient, over the toy field p=97. The targets recover the
// secret modulo 3*5*7*11*13*17 = 255255.
func P256StyleInvalidCurveAttack(secret *big.Int) (*big.Int, []InvalidCurveLeak, error) {
	return invalidCurveAttack(secret, big.NewInt(97), big.NewInt(94), []InvalidCurveTarget{
		{B: 29, Order: 3},
		{B: 29, Order: 5},
		{B: 29, Order: 7},
		{B: 9, Order: 11},
		{B: 47, Order: 13},
		{B: 11, Order: 17},
	})
}

func invalidCurveAttack(secret, p, a *big.Int, attacks []InvalidCurveTarget) (*big.Int, []InvalidCurveLeak, error) {
	if secret == nil || p == nil || a == nil {
		return nil, nil, errors.New("lab: nil input")
	}
	if secret.Sign() < 0 {
		return nil, nil, errors.New("lab: negative secret")
	}

	var leaks []InvalidCurveLeak
	moduli := make([]int, 0, len(attacks))
	residues := make([]int, 0, len(attacks))
	for _, attack := range attacks {
		c := NewWCurve(p.Int64(), a.Int64(), attack.B)
		point, err := c.FindPointOfOrder(attack.Order)
		if err != nil {
			return nil, nil, err
		}
		result, err := ScalarMultNoValidation(p, a, point, secret)
		if err != nil {
			return nil, nil, err
		}
		residue := -1
		for r := 0; r < attack.Order; r++ {
			candidate, err := ScalarMultNoValidation(p, a, point, big.NewInt(int64(r)))
			if err != nil {
				return nil, nil, err
			}
			if candidate.Equal(result) {
				residue = r
				break
			}
		}
		if residue < 0 {
			return nil, nil, fmt.Errorf("lab: could not recover residue modulo %d", attack.Order)
		}
		leaks = append(leaks, InvalidCurveLeak{B: attack.B, Order: attack.Order, Residue: residue})
		moduli = append(moduli, attack.Order)
		residues = append(residues, residue)
	}

	lcm := 1
	for _, m := range moduli {
		lcm = lcmInt(lcm, m)
	}
	for candidate := 0; candidate < lcm; candidate++ {
		ok := true
		for i, m := range moduli {
			if candidate%m != residues[i] {
				ok = false
				break
			}
		}
		if ok {
			return big.NewInt(int64(candidate)), leaks, nil
		}
	}
	return nil, leaks, errors.New("lab: CRT reconstruction failed")
}

func lcmInt(a, b int) int {
	return a / gcdInt(a, b) * b
}

func gcdInt(a, b int) int {
	for b != 0 {
		a, b = b, a%b
	}
	return a
}
