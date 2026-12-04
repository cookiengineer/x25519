// Package curve contains a deliberately slow, test-oriented reference
// implementation of Curve25519 and X25519.
//
// The code in this package is meant for auditing, differential testing and
// educational attack scenarios. It is not constant time and must not be used
// to protect production secrets. Production code should use crypto/ecdh.
//
// X25519 and the *Checked decoders require exactly 32-byte inputs, matching
// crypto/ecdh. The low-level Decode* and ClampScalar helpers are permissive for
// test convenience and are documented as such.
package curve

import "math/big"

const (
	// BaseU is the u-coordinate of the standard Curve25519 base point.
	BaseU = 9

	// Cofactor is the cofactor of Curve25519.
	Cofactor = 8

	// TwistCofactor is the cofactor of the quadratic twist of Curve25519.
	TwistCofactor = 4
)

var (
	fieldP      = mustBig("57896044618658097711785492504343953926634992332820282019728792003956564819949")
	curveA      = big.NewInt(486662)
	subgroupL   = mustBig("7237005577332262213973186563042994240857116359379907606001950938285454250989")
	groupN      = new(big.Int).Mul(new(big.Int).Set(subgroupL), big.NewInt(Cofactor))
	twistN      = new(big.Int).Sub(new(big.Int).Add(new(big.Int).Lsh(new(big.Int).Set(fieldP), 1), big.NewInt(2)), groupN)
	twistL      = new(big.Int).Rsh(new(big.Int).Set(twistN), 2)
	basePointV  = mustBig("14781619447589544791020593568409986887264606134616475288964881837755586237401")
	edwardsD    = mustBig("37095705934669439343138083508754565189542113879843219016388785533085940283555")
	sqrtM486664 = mustBig("6853475219497561581579357271197624642482790079785650197046958215289687604742")
	twistNonSq  = big.NewInt(2)
	curveE      = &Curve{Name: "curve25519", B: big.NewInt(1)}
	curveTwist  = &Curve{Name: "twist25519", B: new(big.Int).Set(twistNonSq)}
)

func mustBig(s string) *big.Int {
	n, ok := new(big.Int).SetString(s, 10)
	if !ok {
		panic("invalid integer constant: " + s)
	}
	return n
}

// FieldPrime returns a fresh copy of p = 2^255 - 19.
func FieldPrime() *big.Int { return new(big.Int).Set(fieldP) }

// CurveA returns a fresh copy of the Montgomery coefficient A = 486662.
func CurveA() *big.Int { return new(big.Int).Set(curveA) }

// SubgroupOrder returns the prime order L of the base-point subgroup.
func SubgroupOrder() *big.Int { return new(big.Int).Set(subgroupL) }

// GroupOrder returns the full group order 8*L.
func GroupOrder() *big.Int { return new(big.Int).Set(groupN) }

// TwistOrder returns the full order 4*L' of the quadratic twist.
func TwistOrder() *big.Int { return new(big.Int).Set(twistN) }

// TwistSubgroupOrder returns the prime order L' of the twist's large subgroup.
func TwistSubgroupOrder() *big.Int { return new(big.Int).Set(twistL) }

// BasePointV returns the v-coordinate of the standard base point.
func BasePointV() *big.Int { return new(big.Int).Set(basePointV) }

// EdwardsD returns the d coefficient of edwards25519.
func EdwardsD() *big.Int { return new(big.Int).Set(edwardsD) }

// SqrtMinus486664 returns sqrt(-486664) mod p, used by the birational map.
func SqrtMinus486664() *big.Int { return new(big.Int).Set(sqrtM486664) }

// TwistNonSquare returns the non-square 2 used to model the quadratic twist
// as B*v^2 = u^3 + A*u^2 + u with B = 2.
func TwistNonSquare() *big.Int { return new(big.Int).Set(twistNonSq) }

// CurveE is the main Curve25519 group.
func CurveE() *Curve { return curveE.Clone() }

// CurveTwist is the quadratic twist of Curve25519.
func CurveTwist() *Curve { return curveTwist.Clone() }

// BasePoint returns the standard base point (u=9) on the main curve.
func BasePoint() *Point {
	return &Point{
		X:     new(big.Int).SetInt64(BaseU),
		Y:     new(big.Int).Set(basePointV),
		Curve: curveE.Clone(),
	}
}
