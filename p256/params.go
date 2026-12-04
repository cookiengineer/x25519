// Package p256 contains a deliberately slow, test-oriented reference
// implementation of NIST P-256 (secp256r1) arithmetic and a toy ECDSA helper.
//
// The code in this package is meant for auditing, differential testing and
// educational attack scenarios. It is not constant time and must not be used
// to protect production secrets. Production code should use crypto/ecdh,
// crypto/ecdsa, or a reviewed library.
package p256

import "math/big"

const (
	// Cofactor is the cofactor of the P-256 group. Unlike Curve25519, P-256
	// has a prime-order group and cofactor 1.
	Cofactor = 1
)

var (
	fieldP = mustBigHex("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff")
	curveB = mustBigHex("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b")
	order  = mustBigHex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551")
	baseX  = mustBigHex("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296")
	baseY  = mustBigHex("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5")

	// twistOrder = #E'(F_p) = 2p + 2 - #E(F_p).
	twistOrder = new(big.Int).Sub(new(big.Int).Add(new(big.Int).Lsh(new(big.Int).Set(fieldP), 1), big.NewInt(2)), order)
)

func mustBigHex(s string) *big.Int {
	n, ok := new(big.Int).SetString(s, 16)
	if !ok {
		panic("invalid hex constant: " + s)
	}
	return n
}

// FieldPrime returns a fresh copy of p.
func FieldPrime() *big.Int { return new(big.Int).Set(fieldP) }

// CurveA returns a fresh copy of the curve coefficient a = -3 mod p.
func CurveA() *big.Int { return new(big.Int).Sub(fieldP, big.NewInt(3)) }

// CurveB returns a fresh copy of the curve coefficient b.
func CurveB() *big.Int { return new(big.Int).Set(curveB) }

// Order returns a fresh copy of the prime group order n.
func Order() *big.Int { return new(big.Int).Set(order) }

// TwistOrder returns a fresh copy of the quadratic twist order 2p+2-n.
func TwistOrder() *big.Int { return new(big.Int).Set(twistOrder) }

// BasePoint returns the standard P-256 generator.
func BasePoint() *Point {
	return &Point{
		X: new(big.Int).Set(baseX),
		Y: new(big.Int).Set(baseY),
	}
}
