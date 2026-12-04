package curve

import (
	"errors"
	"math/big"
)

// ErrNotInvertible is returned when an inverse of zero is requested.
var ErrNotInvertible = errors.New("curve: value is not invertible")

// Mod reduces x modulo p.
func Mod(x *big.Int) *big.Int {
	return new(big.Int).Mod(x, fieldP)
}

// AddMod returns x+y mod p.
func AddMod(x, y *big.Int) *big.Int {
	return Mod(new(big.Int).Add(x, y))
}

// SubMod returns x-y mod p.
func SubMod(x, y *big.Int) *big.Int {
	return Mod(new(big.Int).Sub(x, y))
}

// MulMod returns x*y mod p.
func MulMod(x, y *big.Int) *big.Int {
	return Mod(new(big.Int).Mul(x, y))
}

// InvMod returns x^-1 mod p.
func InvMod(x *big.Int) (*big.Int, error) {
	x = Mod(x)
	if x.Sign() == 0 {
		return nil, ErrNotInvertible
	}
	return new(big.Int).ModInverse(x, fieldP), nil
}

// DivMod returns x/y mod p.
func DivMod(x, y *big.Int) (*big.Int, error) {
	inv, err := InvMod(y)
	if err != nil {
		return nil, err
	}
	return MulMod(x, inv), nil
}

// SqrtMod returns a square root of x mod p, if one exists.
func SqrtMod(x *big.Int) (*big.Int, bool) {
	x = Mod(x)
	if x.Sign() == 0 {
		return new(big.Int), true
	}
	root := new(big.Int).ModSqrt(x, fieldP)
	if root == nil {
		return nil, false
	}
	return root, true
}

// Legendre returns 1 if x is a non-zero quadratic residue, -1 if it is a
// non-residue, and 0 for zero.
func Legendre(x *big.Int) int {
	x = Mod(x)
	if x.Sign() == 0 {
		return 0
	}
	return big.Jacobi(x, fieldP)
}

// IsSquare reports whether x is a quadratic residue modulo p.
func IsSquare(x *big.Int) bool {
	x = Mod(x)
	return x.Sign() == 0 || Legendre(x) == 1
}

// LittleEndian32 encodes x as a 32-byte little-endian integer. Values are
// reduced modulo p first and the most significant bit is always zero.
func LittleEndian32(x *big.Int) []byte {
	buf := make([]byte, 32)
	x = Mod(x)
	be := x.Bytes() // big-endian, minimal length
	for i := 0; i < len(be); i++ {
		buf[i] = be[len(be)-1-i]
	}
	return buf
}

// DecodeLittleEndian decodes an arbitrary little-endian byte string.
func DecodeLittleEndian(b []byte) *big.Int {
	rev := make([]byte, len(b))
	for i := range b {
		rev[i] = b[len(b)-1-i]
	}
	return new(big.Int).SetBytes(rev)
}

// DecodeU decodes a 32-byte X25519 u-coordinate as specified by RFC 7748:
// the most significant bit is masked, then the value is reduced modulo p.
func DecodeU(b []byte) *big.Int {
	c := make([]byte, 32)
	copy(c, b)
	if len(c) > 0 {
		c[len(c)-1] &= 0x7f
	}
	return Mod(DecodeLittleEndian(c))
}

// EncodeU encodes a u-coordinate as RFC 7748 requires.
func EncodeU(u *big.Int) []byte {
	return LittleEndian32(u)
}

// DecodeScalar decodes and clamps a 32-byte X25519 scalar.
func DecodeScalar(b []byte) *big.Int {
	c := make([]byte, 32)
	copy(c, b)
	c[0] &= 248
	c[31] &= 127
	c[31] |= 64
	return DecodeLittleEndian(c)
}

// DecodeScalarUnclamped decodes a 32-byte little-endian scalar without
// applying RFC 7748's clamping.
func DecodeScalarUnclamped(b []byte) *big.Int {
	c := make([]byte, 32)
	copy(c, b)
	return DecodeLittleEndian(c)
}

// ClampScalar returns the clamped bytes of a 32-byte scalar.
func ClampScalar(b []byte) []byte {
	c := make([]byte, 32)
	copy(c, b)
	c[0] &= 248
	c[31] &= 127
	c[31] |= 64
	return c
}
