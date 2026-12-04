package p256

import (
	"errors"
	"fmt"
	"math/big"
)

const (
	// UncompressedSize is the SEC1 uncompressed point encoding size.
	UncompressedSize = 65
	// CompressedSize is the SEC1 compressed point encoding size.
	CompressedSize = 33

	uncompressedPrefix = 0x04
	compressedEven     = 0x02
	compressedOdd      = 0x03
)

var (
	// ErrInvalidEncoding is returned for malformed or unsupported point encodings.
	ErrInvalidEncoding = errors.New("p256: invalid point encoding")
	// ErrNotSquare is returned when a compressed x-coordinate has no curve point.
	ErrNotSquare = errors.New("p256: x-coordinate is not on the curve")
)

// EncodeUncompressed returns the SEC1 uncompressed encoding of p.
func EncodeUncompressed(p *Point) ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	out := make([]byte, UncompressedSize)
	out[0] = uncompressedPrefix
	copy(out[1:33], fixedBytes(p.X, 32))
	copy(out[33:], fixedBytes(p.Y, 32))
	return out, nil
}

// EncodeCompressed returns the SEC1 compressed encoding of p.
func EncodeCompressed(p *Point) ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	out := make([]byte, CompressedSize)
	out[0] = compressedEven
	if p.Y.Bit(0) == 1 {
		out[0] = compressedOdd
	}
	copy(out[1:], fixedBytes(p.X, 32))
	return out, nil
}

// DecodePoint decodes a SEC1 compressed or uncompressed point. The point at
// infinity (0x00) and invalid/off-curve encodings are rejected.
func DecodePoint(b []byte) (*Point, error) {
	if len(b) == 0 {
		return nil, ErrInvalidEncoding
	}
	switch b[0] {
	case uncompressedPrefix:
		return DecodeUncompressed(b)
	case compressedEven, compressedOdd:
		return DecodeCompressed(b)
	case 0x00:
		return nil, ErrInfinity
	default:
		return nil, fmt.Errorf("%w: unknown prefix 0x%02x", ErrInvalidEncoding, b[0])
	}
}

// DecodeUncompressed decodes a 65-byte SEC1 uncompressed point.
func DecodeUncompressed(b []byte) (*Point, error) {
	if len(b) != UncompressedSize || b[0] != uncompressedPrefix {
		return nil, ErrInvalidEncoding
	}
	x := new(big.Int).SetBytes(b[1:33])
	y := new(big.Int).SetBytes(b[33:])
	if x.Cmp(fieldP) >= 0 || y.Cmp(fieldP) >= 0 {
		return nil, ErrNonCanonicalCoordinate
	}
	p := &Point{X: x, Y: y}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return p, nil
}

// DecodeCompressed decodes a 33-byte SEC1 compressed point.
func DecodeCompressed(b []byte) (*Point, error) {
	if len(b) != CompressedSize || (b[0] != compressedEven && b[0] != compressedOdd) {
		return nil, ErrInvalidEncoding
	}
	x := new(big.Int).SetBytes(b[1:])
	if x.Cmp(fieldP) >= 0 {
		return nil, ErrNonCanonicalCoordinate
	}

	// rhs = x^3 + a*x + b
	rhs := mod(new(big.Int).Exp(x, big.NewInt(3), fieldP))
	rhs = mod(new(big.Int).Add(rhs, new(big.Int).Mul(CurveA(), x)))
	rhs = mod(new(big.Int).Add(rhs, curveB))

	y, ok := sqrtMod(rhs)
	if !ok {
		return nil, ErrNotSquare
	}
	if y.Sign() == 0 && b[0] == compressedOdd {
		return nil, ErrInvalidEncoding
	}
	if byte(y.Bit(0)) != b[0]&1 {
		y = mod(new(big.Int).Neg(y))
	}
	p := &Point{X: x, Y: y}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return p, nil
}

func fixedBytes(x *big.Int, n int) []byte {
	out := make([]byte, n)
	if x == nil {
		return out
	}
	b := x.Bytes()
	copy(out[n-len(b):], b)
	return out
}

// sqrtMod returns a square root of x modulo p, if one exists. P-256 has
// p ≡ 3 (mod 4), so the root is x^((p+1)/4).
func sqrtMod(x *big.Int) (*big.Int, bool) {
	x = mod(x)
	if x.Sign() == 0 {
		return new(big.Int), true
	}
	exp := new(big.Int).Rsh(new(big.Int).Add(fieldP, big.NewInt(1)), 2)
	root := new(big.Int).Exp(x, exp, fieldP)
	if mod(new(big.Int).Mul(root, root)).Cmp(x) != 0 {
		return nil, false
	}
	return root, true
}
