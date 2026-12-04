package xmath_test

import (
	"crypto/elliptic"
	"math/big"
	"testing"

	"github.com/cookiengineer/x25519/p256"
	"github.com/cookiengineer/x25519/testutil"
)

// TestP256_MATH_001_Parameters demonstrates P256-MATH-001.
func TestP256_MATH_001_Parameters(t *testing.T) {
	p := p256.FieldPrime()
	if !p.ProbablyPrime(64) {
		t.Fatal("p is not prime")
	}
	if p.BitLen() != 256 {
		t.Fatalf("p has %d bits, want 256", p.BitLen())
	}
	if new(big.Int).Mod(p, big.NewInt(4)).Cmp(big.NewInt(3)) != 0 {
		t.Fatal("p is not 3 mod 4; compressed-point square root expects that")
	}

	n := p256.Order()
	if !n.ProbablyPrime(64) {
		t.Fatal("n is not prime")
	}
	if n.BitLen() != 256 {
		t.Fatalf("n has %d bits, want 256", n.BitLen())
	}
	if p256.Cofactor != 1 {
		t.Fatalf("cofactor = %d, want 1", p256.Cofactor)
	}

	g := p256.BasePoint()
	if err := g.Validate(); err != nil {
		t.Fatalf("base point is invalid: %v", err)
	}
	q, err := g.ScalarMult(n)
	if err != nil {
		t.Fatal(err)
	}
	if !q.Infinity {
		t.Fatal("[n]G is not the identity")
	}
	q, err = g.ScalarMult(big.NewInt(1))
	if err != nil {
		t.Fatal(err)
	}
	if q.Infinity {
		t.Fatal("[1]G is the identity")
	}

	twist := p256.TwistOrder()
	expected := new(big.Int).Sub(new(big.Int).Add(new(big.Int).Lsh(p, 1), big.NewInt(2)), n)
	if twist.Cmp(expected) != 0 {
		t.Fatal("twist order does not equal 2p+2-n")
	}
	if twist.Bit(0) != 1 {
		t.Fatal("P-256 twist order should be odd for an odd prime order")
	}
}

// TestP256_MATH_002_Encoding demonstrates P256-MATH-002.
func TestP256_MATH_002_Encoding(t *testing.T) {
	g := p256.BasePoint()

	uncompressed, err := p256.EncodeUncompressed(g)
	if err != nil {
		t.Fatal(err)
	}
	if len(uncompressed) != p256.UncompressedSize {
		t.Fatalf("uncompressed length = %d, want %d", len(uncompressed), p256.UncompressedSize)
	}
	decoded, err := p256.DecodePoint(uncompressed)
	if err != nil {
		t.Fatal(err)
	}
	if !decoded.Equal(g) {
		t.Fatal("uncompressed round trip changed the point")
	}

	compressed, err := p256.EncodeCompressed(g)
	if err != nil {
		t.Fatal(err)
	}
	if len(compressed) != p256.CompressedSize {
		t.Fatalf("compressed length = %d, want %d", len(compressed), p256.CompressedSize)
	}
	decodedCompressed, err := p256.DecodeCompressed(compressed)
	if err != nil {
		t.Fatal(err)
	}
	if !decodedCompressed.Equal(g) {
		t.Fatal("compressed round trip changed the point")
	}

	for name, input := range map[string][]byte{
		"empty":              nil,
		"infinity":           {0x00},
		"short uncompressed": uncompressed[:len(uncompressed)-1],
		"short compressed":   compressed[:len(compressed)-1],
		"unknown prefix":     append([]byte{0x05}, uncompressed[1:]...),
	} {
		if _, err := p256.DecodePoint(input); err == nil {
			t.Errorf("%s: DecodePoint accepted malformed encoding", name)
		}
	}

	x := g.X
	y := g.Y
	badX := append([]byte(nil), uncompressed...)
	copy(badX[1:33], p256.FieldPrime().FillBytes(make([]byte, 32)))
	if _, err := p256.DecodeUncompressed(badX); err == nil {
		t.Error("DecodeUncompressed accepted x = p")
	}
	badY := append([]byte(nil), uncompressed...)
	copy(badY[33:], p256.FieldPrime().FillBytes(make([]byte, 32)))
	if _, err := p256.DecodeUncompressed(badY); err == nil {
		t.Error("DecodeUncompressed accepted y = p")
	}
	offCurve := append([]byte(nil), uncompressed...)
	offCurve[len(offCurve)-1] ^= 1
	if _, err := p256.DecodeUncompressed(offCurve); err == nil {
		t.Error("DecodeUncompressed accepted an off-curve point")
	}

	if _, err := p256.EncodeUncompressed(p256.Identity()); err == nil {
		t.Error("EncodeUncompressed accepted the point at infinity")
	}
	if _, err := p256.EncodeCompressed(p256.NewPoint(x, y)); err != nil {
		t.Errorf("EncodeCompressed rejected the base point: %v", err)
	}
}

// TestP256_MATH_003_Differential demonstrates P256-MATH-003.
func TestP256_MATH_003_Differential(t *testing.T) {
	curve := elliptic.P256()
	base := p256.BasePoint()
	for i := 0; i < 40; i++ {
		d := new(big.Int).SetBytes(testutil.Bytes(uint64(i)+1, 32))
		d.Mod(d, p256.Order())
		if d.Sign() == 0 {
			d.SetInt64(1)
		}

		got, err := base.ScalarMult(d)
		if err != nil {
			t.Fatal(err)
		}
		if err := got.Validate(); err != nil {
			t.Fatalf("scalar %d produced invalid point: %v", i, err)
		}
		x, y := curve.ScalarBaseMult(d.Bytes())
		if x == nil || y == nil {
			t.Fatalf("elliptic.P256 returned nil for scalar %d", i)
		}
		if got.X.Cmp(x) != 0 || got.Y.Cmp(y) != 0 {
			t.Fatalf("scalar %d: reference and elliptic.P256 disagree", i)
		}
	}
}

// FuzzP256ScalarMult checks reference P-256 scalar multiplication against
// crypto/elliptic.P256.
func FuzzP256ScalarMult(f *testing.F) {
	f.Add(testutil.Bytes(1, 32))
	f.Add(testutil.Bytes(2, 32))
	f.Fuzz(func(t *testing.T, scalar []byte) {
		if len(scalar) == 0 {
			return
		}
		d := new(big.Int).SetBytes(scalar)
		d.Mod(d, p256.Order())
		if d.Sign() == 0 {
			return
		}
		got, err := p256.BasePoint().ScalarMult(d)
		if err != nil {
			t.Fatal(err)
		}
		x, y := elliptic.P256().ScalarBaseMult(d.Bytes())
		if x == nil || y == nil {
			t.Fatal("crypto/elliptic returned nil for a nonzero scalar")
		}
		if got.X.Cmp(x) != 0 || got.Y.Cmp(y) != 0 {
			t.Fatalf("scalar mismatch for %x", scalar)
		}
	})
}

// TestP256_MATH_004_InvalidCoordinates demonstrates P256-MATH-004.
func TestP256_MATH_004_InvalidCoordinates(t *testing.T) {
	g := p256.BasePoint()
	if err := p256.NewPoint(g.X, g.Y).Validate(); err != nil {
		t.Fatalf("valid point rejected: %v", err)
	}
	if err := p256.Identity().Validate(); err == nil {
		t.Fatal("infinity passed Validate")
	}
	if err := p256.NewPoint(g.X, new(big.Int).Add(g.Y, big.NewInt(1))).Validate(); err == nil {
		t.Fatal("off-curve point passed Validate")
	}
	p := &p256.Point{X: new(big.Int).Add(p256.FieldPrime(), g.X), Y: g.Y}
	if err := p.Validate(); err == nil {
		t.Fatal("raw non-canonical coordinate passed Validate")
	}
}
