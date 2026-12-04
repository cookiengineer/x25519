package xmath_test

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/cookiengineer/x25519/curve"
	"github.com/cookiengineer/x25519/testutil"
)

// TestX25519_MATH_001_GroupParameters demonstrates X25519-MATH-001.
func TestX25519_MATH_001_GroupParameters(t *testing.T) {
	p := curve.FieldPrime()
	if !p.ProbablyPrime(64) {
		t.Fatal("p is not prime")
	}
	if p.Cmp(new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))) != 0 {
		t.Fatal("p != 2^255-19")
	}

	l := curve.SubgroupOrder()
	if !l.ProbablyPrime(64) {
		t.Fatal("L is not prime")
	}
	n := curve.GroupOrder()
	if n.Cmp(new(big.Int).Mul(l, big.NewInt(curve.Cofactor))) != 0 {
		t.Fatal("group order is not 8*L")
	}

	b := curve.BasePoint()
	if !b.OnCurve() {
		t.Fatal("base point is not on Curve25519")
	}
	q, err := b.ScalarMult(l)
	if err != nil {
		t.Fatal(err)
	}
	if !q.Infinity {
		t.Fatal("[L]B is not the identity")
	}
	q, err = b.ScalarMult(big.NewInt(8))
	if err != nil {
		t.Fatal(err)
	}
	if q.Infinity {
		t.Fatal("[8]B is the identity; base point would be low order")
	}
	q, err = b.ScalarMult(n)
	if err != nil {
		t.Fatal(err)
	}
	if !q.Infinity {
		t.Fatal("[8L]B is not the identity")
	}

	// Every point on the curve is annihilated by the group order.
	for seed := uint64(1); seed <= 5; seed++ {
		var pt *curve.Point
		for attempt := uint64(0); attempt < 100; attempt++ {
			candidate := testutil.Bytes(seed*100+attempt, 32)
			p, err := curve.FromU(curve.CurveE(), curve.DecodeU(candidate))
			if err == nil {
				pt = p
				break
			}
		}
		if pt == nil {
			continue
		}
		q, err := pt.ScalarMult(n)
		if err != nil {
			t.Fatal(err)
		}
		if !q.Infinity {
			t.Fatal("random curve point is not annihilated by 8L")
		}
	}
}

// TestX25519_MATH_002_Twist demonstrates X25519-MATH-002.
func TestX25519_MATH_002_Twist(t *testing.T) {
	twistOrder := curve.TwistOrder()
	twistL := curve.TwistSubgroupOrder()
	if !twistL.ProbablyPrime(64) {
		t.Fatal("L' is not prime")
	}
	if twistOrder.Cmp(new(big.Int).Mul(twistL, big.NewInt(curve.TwistCofactor))) != 0 {
		t.Fatal("twist order is not 4*L'")
	}
	expected := new(big.Int).Sub(new(big.Int).Add(new(big.Int).Lsh(curve.FieldPrime(), 1), big.NewInt(2)), curve.GroupOrder())
	if twistOrder.Cmp(expected) != 0 {
		t.Fatal("twist order does not equal 2p+2-n")
	}

	// Find a twist point and verify the twist group order.
	var pt *curve.Point
	for i := int64(1); i < 100; i++ {
		p, err := curve.FromU(curve.CurveTwist(), big.NewInt(i))
		if err == nil {
			pt = p
			break
		}
	}
	if pt == nil {
		t.Fatal("could not find a twist point")
	}
	if !pt.OnCurve() {
		t.Fatal("twist point does not satisfy the twist equation")
	}
	q, err := pt.ScalarMult(twistOrder)
	if err != nil {
		t.Fatal(err)
	}
	if !q.Infinity {
		t.Fatal("[4L']P is not the identity on the twist")
	}
}

// TestX25519_MATH_003_Clamping demonstrates X25519-MATH-003.
func TestX25519_MATH_003_Clamping(t *testing.T) {
	for i := 0; i < 100; i++ {
		raw := testutil.Bytes(uint64(i), 32)
		k := curve.DecodeScalar(raw)
		if k.Bit(0) != 0 || k.Bit(1) != 0 || k.Bit(2) != 0 {
			t.Fatal("low three scalar bits are not cleared")
		}
		if k.Bit(254) != 1 {
			t.Fatal("bit 254 is not set")
		}
		if k.Bit(255) != 0 {
			t.Fatal("bit 255 is not cleared")
		}
		min := new(big.Int).Lsh(big.NewInt(1), 254)
		if k.Cmp(min) < 0 {
			t.Fatal("clamped scalar is below 2^254")
		}
		// k = 2^254 + 8*t with t in [0, 2^251)
		diff := new(big.Int).Sub(k, min)
		if new(big.Int).Mod(diff, big.NewInt(8)).Sign() != 0 {
			t.Fatal("clamped scalar is not 2^254 + 8t")
		}
		tPart := new(big.Int).Div(diff, big.NewInt(8))
		if tPart.Cmp(new(big.Int).Lsh(big.NewInt(1), 251)) >= 0 {
			t.Fatal("clamped scalar has more than 251 free bits")
		}
	}
}

// TestX25519_MATH_003_ZeroPrivateKey checks that clamping prevents a zero
// scalar.
func TestX25519_MATH_003_ZeroPrivateKey(t *testing.T) {
	zero := make([]byte, 32)
	k := curve.DecodeScalar(zero)
	if k.Sign() == 0 {
		t.Fatal("clamping left the scalar at zero")
	}
	want := new(big.Int).Lsh(big.NewInt(1), 254)
	if k.Cmp(want) != 0 {
		t.Fatalf("clamped zero scalar = %s, want 2^254", k)
	}
	base := make([]byte, 32)
	base[0] = curve.BaseU
	pub, err := curve.X25519(zero, base)
	if err != nil {
		t.Fatal(err)
	}
	if curve.IsZero(pub) {
		t.Fatal("all-zero private key produced the all-zero public key")
	}
	if pub[31]&0x80 != 0 {
		t.Fatal("X25519 output has the high bit set")
	}
}

// TestX25519_MATH_013_InvalidCurveLimitedToTwist demonstrates
// X25519-MATH-013.
func TestX25519_MATH_013_InvalidCurveLimitedToTwist(t *testing.T) {
	foundTwist := false
	for seed := uint64(1); seed < 200; seed++ {
		u := testutil.Bytes(seed, 32)
		onCurve, onTwist := curve.UIsOnCurve(u)
		if onCurve {
			continue
		}
		if !onTwist {
			t.Fatalf("u=%x is neither on the curve nor on the twist", u)
		}
		foundTwist = true
		if _, err := curve.FromU(curve.CurveE(), curve.DecodeU(u)); err == nil {
			t.Fatalf("twist input %x unexpectedly lifted to the main curve", u)
		}
		if _, err := curve.FromU(curve.CurveTwist(), curve.DecodeU(u)); err != nil {
			t.Fatalf("twist input %x did not lift to the twist: %v", u, err)
		}
	}
	if !foundTwist {
		t.Fatal("no twist inputs found")
	}
}

// TestX25519_MATH_011_PrivateKeyAliasing demonstrates X25519-MATH-011.
func TestX25519_MATH_011_PrivateKeyAliasing(t *testing.T) {
	raw := testutil.Bytes(42, 32)
	base := make([]byte, 32)
	base[0] = curve.BaseU
	want := curve.X25519Raw(raw, base)

	// The low three bits are cleared (8 aliases) and the top two bits are
	// ignored or forced (4 aliases): 32 raw private keys map to one scalar.
	for low := 0; low < 8; low++ {
		for high := 0; high < 4; high++ {
			v := append([]byte(nil), raw...)
			v[0] = (v[0] & 0xf8) | byte(low)
			v[31] = (v[31] & 0x3f) | byte(high<<6)
			got := curve.X25519Raw(v, base)
			if !bytes.Equal(got, want) {
				t.Fatalf("alias low=%d high=%d produced a different public key", low, high)
			}
		}
	}

	// A change outside the ignored bits must change the result.
	v := append([]byte(nil), raw...)
	v[1] ^= 0x01
	if bytes.Equal(curve.X25519Raw(v, base), want) {
		t.Fatal("changing a significant scalar bit did not change the public key")
	}
}

// TestX25519_MATH_003_InputLengthValidation demonstrates X25519-MATH-003.
func TestX25519_MATH_003_InputLengthValidation(t *testing.T) {
	scalar := testutil.Bytes(123, 32)
	point := make([]byte, 32)
	point[0] = curve.BaseU

	for _, tc := range []struct {
		name   string
		scalar []byte
		point  []byte
	}{
		{"short scalar", scalar[:31], point},
		{"long scalar", append(append([]byte(nil), scalar...), 0), point},
		{"short point", scalar, point[:31]},
		{"long point", scalar, append(append([]byte(nil), point...), 0)},
	} {
		if _, err := curve.X25519(tc.scalar, tc.point); err != curve.ErrInvalidLength {
			t.Errorf("%s: X25519 error = %v, want %v", tc.name, err, curve.ErrInvalidLength)
		}
		if out := curve.X25519Raw(tc.scalar, tc.point); out != nil {
			t.Errorf("%s: X25519Raw returned %x, want nil", tc.name, out)
		}
		if out := curve.X25519Unclamped(tc.scalar, tc.point); out != nil {
			t.Errorf("%s: X25519Unclamped returned %x, want nil", tc.name, out)
		}
	}

	if _, err := curve.X25519RawChecked(scalar[:31], point); err != curve.ErrInvalidLength {
		t.Fatalf("X25519RawChecked accepted a short scalar: %v", err)
	}
	if _, err := curve.X25519UnclampedChecked(scalar, point[:31]); err != curve.ErrInvalidLength {
		t.Fatalf("X25519UnclampedChecked accepted a short point: %v", err)
	}
	if _, err := curve.DecodeUChecked(point[:31]); err != curve.ErrInvalidLength {
		t.Fatalf("DecodeUChecked accepted a short point: %v", err)
	}
	if _, err := curve.DecodeScalarChecked(scalar[:31]); err != curve.ErrInvalidLength {
		t.Fatalf("DecodeScalarChecked accepted a short scalar: %v", err)
	}
	if _, err := curve.DecodeScalarUnclampedChecked(scalar[:31]); err != curve.ErrInvalidLength {
		t.Fatalf("DecodeScalarUnclampedChecked accepted a short scalar: %v", err)
	}
	if _, err := curve.ClampScalarChecked(scalar[:31]); err != curve.ErrInvalidLength {
		t.Fatalf("ClampScalarChecked accepted a short scalar: %v", err)
	}

	if _, err := curve.X25519(scalar, point); err != nil {
		t.Fatalf("valid inputs rejected: %v", err)
	}
}
