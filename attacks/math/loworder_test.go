package xmath_test

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/cookiengineer/x25519/curve"
	"github.com/cookiengineer/x25519/testutil"
)

// TestX25519_MATH_004_LowOrder demonstrates X25519-MATH-004.
func TestX25519_MATH_004_LowOrder(t *testing.T) {
	points, err := curve.LowOrderPoints()
	if err != nil {
		t.Fatal(err)
	}
	if len(points) < 5 {
		t.Fatalf("expected at least 5 low-order u-coordinates, got %d", len(points))
	}

	counts := map[string]int{}
	for _, p := range points {
		if p.Twist {
			counts["twist"]++
		} else {
			counts["curve"]++
		}
		if p.Order != 2 && p.Order != 4 && p.Order != 8 {
			t.Errorf("unexpected low order %d for %s", p.Order, p)
		}
		if !p.Point.OnCurve() {
			t.Errorf("point is not on its curve: %s", p)
		}
		// Clamped X25519 must annihilate the low-order component.
		scalar := curve.ClampScalar(testutil.Bytes(uint64(p.Order), 32))
		out := curve.X25519Raw(scalar, p.U)
		if !curve.IsZero(out) {
			t.Errorf("clamped X25519 on low-order point %s produced %x, want zero", p, out)
		}
		if _, err := curve.X25519(scalar, p.U); err == nil {
			t.Errorf("X25519 accepted low-order point %s", p)
		}
	}
	// The 2-Sylow subgroups are cyclic: one order-2, one order-4 and two
	// order-8 x-coordinates on the curve; one order-2 and one order-4 on the
	// twist.
	if len(points) != 6 {
		t.Fatalf("expected 6 low-order x-coordinate classes, got %d: %v", len(points), points)
	}
	if counts["curve"] != 4 || counts["twist"] != 2 {
		t.Fatalf("unexpected curve/twist split: %v", counts)
	}
}

// TestX25519_MATH_004_KnownLowOrder checks the well-known libsodium list.
func TestX25519_MATH_004_KnownLowOrder(t *testing.T) {
	for _, u := range curve.KnownLowOrderU() {
		scalar := curve.ClampScalar(testutil.Bytes(7, 32))
		out := curve.X25519Raw(scalar, u)
		if !curve.IsZero(out) {
			t.Errorf("known low-order point %x produced %x, want zero", u, out)
		}
	}
}

// TestX25519_MATH_005_ZeroSharedSecret demonstrates X25519-MATH-005.
func TestX25519_MATH_005_ZeroSharedSecret(t *testing.T) {
	for _, u := range curve.KnownLowOrderU() {
		scalar := curve.ClampScalar(testutil.Bytes(11, 32))
		out := curve.X25519Raw(scalar, u)
		if !bytes.Equal(out, make([]byte, 32)) {
			t.Fatalf("expected all-zero output for %x, got %x", u, out)
		}
		if _, err := curve.X25519(scalar, u); err == nil {
			t.Fatalf("expected ErrLowOrderPoint for %x", u)
		}
	}
}

// TestX25519_MATH_006_NonCanonical demonstrates X25519-MATH-006.
func TestX25519_MATH_006_NonCanonical(t *testing.T) {
	for _, hexU := range []string{
		"0900000000000000000000000000000000000000000000000000000000000000",
		"e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
		"1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
	} {
		u := testutil.MustHex(t, hexU)
		wantU := curve.DecodeU(u)
		for i, v := range curve.NonCanonicalVariants(u) {
			if curve.DecodeU(v).Cmp(wantU) != 0 {
				t.Errorf("%s variant %d decodes differently", hexU, i)
			}
			scalar := curve.ClampScalar(testutil.Bytes(99, 32))
			a := curve.X25519Raw(scalar, u)
			b := curve.X25519Raw(scalar, v)
			if !bytes.Equal(a, b) {
				t.Errorf("%s variant %d produced different shared secret\n%x\n%x", hexU, i, a, b)
			}
		}
	}

	// The high bit of the final byte must be masked.
	u := testutil.MustHex(t, "0900000000000000000000000000000000000000000000000000000000000000")
	hi := append([]byte(nil), u...)
	hi[31] |= 0x80
	scalar := curve.ClampScalar(testutil.Bytes(100, 32))
	if !bytes.Equal(curve.X25519Raw(scalar, u), curve.X25519Raw(scalar, hi)) {
		t.Fatal("high-bit masking is not applied")
	}
}

// TestX25519_MATH_006_NonCanonicalKnownHex ensures the raw encodings are the
// expected ones for the well-known non-canonical values.
func TestX25519_MATH_006_NonCanonicalKnownHex(t *testing.T) {
	zero := make([]byte, 32)
	variants := curve.NonCanonicalVariants(zero)
	var foundP, foundHigh bool
	for _, v := range variants {
		switch hex.EncodeToString(v) {
		case "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f":
			foundP = true
		case "0000000000000000000000000000000000000000000000000000000000000080":
			foundHigh = true
		}
	}
	if !foundP {
		t.Error("missing encoding of p (zero mod p)")
	}
	if !foundHigh {
		t.Error("missing high-bit-only encoding")
	}
}
