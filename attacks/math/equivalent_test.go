package xmath_test

import (
	"bytes"
	"testing"

	"github.com/cookiengineer/x25519/curve"
	"github.com/cookiengineer/x25519/testutil"
)

// TestX25519_MATH_007_EquivalentPublicKeys demonstrates X25519-MATH-007.
func TestX25519_MATH_007_EquivalentPublicKeys(t *testing.T) {
	scalar := curve.ClampScalar(testutil.Bytes(1234, 32))
	base := make([]byte, 32)
	base[0] = 9
	pub, err := curve.X25519(scalar, base)
	if err != nil {
		t.Fatal(err)
	}

	onCurve, _ := curve.UIsOnCurve(pub)
	eq, err := curve.EquivalentPublicKeys(pub, !onCurve)
	if err != nil {
		t.Fatal(err)
	}
	if len(eq) != 8 {
		t.Fatalf("expected 8 equivalent public keys on the curve, got %d", len(eq))
	}
	seen := map[string]bool{}
	for _, candidate := range eq {
		seen[testutil.Hex(candidate)] = true
		shared, err := curve.X25519(scalar, candidate)
		if err != nil {
			t.Fatalf("equivalent key %x rejected: %v", candidate, err)
		}
		if !bytes.Equal(shared, mustShared(t, scalar, pub)) {
			t.Fatalf("equivalent key %x produced a different shared secret", candidate)
		}
	}
	if len(seen) != 8 {
		t.Fatal("equivalent public keys are not distinct")
	}

	example, err := curve.EquivalentPublicKeyExample(pub)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(example, pub) {
		t.Fatal("example equivalent key is not different")
	}
}

// TestX25519_MATH_007_TwistEquivalentKeys checks the same property for points
// on the quadratic twist.
func TestX25519_MATH_007_TwistEquivalentKeys(t *testing.T) {
	var u []byte
	for seed := uint64(1); seed < 1000; seed++ {
		candidate := testutil.Bytes(seed, 32)
		onCurve, onTwist := curve.UIsOnCurve(candidate)
		if !onCurve && onTwist {
			u = candidate
			break
		}
	}
	if u == nil {
		t.Fatal("could not find a twist point")
	}
	scalar := curve.ClampScalar(testutil.Bytes(4321, 32))
	eq, err := curve.EquivalentPublicKeys(u, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(eq) != 4 {
		t.Fatalf("expected 4 twist equivalent keys, got %d", len(eq))
	}
	want := mustShared(t, scalar, u)
	for _, candidate := range eq {
		got := mustShared(t, scalar, candidate)
		if !bytes.Equal(got, want) {
			t.Fatalf("twist equivalent key %x produced a different secret", candidate)
		}
	}
}

func mustShared(t *testing.T, scalar, pub []byte) []byte {
	t.Helper()
	s, err := curve.X25519(scalar, pub)
	if err != nil {
		t.Fatal(err)
	}
	return s
}
