package xmath_test

import (
	"bytes"
	"crypto/ecdh"
	"testing"

	"github.com/cookiengineer/x25519/curve"
	"github.com/cookiengineer/x25519/testutil"
)

// TestX25519_MATH_010_ReferenceLadder demonstrates X25519-MATH-010.
func TestX25519_MATH_010_ReferenceLadder(t *testing.T) {
	base := make([]byte, 32)
	base[0] = 9
	for i := 0; i < 200; i++ {
		scalar := testutil.Bytes(uint64(i), 32)
		peer := testutil.Bytes(uint64(i)+1000, 32)
		// Avoid low-order inputs; random 32-byte strings almost never hit one.
		got, err := curve.X25519(scalar, peer)
		priv, perr := ecdh.X25519().NewPrivateKey(scalar)
		if perr != nil {
			t.Fatal(perr)
		}
		pub, perr := ecdh.X25519().NewPublicKey(peer)
		if perr != nil {
			t.Fatal(perr)
		}
		want, werr := priv.ECDH(pub)
		if (err == nil) != (werr == nil) {
			t.Fatalf("error mismatch: curve=%v ecdh=%v (scalar=%x peer=%x)", err, werr, scalar, peer)
		}
		if err == nil && !bytes.Equal(got, want) {
			t.Fatalf("ladder mismatch\n got %x\nwant %x", got, want)
		}
	}
}

// FuzzX25519 checks for panics and differential agreement with crypto/ecdh.
func FuzzX25519(f *testing.F) {
	base := make([]byte, 32)
	base[0] = 9
	f.Add(make([]byte, 32), base)
	f.Add(testutil.Bytes(1, 32), testutil.Bytes(2, 32))
	f.Add(testutil.Bytes(3, 32), testutil.Bytes(4, 32))

	f.Fuzz(func(t *testing.T, scalar, point []byte) {
		if len(scalar) != 32 || len(point) != 32 {
			return
		}
		got, err := curve.X25519(scalar, point)

		priv, perr := ecdh.X25519().NewPrivateKey(scalar)
		if perr != nil {
			t.Fatal(perr)
		}
		pub, perr := ecdh.X25519().NewPublicKey(point)
		if perr != nil {
			t.Fatal(perr)
		}
		want, werr := priv.ECDH(pub)

		if (err == nil) != (werr == nil) {
			t.Fatalf("error mismatch: curve=%v ecdh=%v", err, werr)
		}
		if err == nil && !bytes.Equal(got, want) {
			t.Fatalf("ladder mismatch\n got %x\nwant %x", got, want)
		}
		if err != nil {
			// Any accepted low-order input must produce the zero output.
			raw := curve.X25519Raw(scalar, point)
			if !curve.IsZero(raw) {
				t.Fatalf("X25519 rejected input but raw output is non-zero: %x", raw)
			}
		}
	})
}
