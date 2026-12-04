package xmath_test

import (
	"bytes"
	"testing"

	"github.com/cookiengineer/x25519/curve"
	"github.com/cookiengineer/x25519/testutil"
)

// TestX25519_MATH_009_RFC7748 demonstrates X25519-MATH-009.
func TestX25519_MATH_009_RFC7748(t *testing.T) {
	for i, v := range curve.RFC7748Vectors() {
		scalar := testutil.MustHex(t, v.Scalar)
		u := testutil.MustHex(t, v.U)
		want := testutil.MustHex(t, v.Output)
		got, err := curve.X25519(scalar, u)
		if err != nil {
			t.Fatalf("vector %d: %v", i, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("vector %d mismatch\n got %x\nwant %x", i, got, want)
		}
	}

	dh := curve.RFC7748DH()
	alicePriv := testutil.MustHex(t, dh.AlicePrivate)
	alicePub := testutil.MustHex(t, dh.AlicePublic)
	bobPriv := testutil.MustHex(t, dh.BobPrivate)
	bobPub := testutil.MustHex(t, dh.BobPublic)
	shared := testutil.MustHex(t, dh.Shared)

	base := make([]byte, 32)
	base[0] = 9
	gotAlicePub, err := curve.X25519(alicePriv, base)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotAlicePub, alicePub) {
		t.Fatalf("Alice public key mismatch\n got %x\nwant %x", gotAlicePub, alicePub)
	}
	gotBobPub, err := curve.X25519(bobPriv, base)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotBobPub, bobPub) {
		t.Fatalf("Bob public key mismatch\n got %x\nwant %x", gotBobPub, bobPub)
	}
	gotShared, err := curve.X25519(alicePriv, bobPub)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotShared, shared) {
		t.Fatalf("shared secret mismatch\n got %x\nwant %x", gotShared, shared)
	}
}

// TestX25519_MATH_009_Iterated demonstrates the iterated RFC 7748 vectors.
func TestX25519_MATH_009_Iterated(t *testing.T) {
	start, after1, after1000, _ := curve.RFC7748Iterated()
	k := testutil.MustHex(t, start)
	u := append([]byte(nil), k...)

	step := func() {
		next, err := curve.X25519(k, u)
		if err != nil {
			t.Fatal(err)
		}
		u = k
		k = next
	}

	step()
	if !bytes.Equal(k, testutil.MustHex(t, after1)) {
		t.Fatalf("after 1 iteration:\n got %x\nwant %x", k, after1)
	}
	for i := 1; i < 1000; i++ {
		step()
	}
	if !bytes.Equal(k, testutil.MustHex(t, after1000)) {
		t.Fatalf("after 1000 iterations:\n got %x\nwant %x", k, after1000)
	}
}
