package curve

import (
	"errors"
	"math/big"
)

// ErrLowOrderPoint is returned when an X25519 operation would produce the
// all-zero shared secret.
var ErrLowOrderPoint = errors.New("x25519: low-order point produced all-zero output")

// Ladder computes the raw Montgomery ladder for k and u without clamping and
// without rejecting low-order points. It returns nil for the identity.
//
// This is a reference implementation only. It is not constant time.
func Ladder(k, u *big.Int) *big.Int {
	if k == nil || u == nil {
		return nil
	}
	if k.Sign() <= 0 {
		return nil
	}
	u = Mod(u)
	k = new(big.Int).Set(k)

	x1 := u
	x2 := big.NewInt(1)
	z2 := big.NewInt(0)
	x3 := new(big.Int).Set(u)
	z3 := big.NewInt(1)
	swap := 0

	bits := k.BitLen()
	if bits == 0 {
		bits = 1
	}

	a24 := big.NewInt(121665)

	for t := bits - 1; t >= 0; t-- {
		kt := int(k.Bit(t))
		swap ^= kt
		if swap != 0 {
			x2, x3 = x3, x2
			z2, z3 = z3, z2
		}
		swap = kt

		A := AddMod(x2, z2)
		AA := MulMod(A, A)
		B := SubMod(x2, z2)
		BB := MulMod(B, B)
		E := SubMod(AA, BB)
		C := AddMod(x3, z3)
		D := SubMod(x3, z3)
		DA := MulMod(D, A)
		CB := MulMod(C, B)
		x3 = MulMod(AddMod(DA, CB), AddMod(DA, CB))
		z3 = MulMod(x1, MulMod(SubMod(DA, CB), SubMod(DA, CB)))
		x2 = MulMod(AA, BB)
		z2 = MulMod(E, AddMod(AA, MulMod(a24, E)))
	}

	if swap != 0 {
		x2, x3 = x3, x2
		z2, z3 = z3, z2
	}

	if z2.Sign() == 0 {
		return nil
	}
	inv, err := InvMod(z2)
	if err != nil {
		return nil
	}
	return MulMod(x2, inv)
}

// X25519Raw performs RFC 7748 X25519 and returns the raw output. Low-order
// inputs produce 32 zero bytes. Invalid input lengths return nil; use
// X25519RawChecked when the error must be distinguishable.
func X25519Raw(scalar, point []byte) []byte {
	out, err := X25519RawChecked(scalar, point)
	if err != nil {
		return nil
	}
	return out
}

// X25519RawChecked performs RFC 7748 X25519 and returns the raw output. It
// requires exactly 32-byte scalar and point inputs.
func X25519RawChecked(scalar, point []byte) ([]byte, error) {
	k, err := DecodeScalarChecked(scalar)
	if err != nil {
		return nil, err
	}
	u, err := DecodeUChecked(point)
	if err != nil {
		return nil, err
	}
	out := Ladder(k, u)
	if out == nil {
		return make([]byte, PointSize), nil
	}
	return EncodeU(out), nil
}

// X25519 performs RFC 7748 X25519 and rejects the all-zero output. It requires
// exactly 32-byte scalar and point inputs.
func X25519(scalar, point []byte) ([]byte, error) {
	out, err := X25519RawChecked(scalar, point)
	if err != nil {
		return nil, err
	}
	if isZero(out) {
		return nil, ErrLowOrderPoint
	}
	return out, nil
}

// X25519Unclamped performs the Montgomery ladder without clamping the scalar.
// It is deliberately unsafe and intended for lab demonstrations. Invalid input
// lengths return nil; use X25519UnclampedChecked for an explicit error.
func X25519Unclamped(scalar, point []byte) []byte {
	out, err := X25519UnclampedChecked(scalar, point)
	if err != nil {
		return nil
	}
	return out
}

// X25519UnclampedChecked performs the Montgomery ladder without clamping the
// scalar. It requires exactly 32-byte inputs.
func X25519UnclampedChecked(scalar, point []byte) ([]byte, error) {
	k, err := DecodeScalarUnclampedChecked(scalar)
	if err != nil {
		return nil, err
	}
	u, err := DecodeUChecked(point)
	if err != nil {
		return nil, err
	}
	out := Ladder(k, u)
	if out == nil {
		return make([]byte, PointSize), nil
	}
	return EncodeU(out), nil
}

func isZero(b []byte) bool {
	var acc byte
	for _, v := range b {
		acc |= v
	}
	return acc == 0
}

// IsZero reports whether b is all zero bytes.
func IsZero(b []byte) bool { return isZero(b) }
