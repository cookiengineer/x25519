package curve

import (
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
)

// UIsOnCurve reports whether u lifts to the main curve. For RHS = 0 the point
// lies on both the curve and its twist, so both return values are true.
func UIsOnCurve(u []byte) (onCurve, onTwist bool) {
	x := DecodeU(u)
	rhs := MulMod(x, MulMod(x, x))
	rhs = AddMod(rhs, MulMod(curveA, MulMod(x, x)))
	rhs = AddMod(rhs, x)
	if rhs.Sign() == 0 {
		return true, true
	}
	if Legendre(rhs) == 1 {
		return true, false
	}
	return false, true
}

// EquivalentPublicKeys returns all public keys of the form u(P+T), where T
// ranges over the low-order points of the same curve or twist. Under any
// clamped X25519 scalar they all produce the same shared secret.
func EquivalentPublicKeys(u []byte, twist bool) ([][]byte, error) {
	c := CurveE()
	if twist {
		c = CurveTwist()
	}
	p, err := FromU(c, DecodeU(u))
	if err != nil {
		return nil, err
	}
	low, err := LowOrderPoints()
	if err != nil {
		return nil, err
	}
	// P itself is the representative obtained by adding the identity.
	canonical := EncodeU(p.U())
	seen := map[string]bool{hex.EncodeToString(canonical): true}
	out := [][]byte{canonical}
	for _, t := range low {
		if t.Twist != twist {
			continue
		}
		// LowOrderPoints stores one representative per u-coordinate class.
		// Add both T and -T to enumerate all equivalent public keys.
		for _, tp := range []*Point{t.Point, t.Point.Neg()} {
			q, err := p.Add(tp)
			if err != nil {
				return nil, err
			}
			if q.Infinity {
				continue
			}
			enc := EncodeU(q.U())
			key := hex.EncodeToString(enc)
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, enc)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("curve: no equivalent public keys")
	}
	return out, nil
}

// EquivalentPublicKeysAuto chooses the curve or twist based on u.
func EquivalentPublicKeysAuto(u []byte) ([][]byte, error) {
	onCurve, onTwist := UIsOnCurve(u)
	switch {
	case onCurve:
		return EquivalentPublicKeys(u, false)
	case onTwist:
		return EquivalentPublicKeys(u, true)
	default:
		return nil, fmt.Errorf("curve: u=%x is neither on the curve nor the twist", u)
	}
}

// EquivalentPublicKeyExample returns a deterministic equivalent public key
// different from u, if one exists.
func EquivalentPublicKeyExample(u []byte) ([]byte, error) {
	onCurve, _ := UIsOnCurve(u)
	eq, err := EquivalentPublicKeys(u, !onCurve)
	if err != nil {
		return nil, err
	}
	for _, candidate := range eq {
		if !equalBytes(candidate, EncodeU(DecodeU(u))) {
			return candidate, nil
		}
	}
	return nil, errors.New("curve: no distinct equivalent public key")
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// AddLowOrderCurvePoint adds the given order-8 curve point to u. This is a
// convenience wrapper for demonstrations.
func AddLowOrderCurvePoint(u []byte, index int) ([]byte, error) {
	low, err := LowOrderPoints()
	if err != nil {
		return nil, err
	}
	var count int
	for _, t := range low {
		if t.Twist || t.Order != 8 {
			continue
		}
		if count == index {
			p, err := FromU(CurveE(), DecodeU(u))
			if err != nil {
				return nil, err
			}
			q, err := p.Add(t.Point)
			if err != nil {
				return nil, err
			}
			if q.Infinity {
				return nil, errors.New("curve: sum is the identity")
			}
			return EncodeU(q.U()), nil
		}
		count++
	}
	return nil, fmt.Errorf("curve: no order-8 point with index %d", index)
}

// MustDecodeU decodes a hex string into a u-coordinate, panicking on error.
func MustDecodeU(s string) *big.Int {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return DecodeU(b)
}
