// Package lab contains deliberately unsafe and reduced-scale implementations
// used to demonstrate attack classes. Nothing in this package is suitable for
// production use.
package lab

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math/big"

	"github.com/cookiengineer/x25519/curve"
)

// UnclampedX25519 performs X25519 without scalar clamping.
func UnclampedX25519(scalar, point []byte) []byte {
	return curve.X25519Unclamped(scalar, point)
}

// UnclampedPublic computes the public key for a small unclamped scalar.
func UnclampedPublic(scalar uint64) []byte {
	raw := make([]byte, 32)
	binary.LittleEndian.PutUint64(raw, scalar)
	base := make([]byte, 32)
	base[0] = curve.BaseU
	return curve.X25519Unclamped(raw, base)
}

// BruteForceUnclamped recovers a small unclamped scalar from its public key.
// This demonstrates why a reduced key space is fatal.
func BruteForceUnclamped(publicKey []byte, max uint64) (uint64, error) {
	for i := uint64(0); i <= max; i++ {
		if bytes.Equal(UnclampedPublic(i), publicKey) {
			return i, nil
		}
	}
	return 0, errors.New("lab: scalar not found in search space")
}

// SmallSubgroupCandidates returns every residue i in [0, order) for which the
// x-coordinate of [i]P equals the unclamped X25519 output. Because X25519
// reveals only a Montgomery u-coordinate, a point and its negative are
// indistinguishable; the identity and the order-2 point both encode as zero.
//
// For an order-8 point there are therefore at most four distinct output
// classes (about two bits), not a full k mod 8 leak. For a twist point of
// order 4 there are at most two classes (about one bit).
func SmallSubgroupCandidates(scalar, point []byte, order int) ([]int, error) {
	out := curve.X25519Unclamped(scalar, point)
	onCurve, _ := curve.UIsOnCurve(point)
	c := curve.CurveE()
	if !onCurve {
		c = curve.CurveTwist()
	}
	p, err := curve.FromU(c, curve.DecodeU(point))
	if err != nil {
		return nil, err
	}
	var candidates []int
	for i := 0; i < order; i++ {
		q, err := p.ScalarMult(big.NewInt(int64(i)))
		if err != nil {
			return nil, err
		}
		if q.Infinity {
			if curve.IsZero(out) {
				candidates = append(candidates, i)
			}
			continue
		}
		if bytes.Equal(curve.EncodeU(q.U()), out) {
			candidates = append(candidates, i)
		}
	}
	if len(candidates) == 0 {
		return nil, errors.New("lab: no residue candidate found")
	}
	return candidates, nil
}

// SmallSubgroupResidue returns the smallest candidate residue. It is a
// convenience wrapper; callers that care about the sign ambiguity should use
// SmallSubgroupCandidates.
func SmallSubgroupResidue(scalar, point []byte, order int) (int, error) {
	candidates, err := SmallSubgroupCandidates(scalar, point, order)
	if err != nil {
		return 0, err
	}
	return candidates[0], nil
}

// RecoverScalarMod8 returns the smallest residue candidate from an order-8
// point. The result is the representative of the x-coordinate orbit, not
// necessarily the exact scalar modulo 8.
func RecoverScalarMod8(scalar []byte) (int, error) {
	points, err := curve.LowOrderPoints()
	if err != nil {
		return 0, err
	}
	for _, p := range points {
		if !p.Twist && p.Order == 8 {
			return SmallSubgroupResidue(scalar, p.U, 8)
		}
	}
	return 0, errors.New("lab: no order-8 point found")
}
