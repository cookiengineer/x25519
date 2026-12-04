package lab

import (
	"bytes"
	"errors"

	"github.com/cookiengineer/x25519/curve"
)

// FlipScalarBit returns a copy of scalar with the given bit flipped.
func FlipScalarBit(scalar []byte, bit int) []byte {
	out := append([]byte(nil), scalar...)
	if bit < 0 || bit >= len(out)*8 {
		return out
	}
	out[bit/8] ^= 1 << (bit % 8)
	return out
}

// FaultyX25519 computes the unclamped ladder with one scalar bit flipped.
func FaultyX25519(scalar, point []byte, faultBit int) []byte {
	return curve.X25519Unclamped(FlipScalarBit(scalar, faultBit), point)
}

// RecoverSmallScalarFromFaults brute-forces a small scalar using a correct
// public key and a faulty public key produced by flipping faultBit.
//
// This is a toy demonstration of the information leaked by a scalar fault; it
// is not a practical fault attack against Curve25519.
func RecoverSmallScalarFromFaults(correct, faulty []byte, faultBit int, max uint64) (uint64, error) {
	for i := uint64(0); i <= max; i++ {
		raw := make([]byte, 32)
		putUint64LE(raw, i)
		base := make([]byte, 32)
		base[0] = curve.BaseU
		good := curve.X25519Unclamped(raw, base)
		if !bytes.Equal(good, correct) {
			continue
		}
		bad := FaultyX25519(raw, base, faultBit)
		if bytes.Equal(bad, faulty) {
			return i, nil
		}
	}
	return 0, errors.New("lab: no scalar matches the correct/faulty pair")
}

func putUint64LE(dst []byte, v uint64) {
	for i := 0; i < 8; i++ {
		dst[i] = byte(v >> (8 * i))
	}
}
