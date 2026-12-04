package lab

import (
	"github.com/cookiengineer/x25519/curve"
)

// FaultyZeroCheck models a shared-secret validation routine whose result can be
// corrupted by a fault. With fault=true the check always accepts, which
// re-enables low-order-point and zero-secret attacks.
func FaultyZeroCheck(sharedSecret []byte, fault bool) bool {
	if fault {
		return true
	}
	return !curve.IsZero(sharedSecret)
}

// FaultyClamp models a fault that skips X25519 scalar clamping. The returned
// scalar is the raw 32-byte input; with fault=false it is clamped normally.
func FaultyClamp(scalar []byte, fault bool) []byte {
	if !fault {
		return curve.ClampScalar(scalar)
	}
	out := make([]byte, 32)
	copy(out, scalar)
	return out
}

// FaultyClampedX25519 computes X25519 with a potentially skipped clamp step.
func FaultyClampedX25519(scalar, point []byte, skipClamp bool) []byte {
	if skipClamp {
		return curve.X25519Unclamped(scalar, point)
	}
	return curve.X25519Raw(scalar, point)
}
