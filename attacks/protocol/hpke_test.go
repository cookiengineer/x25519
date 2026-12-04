package xproto_test

import (
	"testing"

	"github.com/cookiengineer/x25519/curve"
	"github.com/cookiengineer/x25519/protocol"
)

// TestX25519_PROTO_012_HPKEBaseLowOrder demonstrates X25519-PROTO-012.
func TestX25519_PROTO_012_HPKEBaseLowOrder(t *testing.T) {
	for _, low := range curve.KnownLowOrderU() {
		if _, err := protocol.HPKEDHKEMSeal(low, []byte("info"), []byte("message")); err == nil {
			t.Fatalf("HPKE DHKEM accepted low-order recipient key %x", low)
		}
	}
}
