package e2e_test

import (
	"bytes"
	"github.com/cookiengineer/x25519/protocol"
	"github.com/cookiengineer/x25519/testutil"
	"testing"
)

// TestE2E_PROTO_015_HybridDowngrade demonstrates X25519-PROTO-015.
func TestE2E_PROTO_015_HybridDowngrade(t *testing.T) {
	offered := []protocol.KEMSuite{protocol.SuiteMLKEM768X25519, protocol.SuiteX25519}
	supported := offered
	selected, err := protocol.Negotiate(offered, supported)
	if err != nil {
		t.Fatal(err)
	}
	if !protocol.IsPostQuantum(selected) {
		t.Fatal("honest negotiation did not select the hybrid")
	}
	downgraded, err := protocol.Negotiate(protocol.StripHybrid(offered), supported)
	if err != nil {
		t.Fatal(err)
	}
	if protocol.IsPostQuantum(downgraded) || downgraded != protocol.SuiteX25519 {
		t.Fatalf("downgrade selected %q", downgraded)
	}
	xSecret := testutil.Bytes(7207, 32)
	pqSecret := testutil.Bytes(7208, 32)
	combined := protocol.FlawedX25519OnlyCombiner(xSecret, pqSecret, nil)
	if !bytes.Equal(combined, xSecret) {
		t.Fatal("flawed combiner did not collapse to X25519")
	}
	t.Log("attacker stripped the hybrid offer and forced X25519-only")
}
