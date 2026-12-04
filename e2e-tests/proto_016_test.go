package e2e_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"github.com/cookiengineer/x25519/curve"
	"github.com/cookiengineer/x25519/testutil"
	"testing"
)

// TestE2E_PROTO_016_CrossProtocolKeyReuse demonstrates X25519-PROTO-016.
func TestE2E_PROTO_016_CrossProtocolKeyReuse(t *testing.T) {
	seed := testutil.Bytes(7209, ed25519.SeedSize)
	edPriv := ed25519.NewKeyFromSeed(seed)
	edPub := edPriv.Public().(ed25519.PublicKey)
	_, xPub, err := curve.X25519KeyPairFromEd25519Seed(seed)
	if err != nil {
		t.Fatal(err)
	}
	converted, err := curve.Ed25519PublicKeyToX25519(edPub)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(converted, xPub) {
		t.Fatal("Ed25519 and X25519 keys are not linked")
	}

	alias := append([]byte(nil), edPub...)
	alias[31] ^= 0x80
	aliasX, err := curve.Ed25519PublicKeyToX25519(alias)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(aliasX, converted) {
		t.Fatal("sign-bit alias does not share the X25519 identity")
	}
	revocation := map[string]bool{hex.EncodeToString(edPub): true}
	if revocation[hex.EncodeToString(alias)] {
		t.Fatal("alias unexpectedly revoked")
	}
	t.Log("same seed linked Ed25519 and X25519; sign-bit alias bypassed a byte-keyed revocation list")
}
