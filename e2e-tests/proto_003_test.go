package e2e_test

import (
	"bytes"
	"crypto/ed25519"
	"github.com/cookiengineer/x25519/protocol"
	"github.com/cookiengineer/x25519/testutil"
	"testing"
)

// TestE2E_PROTO_003_SignedECDH_UKS shows the authenticated mitigation and a UKS failure
// when identity binding is omitted.
func TestE2E_PROTO_003_SignedECDH_UKS(t *testing.T) {
	aliceID, _ := protocol.NewIdentity(testutil.Reader(1101))
	bobID, _ := protocol.NewIdentity(testutil.Reader(1102))

	alice, _ := protocol.NewSignedECDH(aliceID, "Alice", "Bob", "e2e-signed", true, testutil.Reader(1103))
	bob, _ := protocol.NewSignedECDH(bobID, "Bob", "Alice", "e2e-signed", true, testutil.Reader(1104))
	init := alice.InitMessage()
	resp, bobKey, err := bob.Respond(init, aliceID.Public)
	if err != nil {
		t.Fatal(err)
	}
	aliceKey, err := alice.Finish(resp, bobID.Public)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(aliceKey, bobKey) {
		t.Fatal("signed handshake keys do not match")
	}

	// Without identity binding, Bob can be made to believe he is talking to
	// Mallory while Alice believes she is talking to Bob. The attacker
	// substitutes Alice's real key into Bob's view of Mallory's directory entry.
	malloryID, err := protocol.NewIdentity(testutil.Reader(1107))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(malloryID.Public, aliceID.Public) {
		t.Fatal("test setup error: Mallory and Alice share a key")
	}
	alice2, _ := protocol.NewSignedECDH(aliceID, "Alice", "Bob", "e2e-uks", false, testutil.Reader(1105))
	bob2, _ := protocol.NewSignedECDH(bobID, "Bob", "Mallory", "e2e-uks", false, testutil.Reader(1106))
	directory := map[string]ed25519.PublicKey{"Mallory": aliceID.Public}
	init2 := alice2.InitMessage()
	resp2, bobKey2, err := bob2.Respond(init2, directory["Mallory"])
	if err != nil {
		t.Fatal(err)
	}
	aliceKey2, err := alice2.Finish(resp2, bobID.Public)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(aliceKey2, bobKey2) {
		t.Fatal("UKS scenario did not produce a shared key")
	}
	t.Log("identity binding omitted: Alice<->Bob and Bob<->Mallory views accepted")
}
