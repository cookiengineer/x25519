package e2e_test

import (
	"github.com/cookiengineer/x25519/protocol"
	"github.com/cookiengineer/x25519/testutil"
	"testing"
)

// TestE2E_PROTO_020_KeyRotationFailure demonstrates X25519-PROTO-020.
func TestE2E_PROTO_020_KeyRotationFailure(t *testing.T) {
	registry := protocol.NewKeyRegistry()
	oldKey := testutil.Bytes(8101, 32)
	newKey := testutil.Bytes(8102, 32)
	registry.Add("alice", oldKey)
	registry.Add("alice", newKey)
	registry.Revoke("alice")

	if !registry.IsRevoked("alice") {
		t.Fatal("identity was not marked revoked")
	}
	if !registry.Accepts("alice", newKey) {
		t.Fatal("current key was unexpectedly rejected")
	}
	if !registry.Accepts("alice", oldKey) {
		t.Fatal("old key was rejected; rotation bug not reproduced")
	}
	t.Log("revocation was recorded but the registry still accepted the old key")
}
