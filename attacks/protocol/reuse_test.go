package xproto_test

import (
	"bytes"
	"testing"

	"github.com/cookiengineer/x25519/protocol"
	"github.com/cookiengineer/x25519/testutil"
)

// TestX25519_PROTO_007_EphemeralReuse demonstrates X25519-PROTO-007.
func TestX25519_PROTO_007_EphemeralReuse(t *testing.T) {
	priv := testutil.Bytes(90, 32)
	alice1, err := protocol.RawECDHFromPrivate(priv)
	if err != nil {
		t.Fatal(err)
	}
	alice2, err := protocol.RawECDHFromPrivate(priv)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(alice1.PublicKey(), alice2.PublicKey()) {
		t.Fatal("same private key produced different public keys")
	}

	bob, err := protocol.NewRawECDH(testutil.Reader(91))
	if err != nil {
		t.Fatal(err)
	}
	key1, err := alice1.SessionKey(bob.PublicKey(), nil)
	if err != nil {
		t.Fatal(err)
	}
	key2, err := alice2.SessionKey(bob.PublicKey(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(key1, key2) {
		t.Fatal("reused ephemeral key did not produce the same session key")
	}
}

// TestX25519_PROTO_008_TranscriptBinding demonstrates X25519-PROTO-008.
func TestX25519_PROTO_008_TranscriptBinding(t *testing.T) {
	alice, err := protocol.RawECDHFromPrivate(testutil.Bytes(92, 32))
	if err != nil {
		t.Fatal(err)
	}
	bob, err := protocol.RawECDHFromPrivate(testutil.Bytes(93, 32))
	if err != nil {
		t.Fatal(err)
	}

	noTranscript1, err := alice.SessionKey(bob.PublicKey(), nil)
	if err != nil {
		t.Fatal(err)
	}
	noTranscript2, err := alice.SessionKey(bob.PublicKey(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(noTranscript1, noTranscript2) {
		t.Fatal("session key without transcript is not deterministic")
	}

	t1 := protocol.Transcript("session", []byte("nonce-1"), alice.PublicKey(), bob.PublicKey())
	t2 := protocol.Transcript("session", []byte("nonce-2"), alice.PublicKey(), bob.PublicKey())
	bound1, err := alice.SessionKey(bob.PublicKey(), t1)
	if err != nil {
		t.Fatal(err)
	}
	bound2, err := alice.SessionKey(bob.PublicKey(), t2)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(bound1, bound2) {
		t.Fatal("transcript binding did not separate sessions")
	}
	if bytes.Equal(noTranscript1, bound1) {
		t.Fatal("transcript binding did not change the derived key")
	}
}
