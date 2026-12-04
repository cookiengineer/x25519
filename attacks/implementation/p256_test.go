package ximpl_test

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"math/big"
	"testing"
	"time"

	"github.com/cookiengineer/x25519/p256"
	"github.com/cookiengineer/x25519/testutil"
)

// TestP256_IMPL_001_ECDHValidation demonstrates P256-IMPL-001.
func TestP256_IMPL_001_ECDHValidation(t *testing.T) {
	c := ecdh.P256()
	priv, err := c.GenerateKey(testutil.Reader(3001))
	if err != nil {
		t.Fatal(err)
	}
	peer, err := c.GenerateKey(testutil.Reader(3002))
	if err != nil {
		t.Fatal(err)
	}
	peerPub := peer.PublicKey()
	shared, err := priv.ECDH(peerPub)
	if err != nil {
		t.Fatalf("valid P-256 ECDH failed: %v", err)
	}
	peerShared, err := peer.ECDH(priv.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if string(shared) != string(peerShared) {
		t.Fatal("P-256 ECDH shared secrets do not agree")
	}

	base := p256.BasePoint()
	valid, err := p256.EncodeUncompressed(base)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.NewPublicKey(valid); err != nil {
		t.Fatalf("crypto/ecdh rejected a valid P-256 point: %v", err)
	}

	rejects := func(name string, encoded []byte) {
		t.Helper()
		pub, err := c.NewPublicKey(encoded)
		if err == nil {
			if _, err = priv.ECDH(pub); err == nil {
				t.Errorf("%s: crypto/ecdh accepted an invalid P-256 point", name)
			}
		}
	}

	rejects("infinity", []byte{0x00})
	rejects("wrong length", valid[:len(valid)-1])

	compressed, err := p256.EncodeCompressed(base)
	if err != nil {
		t.Fatal(err)
	}
	rejects("compressed encoding", compressed)

	badX := append([]byte(nil), valid...)
	copy(badX[1:33], p256.FieldPrime().FillBytes(make([]byte, 32)))
	rejects("x = p", badX)

	badY := append([]byte(nil), valid...)
	badY[len(badY)-1] ^= 1
	rejects("off-curve y", badY)
}

// TestP256_IMPL_002_ECDSA demonstrates P256-IMPL-002.
func TestP256_IMPL_002_ECDSA(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), testutil.Reader(3003))
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256([]byte("P-256 audit message"))
	sig, err := ecdsa.SignASN1(rand.Reader, priv, hash[:])
	if err != nil {
		t.Fatal(err)
	}
	if !ecdsa.VerifyASN1(&priv.PublicKey, hash[:], sig) {
		t.Fatal("valid P-256 ECDSA signature did not verify")
	}
	hash[0] ^= 1
	if ecdsa.VerifyASN1(&priv.PublicKey, hash[:], sig) {
		t.Fatal("P-256 ECDSA accepted a signature for a modified message")
	}
}

// TestP256_IMPL_003_TLS13 demonstrates P256-IMPL-003.
func TestP256_IMPL_003_TLS13(t *testing.T) {
	cert := selfSignedCertificate(t)
	cfg := &tls.Config{
		Certificates:     []tls.Certificate{cert},
		CurvePreferences: []tls.CurveID{tls.CurveP256},
		MinVersion:       tls.VersionTLS13,
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	serverErr := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer conn.Close()
		serverErr <- conn.(*tls.Conn).Handshake()
	}()

	client, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		InsecureSkipVerify: true,
		CurvePreferences:   []tls.CurveID{tls.CurveP256},
		MinVersion:         tls.VersionTLS13,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	state := client.ConnectionState()
	if state.Version != tls.VersionTLS13 {
		t.Fatalf("negotiated TLS version %x, want TLS 1.3", state.Version)
	}
	if state.CurveID != tls.CurveP256 {
		t.Fatalf("negotiated curve %v, want P-256", state.CurveID)
	}
	select {
	case err := <-serverErr:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server handshake timed out")
	}
}

// TestP256_IMPL_004_ScalarBounds demonstrates P256-IMPL-004.
func TestP256_IMPL_004_ScalarBounds(t *testing.T) {
	c := ecdh.P256()
	if _, err := c.NewPrivateKey(make([]byte, 32)); err == nil {
		t.Fatal("crypto/ecdh accepted the zero P-256 private key")
	}
	if _, err := c.NewPrivateKey(p256.Order().FillBytes(make([]byte, 32))); err == nil {
		t.Fatal("crypto/ecdh accepted a private key equal to the group order")
	}
	nMinusOne := new(big.Int).Sub(p256.Order(), big.NewInt(1))
	if _, err := c.NewPrivateKey(nMinusOne.FillBytes(make([]byte, 32))); err != nil {
		t.Fatalf("crypto/ecdh rejected the valid scalar n-1: %v", err)
	}
	if _, err := c.NewPrivateKey(testutil.Bytes(7, 32)); err != nil {
		t.Fatalf("crypto/ecdh rejected a valid private key: %v", err)
	}
}
