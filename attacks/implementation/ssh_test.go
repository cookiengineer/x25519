package ximpl_test

import (
	"crypto/ed25519"
	"net"
	"testing"
	"time"

	"github.com/cookiengineer/x25519/testutil"
	"golang.org/x/crypto/ssh"
)

// TestX25519_IMPL_008_SSH demonstrates X25519-IMPL-008 with a local SSH
// handshake restricted to curve25519-sha256.
func TestX25519_IMPL_008_SSH(t *testing.T) {
	_, hostKey, err := ed25519.GenerateKey(testutil.Reader(2003))
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(hostKey)
	if err != nil {
		t.Fatal(err)
	}
	serverConfig := &ssh.ServerConfig{NoClientAuth: true}
	serverConfig.AddHostKey(signer)
	serverConfig.Config.KeyExchanges = []string{ssh.KeyExchangeCurve25519}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	serverErr := make(chan error, 1)
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer raw.Close()
		_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
		conn, chans, reqs, err := ssh.NewServerConn(raw, serverConfig)
		if err != nil {
			serverErr <- err
			return
		}
		go ssh.DiscardRequests(reqs)
		go func() {
			for ch := range chans {
				_ = ch.Reject(ssh.Prohibited, "no channels")
			}
		}()
		_ = conn.Close()
		serverErr <- nil
	}()

	raw, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(5 * time.Second))

	clientConfig := &ssh.ClientConfig{
		User:            "audit",
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Config: ssh.Config{
			KeyExchanges: []string{ssh.KeyExchangeCurve25519},
		},
	}
	client, chans, reqs, err := ssh.NewClientConn(raw, "pipe", clientConfig)
	if err != nil {
		t.Fatal(err)
	}
	go ssh.DiscardRequests(reqs)
	go func() {
		for ch := range chans {
			_ = ch.Reject(ssh.Prohibited, "no channels")
		}
	}()
	_ = client.Close()

	select {
	case err := <-serverErr:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("SSH handshake timed out")
	}
}
