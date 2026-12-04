// Package protocol contains small, complete key-exchange and channel
// constructions used to demonstrate protocol-level attacks on X25519.
//
// These constructions are intentionally simple and are not production
// protocols. They exist so that attack scenarios can be reproduced end to end.
package protocol

import (
	"crypto/ecdh"
	"io"
)

// KeyPair is an X25519 key pair.
type KeyPair struct {
	Private []byte
	Public  []byte
}

// GenerateKeyPair generates an X25519 key pair using r.
func GenerateKeyPair(r io.Reader) (*KeyPair, error) {
	priv, err := ecdh.X25519().GenerateKey(r)
	if err != nil {
		return nil, err
	}
	return &KeyPair{
		Private: priv.Bytes(),
		Public:  priv.PublicKey().Bytes(),
	}, nil
}

// KeyPairFromPrivate derives the public key for a raw X25519 private key.
func KeyPairFromPrivate(priv []byte) (*KeyPair, error) {
	p, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	return &KeyPair{
		Private: append([]byte(nil), priv...),
		Public:  p.PublicKey().Bytes(),
	}, nil
}

// PublicFromPrivate returns the X25519 public key for priv.
func PublicFromPrivate(priv []byte) ([]byte, error) {
	kp, err := KeyPairFromPrivate(priv)
	if err != nil {
		return nil, err
	}
	return kp.Public, nil
}

// SharedSecret computes X25519(localPrivate, remotePublic).
func SharedSecret(localPrivate, remotePublic []byte) ([]byte, error) {
	priv, err := ecdh.X25519().NewPrivateKey(localPrivate)
	if err != nil {
		return nil, err
	}
	pub, err := ecdh.X25519().NewPublicKey(remotePublic)
	if err != nil {
		return nil, err
	}
	secret, err := priv.ECDH(pub)
	if err != nil {
		return nil, err
	}
	return secret, nil
}

// BasePublicKey returns the encoded base point u=9.
func BasePublicKey() []byte {
	b := make([]byte, 32)
	b[0] = 9
	return b
}
