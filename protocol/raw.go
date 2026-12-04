package protocol

import "io"

// RawECDH is an unauthenticated ephemeral X25519 key exchange.
type RawECDH struct {
	KeyPair *KeyPair
}

// NewRawECDH creates a fresh unauthenticated ECDH session.
func NewRawECDH(r io.Reader) (*RawECDH, error) {
	kp, err := GenerateKeyPair(r)
	if err != nil {
		return nil, err
	}
	return &RawECDH{KeyPair: kp}, nil
}

// RawECDHFromPrivate creates a session from a fixed private key.
func RawECDHFromPrivate(priv []byte) (*RawECDH, error) {
	kp, err := KeyPairFromPrivate(priv)
	if err != nil {
		return nil, err
	}
	return &RawECDH{KeyPair: kp}, nil
}

// PublicKey returns the session's public key.
func (r *RawECDH) PublicKey() []byte { return append([]byte(nil), r.KeyPair.Public...) }

// Shared computes the raw X25519 shared secret with peerPublic.
func (r *RawECDH) Shared(peerPublic []byte) ([]byte, error) {
	return SharedSecret(r.KeyPair.Private, peerPublic)
}

// SessionKey derives a key from the shared secret and transcript. If
// transcript is empty, the same static key pair produces the same session key
// across sessions.
func (r *RawECDH) SessionKey(peerPublic, transcript []byte) ([]byte, error) {
	shared, err := r.Shared(peerPublic)
	if err != nil {
		return nil, err
	}
	return DeriveKey(shared, transcript, "raw-ecdh-session", 32)
}
