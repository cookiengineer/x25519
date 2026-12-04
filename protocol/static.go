package protocol

import (
	"io"
)

// StaticIdentity is a long-term X25519 identity key.
type StaticIdentity struct {
	KeyPair *KeyPair
}

// NewStaticIdentity generates a static identity.
func NewStaticIdentity(r io.Reader) (*StaticIdentity, error) {
	kp, err := GenerateKeyPair(r)
	if err != nil {
		return nil, err
	}
	return &StaticIdentity{KeyPair: kp}, nil
}

// StaticIdentityFromPrivate creates a static identity from a private key.
func StaticIdentityFromPrivate(priv []byte) (*StaticIdentity, error) {
	kp, err := KeyPairFromPrivate(priv)
	if err != nil {
		return nil, err
	}
	return &StaticIdentity{KeyPair: kp}, nil
}

// PublicKey returns the static public key.
func (s *StaticIdentity) PublicKey() []byte { return append([]byte(nil), s.KeyPair.Public...) }

// StaticDHKeyAndTag computes K = X25519(selfPrivate, peerPublic) and an
// authentication tag over the label.
//
// Static DH authentication is symmetric: anyone who knows selfPrivate can
// compute K and the tag for any peerPublic. This is the basis of the
// key-compromise-impersonation scenario.
func StaticDHKeyAndTag(selfPrivate, peerPublic []byte, label string) (key, tag []byte, err error) {
	key, err = SharedSecret(selfPrivate, peerPublic)
	if err != nil {
		return nil, nil, err
	}
	tag = HMACSHA256(key, []byte(label))
	return key, tag, nil
}

// Compute performs static DH and returns the key and tag.
func (s *StaticIdentity) Compute(peerPublic []byte, label string) (key, tag []byte, err error) {
	return StaticDHKeyAndTag(s.KeyPair.Private, peerPublic, label)
}

// VerifyStaticTag checks a static-DH authentication tag.
func VerifyStaticTag(key, tag []byte, label string) bool {
	expected := HMACSHA256(key, []byte(label))
	if len(tag) != len(expected) {
		return false
	}
	var diff byte
	for i := range tag {
		diff |= tag[i] ^ expected[i]
	}
	return diff == 0
}
