package protocol

import (
	"crypto/ed25519"
	"errors"
	"io"
)

// Identity is an Ed25519 signing identity.
type Identity struct {
	Private ed25519.PrivateKey
	Public  ed25519.PublicKey
}

// NewIdentity generates an Ed25519 identity.
func NewIdentity(r io.Reader) (*Identity, error) {
	pub, priv, err := ed25519.GenerateKey(r)
	if err != nil {
		return nil, err
	}
	return &Identity{Private: priv, Public: pub}, nil
}

// IdentityFromSeed derives an Ed25519 identity from a seed.
func IdentityFromSeed(seed []byte) (*Identity, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, errors.New("protocol: invalid Ed25519 seed length")
	}
	priv := ed25519.NewKeyFromSeed(seed)
	return &Identity{Private: priv, Public: priv.Public().(ed25519.PublicKey)}, nil
}

// SignedInit is the initiator's first message.
type SignedInit struct {
	Ephemeral []byte
	Signature []byte
}

// SignedResp is the responder's message.
type SignedResp struct {
	Ephemeral []byte
	Signature []byte
}

// SignedECDH is a signed ephemeral X25519 handshake.
type SignedECDH struct {
	Identity       *Identity
	Ephemeral      *KeyPair
	Label          string
	SelfName       string
	PeerName       string
	BindIdentities bool
}

// NewSignedECDH creates a signed handshake participant.
func NewSignedECDH(id *Identity, selfName, peerName, label string, bindIdentities bool, r io.Reader) (*SignedECDH, error) {
	if id == nil {
		return nil, errors.New("protocol: nil identity")
	}
	eph, err := GenerateKeyPair(r)
	if err != nil {
		return nil, err
	}
	return &SignedECDH{
		Identity:       id,
		Ephemeral:      eph,
		Label:          label,
		SelfName:       selfName,
		PeerName:       peerName,
		BindIdentities: bindIdentities,
	}, nil
}

func (s *SignedECDH) initTranscript(initiatorName, responderName string, initEph []byte) []byte {
	if s.BindIdentities {
		return Transcript(s.Label, []byte(initiatorName), []byte(responderName), initEph)
	}
	return Transcript(s.Label, initEph)
}

func (s *SignedECDH) fullTranscript(initiatorName, responderName string, initEph, respEph []byte) []byte {
	if s.BindIdentities {
		return Transcript(s.Label, []byte(initiatorName), []byte(responderName), initEph, respEph)
	}
	return Transcript(s.Label, initEph, respEph)
}

// InitMessage creates the initiator's signed message.
func (s *SignedECDH) InitMessage() *SignedInit {
	transcript := s.initTranscript(s.SelfName, s.PeerName, s.Ephemeral.Public)
	sig := ed25519.Sign(s.Identity.Private, transcript)
	return &SignedInit{
		Ephemeral: append([]byte(nil), s.Ephemeral.Public...),
		Signature: sig,
	}
}

// Respond verifies the initiator's message, creates the responder's message,
// and derives the session key.
func (s *SignedECDH) Respond(init *SignedInit, initiatorID ed25519.PublicKey) (*SignedResp, []byte, error) {
	if init == nil || len(init.Ephemeral) != 32 {
		return nil, nil, errors.New("protocol: invalid init message")
	}
	if len(initiatorID) != ed25519.PublicKeySize {
		return nil, nil, errors.New("protocol: invalid initiator identity key length")
	}
	// In this method SelfName is the responder and PeerName is the initiator.
	initTranscript := s.initTranscript(s.PeerName, s.SelfName, init.Ephemeral)
	if !ed25519.Verify(initiatorID, initTranscript, init.Signature) {
		return nil, nil, errors.New("protocol: invalid initiator signature")
	}

	full := s.fullTranscript(s.PeerName, s.SelfName, init.Ephemeral, s.Ephemeral.Public)
	sig := ed25519.Sign(s.Identity.Private, full)
	shared, err := SharedSecret(s.Ephemeral.Private, init.Ephemeral)
	if err != nil {
		return nil, nil, err
	}
	key, err := DeriveKey(shared, full, "signed-ecdh-session", 32)
	if err != nil {
		return nil, nil, err
	}
	return &SignedResp{
		Ephemeral: append([]byte(nil), s.Ephemeral.Public...),
		Signature: sig,
	}, key, nil
}

// Finish verifies the responder's message and derives the session key.
func (s *SignedECDH) Finish(resp *SignedResp, responderID ed25519.PublicKey) ([]byte, error) {
	if resp == nil || len(resp.Ephemeral) != 32 {
		return nil, errors.New("protocol: invalid response message")
	}
	if len(responderID) != ed25519.PublicKeySize {
		return nil, errors.New("protocol: invalid responder identity key length")
	}
	full := s.fullTranscript(s.SelfName, s.PeerName, s.Ephemeral.Public, resp.Ephemeral)
	if !ed25519.Verify(responderID, full, resp.Signature) {
		return nil, errors.New("protocol: invalid responder signature")
	}
	shared, err := SharedSecret(s.Ephemeral.Private, resp.Ephemeral)
	if err != nil {
		return nil, err
	}
	return DeriveKey(shared, full, "signed-ecdh-session", 32)
}
