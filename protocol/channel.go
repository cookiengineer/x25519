package protocol

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
)

// Channel is a toy AEAD channel with a deterministic sequence-number nonce.
type Channel struct {
	aead cipher.AEAD
	seq  uint64
}

// NewChannel creates a channel from a 32-byte key.
func NewChannel(key []byte) (*Channel, error) {
	if len(key) != 32 {
		return nil, errors.New("protocol: channel key must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Channel{aead: aead}, nil
}

func (c *Channel) nonce() []byte {
	nonce := make([]byte, 12)
	binary.BigEndian.PutUint64(nonce[4:], c.seq)
	return nonce
}

// Seal encrypts msg with the next sequence number.
func (c *Channel) Seal(msg []byte) ([]byte, error) {
	ct := c.aead.Seal(nil, c.nonce(), msg, nil)
	c.seq++
	return ct, nil
}

// Open decrypts ct with the next expected sequence number.
func (c *Channel) Open(ct []byte) ([]byte, error) {
	pt, err := c.aead.Open(nil, c.nonce(), ct, nil)
	if err != nil {
		return nil, err
	}
	c.seq++
	return pt, nil
}

// Duplex is a pair of direction-specific channels.
type Duplex struct {
	Send *Channel
	Recv *Channel
}

// NewDuplex creates one endpoint of a duplex channel with direction-specific
// keys. The two peers must call it with mirrored roles, for example
// NewDuplex(master, "client", "server") and
// NewDuplex(master, "server", "client"). The send key of one endpoint is then
// the receive key of the other.
func NewDuplex(master []byte, selfRole, peerRole string) (*Duplex, error) {
	if selfRole == "" || peerRole == "" {
		return nil, errors.New("protocol: duplex roles must not be empty")
	}
	if selfRole == peerRole {
		return nil, errors.New("protocol: duplex roles must be distinct")
	}
	sendKey, err := DeriveKey(master, nil, "channel-"+selfRole+"-to-"+peerRole, 32)
	if err != nil {
		return nil, err
	}
	recvKey, err := DeriveKey(master, nil, "channel-"+peerRole+"-to-"+selfRole, 32)
	if err != nil {
		return nil, err
	}
	send, err := NewChannel(sendKey)
	if err != nil {
		return nil, err
	}
	recv, err := NewChannel(recvKey)
	if err != nil {
		return nil, err
	}
	return &Duplex{Send: send, Recv: recv}, nil
}

// NewReflectableDuplex uses the same key in both directions. This is a
// protocol flaw: reflecting a ciphertext back to its sender decrypts.
func NewReflectableDuplex(master []byte) (*Duplex, error) {
	key, err := DeriveKey(master, nil, "reflectable-channel", 32)
	if err != nil {
		return nil, err
	}
	send, err := NewChannel(key)
	if err != nil {
		return nil, err
	}
	recv, err := NewChannel(key)
	if err != nil {
		return nil, err
	}
	return &Duplex{Send: send, Recv: recv}, nil
}
