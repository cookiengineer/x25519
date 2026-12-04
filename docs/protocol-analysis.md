# Protocol analysis

X25519 is a *function*, not a protocol. It provides no authentication, no
identity binding, no transcript binding, no replay protection and no key
confirmation. Those properties must come from the surrounding protocol.

## Raw ephemeral ECDH

```text
Alice: a, A = X25519(a, 9)
Bob:   b, B = X25519(b, 9)
Both:  K = X25519(a, B) = X25519(b, A)
```

Properties:

- Provides a shared secret against a passive attacker.
- Provides **no authentication**. An active MITM runs two independent
  exchanges and knows both keys.
- The shared secret may be all-zero if either public key has low order.
- The raw x-coordinate is not a uniformly random key; a KDF is required and
  should include context.

Mitigation: sign the ephemeral keys and the identities, or use a pre-shared
authenticated key. Derive keys with HKDF and bind the full transcript.

## Static DH

Static DH uses long-term keys directly:

```text
K = X25519(a, B) = X25519(b, A)
```

If authentication is "knowledge of K", then compromise of Alice's long-term
private key `a` lets an attacker compute `K = X25519(a, B)` for Bob's public
key and impersonate Bob to Alice. This is key-compromise impersonation (KCI).

Static DH also has no forward secrecy: compromise of both static private keys
reveals past sessions.

Mitigation: ephemeral DH authenticated by signatures over the transcript, or a
KCI-resistant protocol.

## Signed ephemeral DH

A SIGMA-like construction:

1. Alice sends ephemeral `X` and a signature over `label || Alice || Bob || X`.
2. Bob sends ephemeral `Y` and a signature over
   `label || Alice || Bob || X || Y`.
3. Both compute `X25519(x, Y)` and derive a key from
   `HKDF(shared, transcript)`.

Bindings that matter:

- **Identities** in the signed transcript prevent UKS.
- **Both ephemeral keys** prevent unknown key share and key-substitution.
- **Protocol label** prevents cross-protocol reuse.
- **Transcript in KDF** prevents cross-session key collision.
- **Role/direction labels** prevent reflection.

If the signatures cover only the ephemeral keys, an attacker can give the two
parties different views of the peer identity while both accept the same key.
This is the UKS scenario in `X25519-PROTO-003`.

## Low-order points in key exchange

Two cases:

1. **Malicious server → client.** The server sends a low-order point. A flawed
   client computes zero and derives a known key. The attacker can impersonate
   the server or decrypt traffic.
2. **Malicious client → server.** The client sends a low-order point. A flawed
   server computes zero; the client knows the server's session key.

Go's `crypto/ecdh` and `crypto/hpke` reject the all-zero output.
`golang.org/x/crypto/nacl/box` does not validate the recipient key; a box
sealed to a low-order key can be opened by anyone.

Mitigation: reject zero output, validate peer keys, and use an authenticated
protocol.

## Equivalent public keys and identity

Because adding a low-order point does not change the shared secret, a protocol
that treats a public-key byte string as an identity can be confused. Example:
Alice uses `B' = B + T` as "Mallory's key"; Bob uses `B` as his own key. Both
derive the same DH value. If identities are not bound into the KDF and
signatures, Alice and Bob can disagree about who the peer is.

Mitigation: bind canonical public keys and identities in the transcript.

## Non-canonical encodings

RFC 7748 requires accepting non-canonical values. A protocol that uses exact
bytes for blocklists, pinning or identity must canonicalize first. Otherwise a
low-order point can be encoded as `p`, `p+1`, or with the high bit set and
bypass the check.

## Ephemeral key reuse and RNG failure

If the ephemeral private key repeats, the public key repeats and the session
key repeats for the same peer. Forward secrecy is lost. A deterministic RNG,
VM snapshot, fork, or embedded entropy failure can cause this.

Mitigation: fresh CSPRNG output per session; test RNG failure modes; use
protocols that contribute fresh nonces from both sides.

## Missing transcript binding

If the KDF uses only the DH shared secret, then the same static keys produce
the same key in every session. An attacker can replay old ciphertexts or use a
key from one context in another. HKDF with a transcript hash, nonces,
identities and protocol labels prevents this.

## Reflection and direction separation

If both directions use the same key and the same nonce sequence, a ciphertext
can be reflected back to its sender and accepted as an incoming message.
Derive direction-specific keys, e.g. `HKDF(master, "client-to-server")` and
`HKDF(master, "server-to-client")`, and include role labels in authenticated
data.

## Hybrid KEMs

A hybrid combiner must include both the classical and post-quantum secrets, the
ciphertexts/public keys, and a domain-separation label. A combiner that returns
only the X25519 secret collapses the hybrid to X25519. An XOR combiner is also
too fragile.

Go's `crypto/hpke` provides `MLKEM768-X25519` (X-Wing). Its low-order X25519
component is rejected by the underlying `crypto/ecdh` call.

## Randomness failures

A weak ephemeral RNG can collapse X25519 security completely. If the private
key comes from a 12-bit seed space, an attacker brute-forces 4,096 candidates;
a 16-bit space is only 65,536 candidates. Forked processes, VM snapshots and
cloned containers can also repeat the same ephemeral key. Both cases break
forward secrecy and can expose recorded traffic. See `X25519-RNG-001` and
`X25519-RNG-002`.

## Key-share replay and key confirmation

If a protocol accepts replayed key shares or omits fresh nonces, the same
session key can be reused. If the handshake returns success without key
confirmation, two parties can derive different keys and only discover the
mismatch when application traffic fails. See `X25519-PROTO-017` and
`X25519-PROTO-018`.

## Downgrade

A protocol that allows a classical-only fallback can be forced from
MLKEM768-X25519 to X25519. A raw-shared-secret mode is worse: it removes
transcript and domain separation entirely. See `X25519-PROTO-015` and
`X25519-PROTO-019`.

## Faults

A faulted zero-check can re-enable low-order-point attacks. A faulted clamp can
expose small-subgroup residues, and scalar faults can leak scalar bits through
safe-error or correct/faulty output pairs. Real fault attacks require physical
access or a compromised execution environment; the repository models the
information flow. See `X25519-FAULT-001` through `X25519-FAULT-004`.

## Key management and type confusion

A registry that records revocation but keeps accepting historical keys defeats
rotation. A 32-byte Ed25519 public key is silently valid as an X25519 public
key unless the protocol binds the key type. Different validation policies also
make implementations fingerprintable. See `X25519-PROTO-020`,
`X25519-IMPL-017` and `X25519-IMPL-018`.

## Harvest now, decrypt later

Recorded classical-only X25519 traffic can be decrypted by a future quantum
attacker. Hybrid KEMs such as MLKEM768-X25519 are the mitigation. The
`X25519-PROTO-021` scenario simulates the future break; it is not a present-day
cryptanalytic result.

## P-256 protocol notes

P-256 ECDH has the same unauthenticated-MITM problem as X25519 when used
without signatures or a pre-shared key. Useful differences:

- P-256 uses full SEC1 points and cofactor 1; implementations must still
  validate infinity, coordinate range, the curve equation, and unsupported
  encodings.
- P-256 ECDSA is a signature scheme, not a DH function. Nonce reuse or severe
  nonce bias recovers the private key.
- ECDSA signatures are malleable: `(r, s)` and `(r, n-s)` both verify. A
  protocol that uses signature bytes as a unique identity or replay token must
  enforce a canonical form and bind the full transcript.
- Go's `crypto/ecdsa` uses randomized/hedged nonces; the runnable nonce attacks
  here target the toy `p256` signer or an RNG failure.

## Standard Go stacks

| Stack | X25519 usage | Low-order handling |
|---|---|---|
| `crypto/ecdh` | primitive | rejects all-zero output |
| `crypto/hpke` DHKEM | X25519 KEM | rejects low-order via ECDH |
| `crypto/hpke` hybrid | MLKEM768-X25519 | rejects low-order X25519 component |
| `crypto/tls` | TLS 1.3 key share | uses `crypto/ecdh`; transcript-bound |
| `x/crypto/ssh` | `curve25519-sha256` | uses `curve25519.X25519`; rejects low-order |
| `x/crypto/curve25519` | X25519 wrapper | `X25519` rejects; `ScalarMult` zeroes |
| `x/crypto/nacl/box` | X25519 + XSalsa20 | **does not validate low-order keys** |

The `nacl/box` behavior is an API footgun rather than a break of X25519. The
caller must reject low-order recipient keys or use a safer API.
