# Threat model

## Assets

- X25519 and P-256 long-term private keys.
- ECDSA signing nonces and ephemeral ECDH private keys.
- Ephemeral private keys and resulting session keys.
- Peer identity and key ownership.
- Forward secrecy of past sessions.
- Protocol transcripts and negotiation state.
- Confidentiality and authenticity of application messages.

## Adversary capabilities

The scenarios in this repository consider these adversaries:

1. **Passive network attacker.** Observes public keys, ciphertexts and
   transcripts.
2. **Active MITM.** Replaces public keys, relays or modifies messages.
3. **Malicious peer.** Chooses its own public keys, including low-order,
   non-canonical and equivalent keys.
4. **Compromised long-term key.** Learns one party's static private or signing
   key, but not the peer's.
5. **RNG failure.** Causes repeated or predictable ephemeral keys.
6. **Protocol confusion.** Exploits missing identity, role, direction or
   transcript binding.
7. **Local implementation attacker.** Observes timing, branches, table or
   cache-line access patterns, or induces faults. These are modelled at the toy
   level in this repository.
8. **Weak secret, nonce, or key-management error.** Guesses a weak
   passphrase-derived key, reuses or biases an ECDSA nonce, learns nonce high
   bits, exploits a stale/revoked key, or crosses key-type boundaries.
9. **Invalid-point or invalid-curve attacker.** Sends malformed, non-canonical,
   off-curve, twist, or small-order points to an implementation that does not
   validate them.
10. **Future quantum attacker.** Breaks classical-only recorded traffic; the
    harvest-now scenario is simulated.

## Assumptions

- The underlying field and group arithmetic are correct.
- The attacker cannot solve the elliptic-curve discrete logarithm problem in
  the prime-order subgroup.
- `crypto/rand` is a secure CSPRNG unless a scenario explicitly models RNG
  failure.
- Test keys and seeds are public and deterministic. No test secret is sensitive.

## In scope

- X25519 mathematical properties and edge cases.
- P-256 parameters, SEC1 encoding, point validation, ECDH behavior, ECDSA
  nonce security, and invalid-curve models.
- Go standard-library and `x/crypto` implementation behavior for X25519,
  Ed25519, and P-256.
- Generic ECDH, static DH, signed ephemeral DH, toy channels, HPKE DHKEM and
  the MLKEM768-X25519 hybrid.
- Low-order, non-canonical, equivalent-key, invalid-point, invalid-curve,
  MITM, KCI, UKS, reflection, transcript-reuse and hybrid-combiner attacks.
- ECDSA nonce reuse, small-nonce bias, partial-nonce leakage and HNP recovery,
  signature malleability, and toy fault recovery.
- Weak-RNG, fork/snapshot reuse, weak-passphrase and key-rotation/revocation
  failures.
- Timing, branch, table-lookup and cache-line models, plus toy fault and
  safe-error attacks.
- Real `crypto/ecdh.P256` key-pool and Hamming-weight timing diagnostics, and
  deterministic `crypto/ecdsa` signing timing diagnostics.
- Key-type confusion, validation-error fingerprinting and
  harvest-now-decrypt-later simulations.

## Out of scope

- New cryptanalysis of Curve25519, P-256, or other 256-bit elliptic curves.
- Full side-channel or fault attacks against real CPUs or hardware tokens.
- Key recovery from the current P-256 timing diagnostics. The checked-in
  measurements are negative; a positive signal would require follow-up work.
- TLS/SSH/WireGuard/Signal protocol implementations beyond integration
  regressions.
- Compromise of the build toolchain or test environment.
- Real quantum cryptanalysis. X25519 is not post-quantum; the
  harvest-now-decrypt-later scenario is a simulation, and hybrids are discussed
  separately.
