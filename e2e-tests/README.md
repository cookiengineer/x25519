# End-to-end tests

This directory contains narrative reproductions of the audit scenarios. They
use the same public `curve`, `lab`, `protocol` and `timing` packages as the rest
of the repository.

```bash
go test -v ./e2e-tests/...
# or run the full suite plus the verbose scenarios
./e2e-tests/run.sh
# or
make e2e
```

Timing scenarios:

```bash
make timing-fast    # fast attack scenarios, no crypto/ecdh measurement
make timing         # all scenarios, including crypto/ecdh measurement
make timing-ecdh    # only the crypto/ecdh dudect-style diagnostic
# fail locally if the Welch t-statistic exceeds 10
make timing-strict
```

## Scenarios

### Protocol and implementation

- `TestE2E_UnauthenticatedECDH_MITM` — raw X25519 has no authentication.
- `TestE2E_SignedECDH` — signed handshake works; missing identity binding
  produces an unknown key share.
- `TestE2E_PROTO_002_KCI` — static-DH key-compromise impersonation.
- `TestE2E_PROTO_004_EquivalentKeySubstitution` — equivalent key substitution.
- `TestE2E_PROTO_005_LowOrderZeroSecret` — low-order server key gives a known
  zero secret.
- `TestE2E_PROTO_009_Reflection` — reflection with missing direction labels.
- `TestE2E_PROTO_015_HybridDowngrade` — stripping the PQ component.
- `TestE2E_PROTO_016_CrossProtocolKeyReuse` — Ed25519/X25519 linkage and
  sign-bit alias.
- `TestE2E_PROTO_017_KeyShareReplay` — replayed key shares reuse a session key.
- `TestE2E_PROTO_018_MissingKeyConfirmation` — mismatched keys are not detected
  until traffic fails.
- `TestE2E_PROTO_019_RawSharedSecretDowngrade` — raw X25519 output removes
  transcript separation.
- `TestE2E_IMPL_002_NonCanonicalBlocklistBypass` — canonical low-order blocklist
  bypass.
- `TestE2E_IMPL_015_GenericInvalidCurve` — invalid-curve fallback.
- `TestE2E_IMPL_016_WeakPassphrase` — offline dictionary attack.
- `TestE2E_BoxLowOrder` — `nacl/box` to a low-order recipient key is decryptable
  by anyone.
- `TestE2E_HPKEHybrid` — DHKEM(X25519) and MLKEM768-X25519 round trips and
  low-order rejection.

### Randomness

- `TestE2E_RNG_001_WeakEphemeralRNG` — 12-bit ephemeral seed recovered, session
  key derived.
- `TestE2E_RNG_002_ForkSnapshotReuse` — fork/snapshot RNG reuse repeats keys.

### Faults

- `TestE2E_FAULT_001_ZeroCheckBypass` — faulted zero-check accepts a low-order
  key.
- `TestE2E_FAULT_002_ScalarFaultRecovery` — toy differential fault recovery.

### Timing

- `TestE2E_TIMING_001_LeakyLadderBitRecovery` — per-step secret-bit recovery.
- `TestE2E_TIMING_002_HammingWeightLeak` — total-time Hamming-weight leak.
- `TestE2E_TIMING_003_WindowTableLookup` — secret-indexed table leak.
- `TestE2E_TIMING_004_ChosenInputRecovery` — noisy chosen-input key recovery.
- `TestE2E_TIMING_005_ConstantTimeControl` — fixed-work negative control.
- `TestE2E_TIMING_006_CryptoECDHDudect` — opt-in `crypto/ecdh` diagnostic.
- `TestE2E_TIMING_007_HarnessValidation` — A/A and A/B harness validation.

### Limits

- `TestE2E_LIMIT_001_PrimitiveBreakInfeasible` — no feasible classical break.
- `TestE2E_LIMIT_002_XOnlyInvalidCurve` — x-only inputs are curve or twist.
- `TestE2E_LIMIT_003_LowOrderLeakBound` — x-only low-order leak is bounded.
