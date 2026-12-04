# x25519 audit

A reproducible audit harness for X25519, its Go implementations, and key-exchange
protocols built on top of it.

This repository is **both**:

- a reference collection of X25519 attack and misuse scenarios, each with a
  runnable Go test, and
- a small reusable Go library (`curve`, `lab`, `protocol`, `timing`) that other
  people can import to re-run, extend, or re-implement the same experiments.

It is **not** a claim that X25519 is broken. There is no known practical
key-recovery attack against correctly implemented and correctly used X25519.
The interesting failures are in implementation APIs, key validation, and
protocol composition.

## Quick start

```bash
make audit       # regenerate docs, go vet, run all tests
make test        # go test ./...
make e2e         # verbose end-to-end scenarios
make fuzz        # 30s differential fuzz run
make timing-fast # deterministic timing attack models
make timing      # all timing scenarios, including crypto/ecdh
make timing-strict # local timing threshold enforcement
```

The full test suite is offline and reproducible. Fixed vectors are vendored
under `testdata/`; randomized tests use deterministic readers or assert
properties rather than specific values.

## What is audited

### 1. Mathematical correctness

The reference code in `curve/` verifies:

- \(p = 2^{255}-19\) is prime.
- Curve25519 has order \(8L\), with
  \(L = 2^{252} + 27742317777372353535851937790883648493\).
- The twist has order \(4L'\), with
  \(L' = 2^{253} - 55484635554744707071703875581767296995\).
- The base point has order \(L\).
- Clamping leaves 251 bits of scalar entropy:
  \(k = 2^{254} + 8t\), \(t < 2^{251}\).
- Low-order points have order 2, 4 or 8 on the curve and divide 4 on the twist.
- RFC 7748, Wycheproof, Ed25519 conversion, and ladder differential tests pass.

### 2. Implementation misuse

The audit tests real Go packages:

- `crypto/ecdh`: rejects low-order output, accepts twist and non-canonical
  inputs (as RFC 7748 requires).
- `crypto/hpke`: rejects low-order X25519 keys in DHKEM and in the
  MLKEM768-X25519 hybrid.
- `golang.org/x/crypto/curve25519`: `X25519` rejects low-order points, while the
  deprecated `ScalarMult` silently writes zero.
- `golang.org/x/crypto/nacl/box`: does not validate low-order recipient keys.
  A box sealed to a low-order key can be opened by anyone.
- `crypto/tls`: X25519 TLS 1.3 integration regression test.

### 3. Protocol composition

The `protocol/` package contains small complete constructions used to
demonstrate:

- MITM against unauthenticated ECDH,
- key-compromise impersonation against static DH,
- unknown key share when identities are not bound,
- unknown key share via equivalent public keys,
- low-order server/client key attacks,
- ephemeral key reuse,
- missing transcript binding,
- reflection when direction keys are not separated,
- flawed hybrid combiners,
- Ed25519/X25519 key reuse and sign-bit aliasing.

### 4. Timing analysis

The `timing/` package provides a reusable two-class timing harness with Welch
t, two-sided p-values, Cohen's d, Mann-Whitney U, bootstrap confidence
intervals, outlier trimming, batching and warm-up. The end-to-end scenarios
cover:

- per-step variable-time ladder bit recovery,
- total-time Hamming-weight leakage and key-space reduction,
- secret-indexed window table lookup leakage,
- noisy chosen-input scalar recovery,
- a constant-time negative control,
- a dudect-style diagnostic against `crypto/ecdh`,
- A/A and A/B validation of the harness itself.

The deterministic scenarios run normally. The real `crypto/ecdh` measurement is
opt-in via `X25519_TIMING=1`. See
[`docs/timing-analysis.md`](docs/timing-analysis.md).

## Key findings

| Finding | Impact | Status |
|---|---|---|
| X25519 primitive | No known practical break; ~2^126 rho security | Not vulnerable |
| Low-order points + no zero check | Known shared secret, impersonation/decryption | Demonstrated |
| Canonical blocklist only | Bypassed by non-canonical/high-bit encodings | Demonstrated |
| `nacl/box` low-order recipient | Anyone can decrypt | Demonstrated |
| Equivalent public keys \(P+T\) | Same DH secret under different key bytes; UKS risk | Demonstrated |
| Static DH authentication | Key-compromise impersonation | Demonstrated |
| Missing identity binding | Unknown key share | Demonstrated |
| Missing transcript binding | Cross-session key reuse/replay | Demonstrated |
| Flawed hybrid combiner | Hybrid collapses to X25519 | Demonstrated |
| Timing leaks | Toy ladder/table/weight attacks recover keys; `crypto/ecdh` diagnostic | Demonstrated/diagnostic |
| Go `crypto/ecdh`/`crypto/hpke` | Low-order keys rejected | Mitigated |

See [`docs/attack-matrix.md`](docs/attack-matrix.md) for the generated matrix and
[`docs/attack-catalog.md`](docs/attack-catalog.md) for full descriptions.

Reproduce the headline findings:

```bash
go test -v ./attacks/implementation -run 'BoxLowOrder|BlocklistBypass|HPKE'
go test -v ./attacks/protocol -run 'MITM|KCI|UKS|LowOrder|Transcript|Reflection'
go test -v ./attacks/lab -run 'Unclamped|InvalidCurve|Fault|BranchTrace'
go test -v ./e2e-tests/...
```

## Repository layout

```text
curve/                 reference arithmetic, ladder, low-order points, conversions
lab/                   deliberately unsafe/reduced-scale attack demos
protocol/              toy key exchanges, signed handshake, channels, HPKE wrappers
timing/                reusable timing measurement and statistics harness
testutil/              deterministic test helpers
attacks/math/          primitive and mathematical tests
attacks/implementation/ real Go-library tests
attacks/protocol/      protocol-level attack tests
attacks/lab/           toy small-subgroup, invalid-curve, fault, timing tests
attacks/catalog/       documentation/test coverage checker
e2e-tests/             end-to-end reproductions and opt-in timing harness
cmd/cataloggen/        Markdown generator for the attack catalog
docs/                  threat model, math, protocol analysis, references
testdata/              vendored RFC/Wycheproof vectors
```

## Importing the library

```go
import (
    "github.com/cookiengineer/x25519/curve"
    "github.com/cookiengineer/x25519/protocol"
    "github.com/cookiengineer/x25519/timing"
)
```

`curve` and `lab` are deliberately **not** constant time and must never protect
production secrets. Use `crypto/ecdh` and `crypto/hpke` for production code.

## Adding a new attack scenario

1. Add an entry to `docs/attack-catalog.json`.
2. Add a test whose doc comment contains the ID:

   ```go
   // TestX25519_PROTO_099_Example demonstrates X25519-PROTO-099.
   func TestX25519_PROTO_099_Example(t *testing.T) { ... }
   ```

3. Run `make docs` and `make audit`.

`attacks/catalog/catalog_test.go` parses the catalog and the test files with
`go/parser` and fails if documentation and tests drift apart.

## Safety and scope

All attack code runs locally against deliberately flawed toy constructions or
against public test vectors. Nothing in this repository is a weaponized exploit.
The goal is to make the failure modes easy to reproduce and hard to
misinterpret.

Timing scenarios are models or local diagnostics. Unit tests cannot prove
constant-time behavior; see `docs/timing-analysis.md` for the limitations and
the recommended external tooling.

Unit tests cannot prove constant-time behavior. The timing harness is a
diagnostic; real side-channel assurance requires code review and specialized
tools such as dudect or ctgrind.

## License

MIT. See `LICENSE`.
