# References

## Standards and specifications

- A. Langley, M. Hamburg, S. Turner. *Elliptic Curves for Security*.
  RFC 7748, 2016. https://www.rfc-editor.org/rfc/rfc7748.txt
- E. Rescorla. *The Transport Layer Security (TLS) Protocol Version 1.3*.
  RFC 8446, 2018. https://www.rfc-editor.org/rfc/rfc8446.txt
- RFC 8731. *Secure Shell (SSH) Key Exchange Method Using Curve25519 and
  Curve448*. https://www.rfc-editor.org/rfc/rfc8731.txt
- R. Barnes, B. Bhargavan, B. Lipp, C. Wood. *Hybrid Public Key Encryption*.
  RFC 9180, 2022. https://www.rfc-editor.org/rfc/rfc9180.txt
- M. Connolly, P. Schwabe, et al. *X-Wing: The Hybrid KEM You've Been Looking
  For*. Draft, 2023–2026.
- T. Perrin (ed.). *The XEdDSA and VXEdDSA Signature Schemes*. Signal
  specification, revision 1, 2016.
- D. J. Bernstein, N. Duif, T. Lange, P. Schwabe, B.-Y. Yang.
  *High-Speed High-Security Signatures*. Journal of Cryptographic Engineering,
  2012.

## Curve25519 and X25519

- D. J. Bernstein. *Curve25519: New Diffie-Hellman Speed Records*. PKC 2006.
  https://cr.yp.to/ecdh/curve25519-20060209.pdf
- D. J. Bernstein, T. Lange. *SafeCurves: choosing safe curves for
  elliptic-curve cryptography*. https://safecurves.cr.yp.to/
- SafeCurves twist security:
  https://safecurves.cr.yp.to/twist.html
- Project Wycheproof X25519 test vectors:
  https://github.com/C2SP/wycheproof

## Attacks and analyses

- W. Castryck, T. Decru. *An efficient key recovery attack on SIDH*.
  EUROCRYPT 2023, ePrint 2022/975.
  https://eprint.iacr.org/2022/975
- C. H. Lim, P. J. Lee. *A key recovery attack on discrete log-based schemes
  using a prime order subgroup*. CRYPTO 1997.
- P. C. van Oorschot, M. J. Wiener. *On Diffie-Hellman key agreement with short
  exponents*. EUROCRYPT 1996.
- I. Biehl, B. Meyer, V. Müller. *Differential fault attacks on elliptic curve
  cryptosystems*. CRYPTO 2000.
- D. Jager, J. Schwenk, J. Somorovsky. *Practical invalid curve attacks on
  TLS-ECDH*. ESORICS 2015.
- D. Genkin, L. Pachmanov, I. Pipman, E. Tromer, Y. Yarom.
  *May the Fourth Be With You: A Microarchitectural Side Channel Attack on
  Several Real-World Applications of Curve25519*. CCS 2017.
- S. Blake-Wilson, A. Menezes. *Unknown key-share attacks on the
  station-to-station (STS) protocol*. PKC 1999.
- L. Law, A. Menezes, M. Qu, J. Solinas, S. Vanstone. *An efficient protocol
  for authenticated key agreement*. Designs, Codes and Cryptography, 2003.
  (MQV and KCI background.)

## Protocol frameworks

- *The Noise Protocol Framework*.
  https://noiseprotocol.org/noise.html
- T. Perrin, M. Marlinspike. *The X3DH Key Agreement Protocol*. Signal
  specification.
- *The Double Ratchet Algorithm*. Signal specification.
- WireGuard. https://www.wireguard.com/papers/wireguard.pdf
