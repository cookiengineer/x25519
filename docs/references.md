# References

## Standards and specifications

- A. Langley, M. Hamburg, S. Turner. *Elliptic Curves for Security*.
  RFC 7748, 2016. https://www.rfc-editor.org/rfc/rfc7748.txt
- NIST. *Digital Signature Standard (DSS)*. FIPS 186-5, 2023.
  https://doi.org/10.6028/NIST.FIPS.186-5
- SECG. *SEC 1: Elliptic Curve Cryptography*, version 2.0, 2009.
- IETF. *Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for
  TLS 1.3*. RFC 10024, 2026.
  https://www.rfc-editor.org/rfc/rfc10024.txt
- T. Pornin. *Deterministic Usage of the Digital Signature Algorithm (DSA) and
  Elliptic Curve Digital Signature Algorithm (ECDSA)*. RFC 6979, 2013.
  https://www.rfc-editor.org/rfc/rfc6979.txt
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
- A. K. Lenstra, H. W. Lenstra, L. Lovász. *Factoring polynomials with rational
  coefficients*. Mathematische Annalen 261, 1982. (LLL.)
- D. Boneh, R. Venkatesan. *Hardness of computing the most significant bits of
  secret keys in Diffie-Hellman and related schemes*. CRYPTO 1996.
- P. Q. Nguyen, I. E. Shparlinski. *The insecurity of the digital signature
  algorithm with partially known nonces*. Journal of Cryptology 15, 2002.
- J. Breitner, N. Heninger. *Biased Nonce Sense: Lattice Attacks against Weak
  ECDSA Signatures in Cryptocurrencies*. IACR ePrint 2019/023.
- O. Reparaz, J. Balasch, B. Gierlichs. *Dude, is my code constant time?*
  DATE 2017. (dudect.)

## Policy and advisory material

- NSA. *Immediate Actions to Push Toward Post-Quantum*. December 2026.
  https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF
- NSA press release, *NSA Advises Immediate Transition to Post-Quantum
  Cryptography to Protect National Security*. December 2026.
- ONCD/NSA/CISA joint statement, *Joint Statement on Recent Advances in
  Cryptographic and Cybersecurity Capabilities*. December 2026.
- F. Valsorda. *What to Make of the NSA Advisory*. 2 December 2026.
  https://words.filippo.io/nsa-advisory/

## Protocol frameworks

- *The Noise Protocol Framework*.
  https://noiseprotocol.org/noise.html
- T. Perrin, M. Marlinspike. *The X3DH Key Agreement Protocol*. Signal
  specification.
- *The Double Ratchet Algorithm*. Signal specification.
- WireGuard. https://www.wireguard.com/papers/wireguard.pdf
