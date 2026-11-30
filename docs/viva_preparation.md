# Viva preparation — Artifact 2

Short answers in my own project's terms. Course viva questions first, then project-specific ones.

## Course viva questions

1. **Confidentiality vs integrity vs authentication vs non-repudiation?** Confidentiality: only intended
   parties can read. Integrity: changes are detected. Authentication: we know who/what produced the data.
   Non-repudiation: the signer cannot plausibly deny signing, because only their private key could have
   produced the signature. My project gives integrity + data-origin authentication (+ technical evidence for
   non-repudiation), **not** confidentiality — the document and its hash are visible.
2. **Why symmetric encryption for large files?** It is orders of magnitude faster than public-key operations
   and has no message-length limit; public-key crypto protects only a short key. (Same reason I sign a 32-byte
   hash, not the whole file: E2 shows signing time hardly grows with file size.)
3. **Why authenticated encryption?** Encryption alone does not detect modification (e.g. bit flipping in
   CTR mode); AEAD rejects any modified ciphertext before releasing plaintext.
4. **Encryption vs digital signature?** Encryption: public key encrypts, private key decrypts → secrecy.
   Signature: private key signs, public key verifies → integrity and origin. A signature does not hide the
   document. RSA signing is *not* "encrypting with the private key"; RSA-PSS has its own encoding.
5. **AES-GCM nonce reuse?** Same key+nonce gives the same keystream (XOR of plaintexts leaks) and lets an
   attacker recover the GHASH key and forge tags. Analogue in my project: ElGamal k reuse leaks the private key.
6. **Why not DES?** 56-bit key — exhaustively searchable; 64-bit block. Historical only.
7. **Modular inverse in RSA?** d = e⁻¹ mod φ(n) (or λ(n)), computed by the extended Euclidean algorithm;
   it exists only if gcd(e, φ(n)) = 1. In ElGamal signing I also need k⁻¹ mod (p−1), so gcd(k, p−1) = 1.
8. **Problem underlying Diffie–Hellman?** Discrete logarithm (and CDH) in the chosen group — also the basis
   of ElGamal signatures.
9. **Why is unauthenticated DH vulnerable to MITM?** Nothing binds the received public value to a person, so an
   attacker substitutes their own. Same idea as my trust problem: a public key alone does not prove
   identity — certificates fix that.
10. **Why don't timing/entropy/avalanche tests prove security?** They show the absence of some obvious
    weaknesses only; security rests on proofs/reductions and years of public cryptanalysis. My 100 % tamper
    detection rate (E3) shows correct implementation, not that RSA-PSS is unbreakable.
11. **Prototype vs production?** See report §9: no HSM, no real X.509/OCSP, no timestamping, no identity
    proofing, no audit, no security review.

## Project-specific questions

- **Roles of hash, private key, public key?** SHA-256 compresses the document to a fixed 256-bit value and
  binds it (collision resistance); the private key creates σ; the public key lets anyone check σ.
- **Why RSA-PSS and not textbook RSA / PKCS#1 v1.5?** Textbook RSA is malleable (σ₁σ₂ is a signature on
  m₁m₂) and allows existential forgery; PSS adds randomised salt and has a tight security proof in the random
  oracle model. v1.5 is deterministic and has a weaker proof.
- **Why does the same document give a different signature each time?** PSS salt is random (test
  `test_pss_is_randomised_but_both_verify`). Both verify.
- **What exactly is signed?** Canonical JSON of signed attributes containing SHA-256 of the exact file bytes,
  plus version, signer key id, certificate serial and time.
- **Why canonical JSON?** Signatures are over bytes; two JSON texts with the same meaning can differ in key
  order/spaces. A canonical form makes signing and verifying hash identical bytes.
- **What if someone edits the document and also updates the hash?** The signed attributes change, so σ no
  longer verifies (S10) — they cannot re-sign without the private key.
- **How do you know the public key belongs to the Controller?** Certificate issued by Examinations Office CA,
  chaining to the pinned root; plus validity, usage and CRL checks (docs/trust_model.md).
- **What if the private key is stolen?** CA revokes the certificate; verifiers reject from then on (S15).
  Without a trusted timestamp, older signatures are rejected too.
- **Why is the impostor (S13) rejected though the maths is valid?** Their key is not certified; the name label
  in a self-made record means nothing.
- **RSA-PSS vs ElGamal?** RSA: factoring/RSA problem, n ≈ 3072 bits, σ = 384 bytes, fast verify (e = 65537).
  ElGamal: discrete log in Z*p, σ = (γ, δ) ≈ 2|p| bits, needs a fresh secret random k per signature — reuse
  reveals the key (demonstrated). Parameters and assumptions differ, so sizes are not directly comparable.
- **Why fail closed on missing CRL?** If revocation status can't be checked, accepting would let a revoked
  key keep working; the safe default is INVALID with a clear reason.
- **Hand calculation (Stinson 7.1):** p=467, α=2, a=127 → β=2¹²⁷ mod 467 = 132. x=100, k=213 →
  γ = 2²¹³ mod 467 = 29; k⁻¹ mod 466 = 431; δ = (100 − 127·29)·431 mod 466 = 51.
  Check: 132²⁹·29⁵¹ ≡ 189 ≡ 2¹⁰⁰ (mod 467). ✔
