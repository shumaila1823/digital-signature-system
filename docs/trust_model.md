# Trust model (classroom) — how a verifier knows a public key belongs to an official

Mathematical verification answers: *was this exact content signed with the private key matching
public key pk?* It says nothing about **whose** key pk is. Anyone can generate a key pair and write a
record saying `"owner": "Controller of Examinations"` (sample scenario S13 does exactly this).

## The model

```
Demo University Classroom Root CA   <- trust anchor, PINNED in the verifier (shipped with the software)
  └─ Examinations Office CA          <- intermediate / issuing CA
       ├─ Controller of Examinations  (document-signing)
       ├─ Registrar                   (document-signing)
       ├─ Former Deputy Registrar     (REVOKED on the CRL)
       └─ Temporary Exam Clerk        (EXPIRED)
```

A certificate record binds subject name + role + organisation ↔ public key ↔ validity period ↔ key
usage, and is signed (RSA-PSS) by its issuer. A CRL lists revoked serial numbers and is signed by the CA.

## How the verifier establishes the binding

1. Look up the signer certificate by the `key_id` named in the signature (trusted directory, or a copy
   embedded in the `.sig.json` — an embedded copy is **not trusted by itself**, it is chain-validated).
2. Walk the chain: each certificate must be signed by its issuer, the issuer must be a CA with
   `cert-signing` usage, until a certificate equal to a pinned anchor is reached.
3. Every certificate must be inside its validity period at verification time.
4. The end-entity certificate must have `document-signing` usage.
5. Each certificate's serial must not be on its issuer's CRL; the CRL must be correctly signed and
   current — otherwise the status is `REVOCATION_UNKNOWN` and the result is INVALID (fail closed).

## How the root itself is trusted

Out of band: in this prototype the root certificate file is distributed with the software (the
`trust/anchors/` folder). In practice an organisation would publish the root fingerprint through an
independent channel (official website over HTTPS, printed notice, registrar's office) and verifiers
compare it before installing. Root fingerprint for the samples: see `fingerprint` in
`samples/pki/trust/anchors/root_ca.json` (`subject_fingerprint_sha256`).

## Enrolment (what the CA should check before issuing)

The software cannot check identity. A real process would require the official to appear in person
with identification and an authorisation letter, generate the key on their own device (the CA never
sees the private key), and prove possession of the private key. This prototype only simulates the
issuance step.

## Differences from a production PKI (limitations)

- JSON records instead of ASN.1/DER X.509 certificates; no name constraints, policies or extensions.
- CA keys are passphrase-protected files, not HSMs; no audit logging or dual control.
- CRLs are files in a folder; no OCSP, no distribution points.
- No trusted timestamping (RFC 3161): validity and revocation are evaluated at verification time, so a
  signature made *before* a revocation is also rejected afterwards (sample S15). A timestamp authority
  would let verifiers accept signatures provably made before revocation or expiry.
- Fail-closed: anything unknown is reported INVALID with a reason code.
