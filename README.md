# Artifact 2 — Digital Signature and Certificate Verification System

**Course:** Introduction to Cryptography (Applied Cryptography), BS Semester VII — CASPAM/BZU, Session 2023-27
**Instructor:** Syed Ahtsham Ul Haq
**Student(s):** _<your name, roll number>_

An authorised signer digitally signs a document (PDF, CSV, TXT, any file). A verifier checks the
signature with the signer's public key, rejects altered content, and checks — through a
**classroom trust model** (Root CA → Issuing CA → signer certificate + revocation list) — that the
public key really belongs to the named official.

> **Educational prototype.** Real cryptography (RSA-PSS, SHA-256, encrypted key storage) comes from the
> maintained [`cryptography`](https://cryptography.io/) library. The certificate layer is a simplified,
> clearly labelled classroom model of X.509 — not a production PKI. ElGamal is implemented from the
> textbook equations **for comparison only**. All sample data is synthetic ("Demo University").

---

## 1. Setup

Requires Python 3.9+ (tested on Python 3.13, cryptography 50, Flask 3.1, pytest 9).

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate      Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
```

## 2. Quick start (uses the shipped samples)

```bash
python -m pytest -v                       # 73 automated tests
python scripts/verify_samples.py          # 21 sample scenarios, expected vs actual
python demo.py                            # narrated end-to-end demonstration
python -m dsigcert elgamal-demo           # ElGamal hand example + k-reuse attack
python webapp/app.py                      # web interface at http://127.0.0.1:5000
python experiments/run_experiments.py     # performance + tamper-detection experiments
```

Sample passphrases (public test values only) are in `samples/PASSPHRASES_FOR_TESTING_ONLY.txt`
(signer keys: `demo-signer-pass`).

Verify a shipped document from the command line:

```bash
python -m dsigcert verify --doc samples/documents/degree_certificate_DU-2023-0457.pdf \
       --sig samples/signatures/degree_certificate_DU-2023-0457.pdf.sig.json --trust samples/pki/trust
python -m dsigcert verify --doc samples/tampered/degree_certificate.BITFLIP.pdf \
       --sig samples/signatures/degree_certificate_DU-2023-0457.pdf.sig.json --trust samples/pki/trust
```

Exit code: `0` valid, `1` invalid, `2` signature file missing.

## 3. Full workflow from scratch (CLI)

Passphrases are never passed as arguments; they are typed (getpass) or read from an environment variable
named with `--passphrase-env`.

```bash
# 1. CA administrator creates the classroom PKI (Root CA + Examinations Office CA)
python -m dsigcert init-pki --pki mypki --org "Demo University"

# 2. Official generates a key pair (private key encrypted, file mode 600) + public-key record
python -m dsigcert keygen --name "Registrar" --role "Registrar" --org "Demo University" --out mykeys

# 3. CA checks the official's identity (offline!) and issues a certificate
python -m dsigcert issue-cert --pki mypki --record mykeys/registrar.pub.json

# 4. Official signs a document  ->  letter.pdf.sig.json
python -m dsigcert sign --doc letter.pdf --key mykeys/registrar.key.pem \
       --cert mypki/trust/certs/registrar_<keyid>.json --version v1

# 5. Anyone verifies (needs ONLY the document, the .sig.json and the public trust folder)
python -m dsigcert verify --doc letter.pdf --sig letter.pdf.sig.json --trust mypki/trust

# Other commands
python -m dsigcert verify --doc letter.pdf --sig letter.pdf.sig.json --record mykeys/registrar.pub.json
python -m dsigcert inspect --sig letter.pdf.sig.json
python -m dsigcert revoke --pki mypki --serial <serial> --reason keyCompromise
python -m dsigcert refresh-crl --pki mypki
```

Only `mypki/trust/` is given to verifiers. `mypki/private/` holds CA keys and never leaves the CA.

## 4. Project structure

```
dsigcert/                 core package
  keys.py                 RSA key generation, RSA-PSS helpers, key ids, encrypted key files, public-key records
  signer.py               signing workflow, detached .sig.json container
  verifier.py             verification (maths + trust), reason codes, malformed-input handling
  trust.py                CLASSROOM TRUST MODEL: certificates, chain validation, CRLs, trusted directory
  pki.py                  on-disk CA management (init, issue, revoke, refresh CRL)
  elgamal.py              educational ElGamal signatures + k-reuse attack
  canonical.py            canonical JSON, hashing, base64, timestamps
  cli.py                  command-line interface (python -m dsigcert)
webapp/                   Flask interface (sign, verify, trusted directory, ElGamal page)
tests/                    pytest suite (73 tests)
scripts/build_samples.py  regenerates all synthetic samples
scripts/verify_samples.py runs the 21 sample scenarios -> evidence/
experiments/              benchmark & tamper-detection experiments (+ results/ CSV, PNG)
samples/                  documents, keys, PKI, signatures, tampered cases (synthetic)
evidence/                 test output, JUnit XML, scenario table, demo and CLI transcripts
docs/                     report (.docx), diagrams, screenshots, trust model, format spec, viva notes, demo script
demo.py                   narrated demonstration
```

## 5. Cryptographic choices (summary)

| Item | Choice | Why |
|---|---|---|
| Signature | RSA-PSS, SHA-256, MGF1-SHA256, 32-byte salt | Brief requires RSA-PSS; provably secure padding, randomised |
| Key size | 3072-bit default (2048 minimum) | ≈128-bit security (NIST SP 800-57) |
| What is signed | canonical JSON of signed attributes containing SHA-256(document bytes) | protects document **and** metadata (version, signer, time) |
| Private keys | PKCS#8 encrypted with passphrase, file mode 0600 | key never stored in plaintext |
| Key identifier | first 16 hex of SHA-256(SubjectPublicKeyInfo) | derived from the key, cannot be chosen freely |
| Randomness | OS CSPRNG via `cryptography` / `secrets` | never `random` |
| Trust | pinned Root CA → Issuing CA → signer cert, validity, key usage, CRL | classroom model of X.509 |

See `docs/trust_model.md` and `docs/signature_package_format.md` for details.

## 6. What a VALID result means — and does not mean

VALID = the document bytes are unchanged **and** the signature was made with the private key bound, by a
certificate chaining to the pinned classroom root, to the named official, whose certificate is in date,
authorised for document signing and not revoked.

It does **not** prove who physically used the key, their intent, or their legal authority; these depend on
key enrolment, identity proofing and operational controls. There is no trusted timestamp, so the
signature time is only a claim by the signer.

## 7. References

- Python Cryptographic Authority, *cryptography* documentation — https://cryptography.io/
- NIST FIPS 186-5, *Digital Signature Standard*; NIST SP 800-57 Part 1, *Key Management* — https://csrc.nist.gov/
- RFC 8017 (PKCS #1 v2.2, RSASSA-PSS); RFC 5280 (X.509 certificates and CRLs); RFC 3526 (MODP groups)
- D. R. Stinson, *Cryptography: Theory and Practice* — ElGamal signature scheme, Example 7.1
- Course brief: *Applied Cryptography — Nine Complete Student Project Briefs*, CASPAM/BZU

## Web app pages (upgraded)
- `/` how it works (6-step pipeline and the code behind each step)
- `/lab` live lab: type text, sign it, tamper with it, see every backend value and the verdict
- `/sign`, `/verify`, `/directory` real files, trusted directory
- `/elgamal` calculator with editable p, alpha, a, x, k
- `/engine` backend engine: 8 explained steps with real values (RSA-PSS padding decoded from the actual signature), tamper switch, and an editable toy RSA calculator
