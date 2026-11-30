# Signature package format — `DSCV-SIG/1` (detached `.sig.json`)

The signature is stored **separately** from the document (`<document>.sig.json`). The document itself
is never modified, so any file type can be signed.

```json
{
  "signed_attributes": {
    "format": "DSCV-SIG/1",
    "algorithm": "RSA-PSS-SHA256",
    "document": {
      "filename": "transcript_DU-2023-0457.csv",
      "size": 362,
      "sha256": "<64 hex chars: SHA-256 of the exact document bytes>",
      "version": "v3"
    },
    "signer": {
      "key_id": "<16 hex chars>",
      "common_name": "Registrar",
      "role": "Registrar",
      "certificate_serial": "<16 hex chars or null>"
    },
    "signed_at_utc": "2026-11-27T12:28:12Z"
  },
  "signature_b64": "<base64 RSA-PSS signature, 384 bytes for RSA-3072>",
  "certificate": { "...": "optional copy of signer certificate (untrusted until chain-validated)" }
}
```

## Signing

```
bytes_to_sign = canonical_json(signed_attributes)       # sorted keys, no spaces, UTF-8
sigma         = RSA-PSS-Sign(sk, bytes_to_sign)          # SHA-256, MGF1-SHA256, salt 32 bytes
```

## Verification rules (in order)

| Step | Rule | Failure code |
|---|---|---|
| 1 | File ≤ 200 kB, UTF-8 JSON object, required fields present, `format`/`algorithm` supported, hash is 64 hex, key_id 16 hex, timestamp ISO-8601, signature strict base64 & non-empty | `MALFORMED_SIGNATURE` |
| 2 | A certificate for `key_id` exists (directory or embedded) | `UNKNOWN_SIGNER` |
| 3 | Signature length = modulus length and RSA-PSS verifies over canonical signed attributes | `SIGNATURE_INVALID` / `WRONG_KEY` |
| 4 | SHA-256 and size of the received document equal the signed values | `DOCUMENT_MODIFIED` |
| 5 | Certificate serial matches the one named in signed attributes | `CERT_MISMATCH` |
| 6 | Chain to pinned root, validity, usage, CRL | `CHAIN_UNTRUSTED`, `CERT_SIGNATURE_INVALID`, `CERT_EXPIRED`, `CERT_WRONG_USAGE`, `CERT_REVOKED`, `REVOCATION_UNKNOWN` |
| — | all pass | `VALID` (trusted directory) / `VALID_KEY_RECORD` (plain record) / `VALID_MATH_ONLY` (raw key) |

## Why sign attributes instead of raw bytes?

Signing only the document would leave the version, signer label and time unprotected — an attacker could
relabel "v1 draft" as "v4 final" (sample S09). Because SHA-256(document) is *inside* the signed
attributes, the document is still bound exactly: changing any byte changes the hash (S05–S07), and
replacing the hash breaks the signature (S10). This is the same design as CMS/PKCS #7 signed attributes.

## Private-key files and public-key records

- `*.key.pem` — PKCS#8 `ENCRYPTED PRIVATE KEY`, passphrase ≥ 8 bytes, file mode 0600. Never shared.
- `*.pub.json` — public-key record: `key_id`, `fingerprint_sha256`, `owner`, `role`, `organization`,
  `algorithm`, `key_size`, `created_utc`, `public_key_pem`. The verifier recomputes the key id from the PEM
  and rejects a record whose `key_id` does not match (`BAD_KEY_RECORD`).
