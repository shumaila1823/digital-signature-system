| ID | Scenario | Expected | Actual | Verdict | Outcome |
|---|---|---|---|---|---|
| S01 | Degree certificate PDF, correct signature | VALID | VALID | VALID | PASS |
| S02 | Transcript CSV, correct signature | VALID | VALID | VALID | PASS |
| S03 | Exam notice TXT, correct signature | VALID | VALID | VALID | PASS |
| S04 | Research summary MD, correct signature | VALID | VALID | VALID | PASS |
| S05 | Notice with one character changed (09:00->08:00) | DOCUMENT_MODIFIED | DOCUMENT_MODIFIED | INVALID | PASS |
| S06 | Transcript with one grade changed (B+->A) | DOCUMENT_MODIFIED | DOCUMENT_MODIFIED | INVALID | PASS |
| S07 | Degree PDF with one bit flipped | DOCUMENT_MODIFIED | DOCUMENT_MODIFIED | INVALID | PASS |
| S08 | Signature value with one bit flipped | SIGNATURE_INVALID | SIGNATURE_INVALID | INVALID | PASS |
| S09 | Signed attribute (version) edited without re-signing | SIGNATURE_INVALID | SIGNATURE_INVALID | INVALID | PASS |
| S10 | Attacker recomputes SHA-256 of modified notice | SIGNATURE_INVALID | SIGNATURE_INVALID | INVALID | PASS |
| S11 | Verified with an unrelated public key (Registrar's) | WRONG_KEY | WRONG_KEY | INVALID | PASS |
| S12 | Correct key record, no certificate (math only) | VALID_KEY_RECORD | VALID_KEY_RECORD | VALID | PASS |
| S13 | Impostor key with copied owner label, not enrolled | UNKNOWN_SIGNER | UNKNOWN_SIGNER | INVALID | PASS |
| S14 | Impostor embeds a forged certificate | CERT_SIGNATURE_INVALID | CERT_SIGNATURE_INVALID | INVALID | PASS |
| S15 | Signer certificate revoked (CRL) | CERT_REVOKED | CERT_REVOKED | INVALID | PASS |
| S16 | Signer certificate expired | CERT_EXPIRED | CERT_EXPIRED | INVALID | PASS |
| S17 | Empty signature file | MALFORMED_SIGNATURE | MALFORMED_SIGNATURE | INVALID | PASS |
| S18 | Signature file is not JSON | MALFORMED_SIGNATURE | MALFORMED_SIGNATURE | INVALID | PASS |
| S19 | Truncated signature file | MALFORMED_SIGNATURE | MALFORMED_SIGNATURE | INVALID | PASS |
| S20 | Signature field is not base64 | MALFORMED_SIGNATURE | MALFORMED_SIGNATURE | INVALID | PASS |
| S21 | Signature field missing | MALFORMED_SIGNATURE | MALFORMED_SIGNATURE | INVALID | PASS |
