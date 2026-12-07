"""Sample scenarios for the Verify page (S01-S21 match scripts/verify_samples.py; X01-X03 are extras)."""
import copy
import json
import os
from datetime import datetime, timezone

from dsigcert.keys import read_json
from dsigcert.trust import TrustStore
from dsigcert.verifier import verify_with_record, verify_with_truststore

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
S = os.path.join(ROOT, "samples")
D, G, T, K = (os.path.join(S, x) for x in ("documents", "signatures", "tampered", "keys"))
TRUST = os.environ.get("DSIG_TRUST", os.path.join(S, "pki", "trust"))

# id, label, document, signature, mode, expected code
SCENARIOS = [
    ("S01", "Degree certificate (PDF), genuine", f"{D}/degree_certificate_DU-2023-0457.pdf", f"{G}/degree_certificate_DU-2023-0457.pdf.sig.json", "trust", "VALID"),
    ("S02", "Transcript (CSV), genuine", f"{D}/transcript_DU-2023-0457.csv", f"{G}/transcript_DU-2023-0457.csv.sig.json", "trust", "VALID"),
    ("S03", "Exam notice, genuine", f"{D}/exam_notice.txt", f"{G}/exam_notice.txt.sig.json", "trust", "VALID"),
    ("S04", "Research summary (Markdown), genuine", f"{D}/research_summary.md", f"{G}/research_summary.md.sig.json", "trust", "VALID"),
    ("S05", "Exam time changed 09:00 → 08:00", f"{T}/exam_notice.MODIFIED.txt", f"{G}/exam_notice.txt.sig.json", "trust", "DOCUMENT_MODIFIED"),
    ("S06", "Grade changed B+ → A", f"{T}/transcript_DU-2023-0457.MODIFIED.csv", f"{G}/transcript_DU-2023-0457.csv.sig.json", "trust", "DOCUMENT_MODIFIED"),
    ("S07", "One bit flipped in the PDF", f"{T}/degree_certificate.BITFLIP.pdf", f"{G}/degree_certificate_DU-2023-0457.pdf.sig.json", "trust", "DOCUMENT_MODIFIED"),
    ("S08", "One bit flipped in the signature", f"{D}/exam_notice.txt", f"{T}/exam_notice.txt.BITFLIP.sig.json", "trust", "SIGNATURE_INVALID"),
    ("S09", "Version label edited, not re-signed", f"{D}/transcript_DU-2023-0457.csv", f"{T}/transcript.EDITED-ATTRIBUTES.sig.json", "trust", "SIGNATURE_INVALID"),
    ("S10", "Attacker recomputes the hash", f"{T}/exam_notice.MODIFIED.txt", f"{T}/exam_notice.RECOMPUTED-HASH.sig.json", "trust", "SIGNATURE_INVALID"),
    ("S11", "Wrong public key (Registrar's key)", f"{D}/exam_notice.txt", f"{G}/exam_notice.txt.sig.json", f"record:{K}/registrar.pub.json", "WRONG_KEY"),
    ("S12", "Right key record, no certificate (maths only)", f"{D}/exam_notice.txt", f"{G}/exam_notice.txt.sig.json", f"record:{K}/controller_of_examinations.pub.json", "VALID_KEY_RECORD"),
    ("S13", "Impostor key, copied name", f"{D}/transcript_DU-2023-0457.csv", f"{G}/transcript_DU-2023-0457.csv.impostor.sig.json", "trust", "UNKNOWN_SIGNER"),
    ("S14", "Impostor embeds a forged certificate", f"{D}/exam_notice.txt", f"{T}/exam_notice.FORGED-CERT.sig.json", "trust", "CERT_SIGNATURE_INVALID"),
    ("S15", "Signer's certificate revoked", f"{D}/exam_notice.txt", f"{G}/exam_notice.txt.revoked-signer.sig.json", "trust", "CERT_REVOKED"),
    ("S16", "Signer's certificate expired", f"{D}/exam_notice.txt", f"{G}/exam_notice.txt.expired-cert.sig.json", "trust", "CERT_EXPIRED"),
    ("S17", "Signature file is empty", f"{D}/exam_notice.txt", f"{T}/empty.sig.json", "trust", "MALFORMED_SIGNATURE"),
    ("S18", "Signature file is not JSON", f"{D}/exam_notice.txt", f"{T}/not_json.sig.json", "trust", "MALFORMED_SIGNATURE"),
    ("S19", "Truncated signature file", f"{D}/exam_notice.txt", f"{T}/truncated.sig.json", "trust", "MALFORMED_SIGNATURE"),
    ("S20", "Signature field is not base64", f"{D}/exam_notice.txt", f"{T}/bad_base64.sig.json", "trust", "MALFORMED_SIGNATURE"),
    ("S21", "Signature field missing", f"{D}/exam_notice.txt", f"{T}/missing_signature_field.sig.json", "trust", "MALFORMED_SIGNATURE"),
    # extras built from the same sample files
    ("X01", "Genuine signature copied onto a different document", f"{D}/transcript_DU-2023-0457.csv", f"{G}/exam_notice.txt.sig.json", "trust", "DOCUMENT_MODIFIED"),
    ("X02", "Signature claims a weaker algorithm (SHA-1)", f"{D}/exam_notice.txt", "weak-algorithm", "trust", "MALFORMED_SIGNATURE"),
    ("X03", "Genuine file checked after the certificate period (year 2028)", f"{D}/exam_notice.txt", f"{G}/exam_notice.txt.sig.json", "trust-2028", "CERT_EXPIRED"),
]
BY_ID = {s[0]: s for s in SCENARIOS}


def run_scenario(sid):
    """Return (scenario tuple, report, document name, signature name) or None."""
    sc = BY_ID.get(sid)
    if sc is None:
        return None
    _, _, doc, sig, mode, _ = sc
    with open(doc, "rb") as fh:
        doc_bytes = fh.read()
    if sig == "weak-algorithm":
        c = json.loads(open(f"{G}/exam_notice.txt.sig.json", "rb").read())
        c["signed_attributes"]["algorithm"] = "RSA-PKCS1-SHA1"
        sig_bytes, sig_name = json.dumps(c, indent=2).encode(), "exam_notice.txt.WEAK-ALGORITHM.sig.json (built in memory)"
    else:
        with open(sig, "rb") as fh:
            sig_bytes = fh.read(200_001)
        sig_name = os.path.basename(sig)
    if mode.startswith("record:"):
        report = verify_with_record(doc_bytes, sig_bytes, read_json(mode.split(":", 1)[1]))
    else:
        at = datetime(2028, 6, 1, tzinfo=timezone.utc) if mode == "trust-2028" else None
        report = verify_with_truststore(doc_bytes, sig_bytes, TrustStore.from_directory(TRUST), at=at)
    return sc, report, os.path.basename(doc), sig_name
