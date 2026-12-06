"""Run every sample scenario and record expected vs actual results.

    python scripts/verify_samples.py        -> prints a table, writes evidence/

This is the reproducible "test evidence" for the sample files shipped in samples/.
"""
import csv
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from dsigcert.keys import read_json  # noqa: E402
from dsigcert.trust import TrustStore  # noqa: E402
from dsigcert.verifier import verify_files  # noqa: E402

S = os.path.join(ROOT, "samples")
D, G, T, K = (os.path.join(S, x) for x in ("documents", "signatures", "tampered", "keys"))
TRUST = os.path.join(S, "pki", "trust")

# id, description, document, signature, mode, expected code
SCENARIOS = [
    ("S01", "Degree certificate PDF, correct signature", f"{D}/degree_certificate_DU-2023-0457.pdf",
     f"{G}/degree_certificate_DU-2023-0457.pdf.sig.json", "trust", "VALID"),
    ("S02", "Transcript CSV, correct signature", f"{D}/transcript_DU-2023-0457.csv",
     f"{G}/transcript_DU-2023-0457.csv.sig.json", "trust", "VALID"),
    ("S03", "Exam notice TXT, correct signature", f"{D}/exam_notice.txt",
     f"{G}/exam_notice.txt.sig.json", "trust", "VALID"),
    ("S04", "Research summary MD, correct signature", f"{D}/research_summary.md",
     f"{G}/research_summary.md.sig.json", "trust", "VALID"),
    ("S05", "Notice with one character changed (09:00->08:00)", f"{T}/exam_notice.MODIFIED.txt",
     f"{G}/exam_notice.txt.sig.json", "trust", "DOCUMENT_MODIFIED"),
    ("S06", "Transcript with one grade changed (B+->A)", f"{T}/transcript_DU-2023-0457.MODIFIED.csv",
     f"{G}/transcript_DU-2023-0457.csv.sig.json", "trust", "DOCUMENT_MODIFIED"),
    ("S07", "Degree PDF with one bit flipped", f"{T}/degree_certificate.BITFLIP.pdf",
     f"{G}/degree_certificate_DU-2023-0457.pdf.sig.json", "trust", "DOCUMENT_MODIFIED"),
    ("S08", "Signature value with one bit flipped", f"{D}/exam_notice.txt",
     f"{T}/exam_notice.txt.BITFLIP.sig.json", "trust", "SIGNATURE_INVALID"),
    ("S09", "Signed attribute (version) edited without re-signing", f"{D}/transcript_DU-2023-0457.csv",
     f"{T}/transcript.EDITED-ATTRIBUTES.sig.json", "trust", "SIGNATURE_INVALID"),
    ("S10", "Attacker recomputes SHA-256 of modified notice", f"{T}/exam_notice.MODIFIED.txt",
     f"{T}/exam_notice.RECOMPUTED-HASH.sig.json", "trust", "SIGNATURE_INVALID"),
    ("S11", "Verified with an unrelated public key (Registrar's)", f"{D}/exam_notice.txt",
     f"{G}/exam_notice.txt.sig.json", f"record:{K}/registrar.pub.json", "WRONG_KEY"),
    ("S12", "Correct key record, no certificate (math only)", f"{D}/exam_notice.txt",
     f"{G}/exam_notice.txt.sig.json", f"record:{K}/controller_of_examinations.pub.json", "VALID_KEY_RECORD"),
    ("S13", "Impostor key with copied owner label, not enrolled", f"{D}/transcript_DU-2023-0457.csv",
     f"{G}/transcript_DU-2023-0457.csv.impostor.sig.json", "trust", "UNKNOWN_SIGNER"),
    ("S14", "Impostor embeds a forged certificate", f"{D}/exam_notice.txt",
     f"{T}/exam_notice.FORGED-CERT.sig.json", "trust", "CERT_SIGNATURE_INVALID"),
    ("S15", "Signer certificate revoked (CRL)", f"{D}/exam_notice.txt",
     f"{G}/exam_notice.txt.revoked-signer.sig.json", "trust", "CERT_REVOKED"),
    ("S16", "Signer certificate expired", f"{D}/exam_notice.txt",
     f"{G}/exam_notice.txt.expired-cert.sig.json", "trust", "CERT_EXPIRED"),
    ("S17", "Empty signature file", f"{D}/exam_notice.txt", f"{T}/empty.sig.json", "trust",
     "MALFORMED_SIGNATURE"),
    ("S18", "Signature file is not JSON", f"{D}/exam_notice.txt", f"{T}/not_json.sig.json", "trust",
     "MALFORMED_SIGNATURE"),
    ("S19", "Truncated signature file", f"{D}/exam_notice.txt", f"{T}/truncated.sig.json", "trust",
     "MALFORMED_SIGNATURE"),
    ("S20", "Signature field is not base64", f"{D}/exam_notice.txt", f"{T}/bad_base64.sig.json", "trust",
     "MALFORMED_SIGNATURE"),
    ("S21", "Signature field missing", f"{D}/exam_notice.txt",
     f"{T}/missing_signature_field.sig.json", "trust", "MALFORMED_SIGNATURE"),
]


def run():
    store = TrustStore.from_directory(TRUST)
    rows = []
    for sid, desc, doc, sig, mode, expected in SCENARIOS:
        if mode == "trust":
            r = verify_files(doc, sig, store=store)
        else:
            r = verify_files(doc, sig, record=read_json(mode.split(":", 1)[1]))
        rows.append({"id": sid, "scenario": desc, "expected": expected, "actual": r.code,
                     "verdict": "VALID" if r.valid else "INVALID",
                     "outcome": "PASS" if r.code == expected else "FAIL",
                     "detail": r.message})
    return rows


def main():
    rows = run()
    out = os.path.join(ROOT, "evidence")
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "sample_verification.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader(); w.writerows(rows)
    with open(os.path.join(out, "sample_verification.md"), "w") as f:
        f.write("| ID | Scenario | Expected | Actual | Verdict | Outcome |\n|---|---|---|---|---|---|\n")
        for r in rows:
            f.write(f"| {r['id']} | {r['scenario']} | {r['expected']} | {r['actual']} | "
                    f"{r['verdict']} | {r['outcome']} |\n")
    w = max(len(r["scenario"]) for r in rows)
    for r in rows:
        print(f"{r['id']}  {r['scenario']:<{w}}  {r['actual']:<24} {r['outcome']}")
    failed = [r for r in rows if r["outcome"] != "PASS"]
    print(f"\n{len(rows) - len(failed)}/{len(rows)} scenarios behaved as expected")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
