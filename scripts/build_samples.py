"""Regenerate every sample in samples/ (synthetic data only).

    python scripts/build_samples.py

Creates a classroom PKI for the fictional "Demo University", five signer
identities, synthetic documents, valid signatures and deliberately tampered
or untrusted cases used by the test-evidence script.
ALL PASSPHRASES BELOW ARE PUBLIC TEST VALUES. Never reuse them.
"""
import json
import os
import shutil
import sys
from datetime import timedelta

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from dsigcert.canonical import b64d_strict, b64e, utc_now  # noqa: E402
from dsigcert.keys import (generate_keypair, make_public_key_record, read_json,  # noqa: E402
                           save_private_key, write_json)
from dsigcert.pki import init_pki, issue_signer_certificate, revoke, slug  # noqa: E402
from dsigcert.signer import sign_file  # noqa: E402

ORG = "Demo University"
ROOT_PASS, INT_PASS, SIGNER_PASS = b"demo-root-ca-pass", b"demo-issuing-ca-pass", b"demo-signer-pass"
S = os.path.join(ROOT, "samples")
PKI, KEYS, DOCS, SIGS, TAMP = (os.path.join(S, d) for d in
                               ("pki", "keys", "documents", "signatures", "tampered"))


def make_documents():
    os.makedirs(DOCS, exist_ok=True)
    with open(os.path.join(DOCS, "exam_notice.txt"), "w", encoding="utf-8") as f:
        f.write("DEMO UNIVERSITY - OFFICE OF THE CONTROLLER OF EXAMINATIONS\n"
                "SAMPLE DOCUMENT FOR CLASSROOM TESTING - NOT A REAL NOTICE\n\n"
                "Notice No. EX-2026-114\n\n"
                "The final examination of MATH-4712 (Introduction to Cryptography)\n"
                "will be held on 15 December 2026 at 09:00 in Examination Hall B.\n"
                "Students must bring their university ID card.\n\n"
                "Controller of Examinations\n")
    with open(os.path.join(DOCS, "transcript_DU-2023-0457.csv"), "w", encoding="utf-8") as f:
        f.write("# SAMPLE TRANSCRIPT - SYNTHETIC DATA - NOT A REAL RECORD\n"
                "student_id,name,course,credit_hours,grade\n"
                "DU-2023-0457,Ayesha Example,MATH-4711 Real Analysis II,3,A-\n"
                "DU-2023-0457,Ayesha Example,MATH-4712 Introduction to Cryptography,3,A\n"
                "DU-2023-0457,Ayesha Example,MATH-4713 Numerical Analysis,3,B+\n"
                "DU-2023-0457,Ayesha Example,CS-4701 Machine Learning,3,A\n")
    with open(os.path.join(DOCS, "research_summary.md"), "w", encoding="utf-8") as f:
        f.write("# Research Summary (sample)\n\nSYNTHETIC DOCUMENT FOR TESTING.\n\n"
                "Title: Benchmarking RSA-PSS key sizes on student laptops\n\n"
                "Approved for submission by the Department Research Committee.\n")
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.pdfgen import canvas
    path = os.path.join(DOCS, "degree_certificate_DU-2023-0457.pdf")
    c = canvas.Canvas(path, pagesize=landscape(A4), invariant=1)   # invariant => reproducible bytes
    w, h = landscape(A4)
    c.setLineWidth(3); c.rect(30, 30, w - 60, h - 60)
    c.setFont("Helvetica-Bold", 30); c.drawCentredString(w / 2, h - 110, "DEMO UNIVERSITY")
    c.setFont("Helvetica", 14); c.drawCentredString(w / 2, h - 140, "(fictional institution - classroom sample)")
    c.setFont("Helvetica-Bold", 22); c.drawCentredString(w / 2, h - 210, "Certificate of Degree")
    c.setFont("Helvetica", 16)
    c.drawCentredString(w / 2, h - 260, "This is to certify that  AYESHA EXAMPLE  (DU-2023-0457)")
    c.drawCentredString(w / 2, h - 290, "has completed the requirements for the degree of")
    c.setFont("Helvetica-Bold", 18); c.drawCentredString(w / 2, h - 325, "Bachelor of Science in Mathematics")
    c.setFont("Helvetica", 14); c.drawCentredString(w / 2, h - 360, "CGPA 3.71 / 4.00  -  Session 2023-2027")
    c.setFont("Helvetica-Oblique", 11)
    c.drawCentredString(w / 2, 70, "SAMPLE FOR CLASSROOM TESTING - NOT A REAL CERTIFICATE. "
                        "Authenticity is established by the detached digital signature, not by this page.")
    c.showPage(); c.save()


def new_signer(name, role):
    key = generate_keypair()
    base = os.path.join(KEYS, slug(name))
    save_private_key(key, base + ".key.pem", SIGNER_PASS)
    rec = make_public_key_record(key.public_key(), name, role, ORG)
    write_json(base + ".pub.json", rec)
    return key, rec


def sign_to(doc, key, out_name, **kw):
    c = sign_file(os.path.join(DOCS, doc), key, **kw)
    write_json(os.path.join(SIGS, out_name), c)
    return c


def main():
    for d in (PKI, KEYS, DOCS, SIGS, TAMP):
        shutil.rmtree(d, ignore_errors=True)
        os.makedirs(d)
    make_documents()
    print("PKI ...")
    init_pki(PKI, ORG, ROOT_PASS, INT_PASS)

    print("signers ...")
    coe_k, coe_r = new_signer("Controller of Examinations", "Controller of Examinations")
    reg_k, reg_r = new_signer("Registrar", "Registrar")
    old_k, old_r = new_signer("Former Deputy Registrar", "Deputy Registrar (left office)")
    exp_k, exp_r = new_signer("Temporary Exam Clerk", "Exam Clerk (contract ended)")
    imp_k, imp_r = new_signer("Controller of Examinations", "Controller of Examinations")
    # the impostor record has the SAME owner label as the real controller - only the key differs
    os.rename(os.path.join(KEYS, "controller_of_examinations.key.pem"),
              os.path.join(KEYS, "impostor_unenrolled.key.pem"))
    os.rename(os.path.join(KEYS, "controller_of_examinations.pub.json"),
              os.path.join(KEYS, "impostor_unenrolled.pub.json"))
    # re-save the genuine controller files (they were overwritten by the impostor)
    save_private_key(coe_k, os.path.join(KEYS, "controller_of_examinations.key.pem"), SIGNER_PASS)
    write_json(os.path.join(KEYS, "controller_of_examinations.pub.json"), coe_r)

    coe_c, _ = issue_signer_certificate(PKI, INT_PASS, coe_r, 365)
    reg_c, _ = issue_signer_certificate(PKI, INT_PASS, reg_r, 365)
    old_c, _ = issue_signer_certificate(PKI, INT_PASS, old_r, 365)
    past = utc_now() - timedelta(days=400)
    exp_c, _ = issue_signer_certificate(PKI, INT_PASS, exp_r, 30, not_before=past)

    print("signatures ...")
    sign_to("degree_certificate_DU-2023-0457.pdf", coe_k,
            "degree_certificate_DU-2023-0457.pdf.sig.json", certificate=coe_c, doc_version="v1")
    sign_to("transcript_DU-2023-0457.csv", reg_k,
            "transcript_DU-2023-0457.csv.sig.json", certificate=reg_c, doc_version="v3")
    sign_to("exam_notice.txt", coe_k, "exam_notice.txt.sig.json", certificate=coe_c,
            doc_version="EX-2026-114")
    sign_to("research_summary.md", reg_k, "research_summary.md.sig.json", certificate=reg_c)
    # untrusted / problematic signers
    sign_to("exam_notice.txt", old_k, "exam_notice.txt.revoked-signer.sig.json",
            certificate=old_c, doc_version="EX-2026-114")
    revoke(PKI, INT_PASS, old_c["serial"], "affiliationChanged")
    sign_to("exam_notice.txt", exp_k, "exam_notice.txt.expired-cert.sig.json",
            certificate=exp_c, doc_version="EX-2026-114",
            signed_at=past + timedelta(days=5))
    sign_to("transcript_DU-2023-0457.csv", imp_k,
            "transcript_DU-2023-0457.csv.impostor.sig.json", public_record=imp_r)

    print("tampered cases ...")
    # (a) one character changed in the notice (09:00 -> 08:00)
    txt = open(os.path.join(DOCS, "exam_notice.txt"), encoding="utf-8").read()
    open(os.path.join(TAMP, "exam_notice.MODIFIED.txt"), "w", encoding="utf-8").write(
        txt.replace("09:00", "08:00"))
    # (b) one grade changed in the transcript (B+ -> A)
    t = open(os.path.join(DOCS, "transcript_DU-2023-0457.csv"), encoding="utf-8").read()
    open(os.path.join(TAMP, "transcript_DU-2023-0457.MODIFIED.csv"), "w", encoding="utf-8").write(
        t.replace("Numerical Analysis,3,B+", "Numerical Analysis,3,A"))
    # (c) one bit flipped in the PDF
    pdf = bytearray(open(os.path.join(DOCS, "degree_certificate_DU-2023-0457.pdf"), "rb").read())
    pdf[len(pdf) // 2] ^= 0x01
    open(os.path.join(TAMP, "degree_certificate.BITFLIP.pdf"), "wb").write(pdf)
    # (d) one bit flipped in the signature value
    sig = read_json(os.path.join(SIGS, "exam_notice.txt.sig.json"))
    raw = bytearray(b64d_strict(sig["signature_b64"])); raw[10] ^= 0x01
    sig["signature_b64"] = b64e(bytes(raw))
    write_json(os.path.join(TAMP, "exam_notice.txt.BITFLIP.sig.json"), sig)
    # (e) signed attribute edited (version renamed) without re-signing
    sig = read_json(os.path.join(SIGS, "transcript_DU-2023-0457.csv.sig.json"))
    sig["signed_attributes"]["document"]["version"] = "v4-final"
    write_json(os.path.join(TAMP, "transcript.EDITED-ATTRIBUTES.sig.json"), sig)
    # (f) attacker recomputes the hash for a modified document but cannot re-sign
    import hashlib
    sig = read_json(os.path.join(SIGS, "exam_notice.txt.sig.json"))
    mod = open(os.path.join(TAMP, "exam_notice.MODIFIED.txt"), "rb").read()
    sig["signed_attributes"]["document"]["sha256"] = hashlib.sha256(mod).hexdigest()
    write_json(os.path.join(TAMP, "exam_notice.RECOMPUTED-HASH.sig.json"), sig)
    # (g) malformed signature files
    open(os.path.join(TAMP, "empty.sig.json"), "w").close()
    open(os.path.join(TAMP, "not_json.sig.json"), "w").write("this is not a signature\n")
    full = open(os.path.join(SIGS, "exam_notice.txt.sig.json")).read()
    open(os.path.join(TAMP, "truncated.sig.json"), "w").write(full[: len(full) // 2])
    sig = read_json(os.path.join(SIGS, "exam_notice.txt.sig.json"))
    sig["signature_b64"] = "%%%not-base64%%%"
    write_json(os.path.join(TAMP, "bad_base64.sig.json"), sig)
    sig = read_json(os.path.join(SIGS, "exam_notice.txt.sig.json"))
    del sig["signature_b64"]
    write_json(os.path.join(TAMP, "missing_signature_field.sig.json"), sig)
    # (h) forged certificate: impostor copies the real controller cert but swaps in its own key
    forged = dict(coe_c)
    forged["subject_public_key_pem"] = imp_r["public_key_pem"]
    forged["subject_key_id"] = imp_r["key_id"]
    forged["subject_fingerprint_sha256"] = imp_r["fingerprint_sha256"]
    from dsigcert.signer import sign_document
    c = sign_document(open(os.path.join(DOCS, "exam_notice.txt"), "rb").read(),
                      "exam_notice.txt", imp_k, public_record=imp_r, doc_version="EX-2026-114")
    c["signed_attributes"]["signer"]["certificate_serial"] = None
    c["certificate"] = forged
    write_json(os.path.join(TAMP, "exam_notice.FORGED-CERT.sig.json"), c)

    with open(os.path.join(S, "PASSPHRASES_FOR_TESTING_ONLY.txt"), "w") as f:
        f.write("Synthetic classroom keys. These passphrases are PUBLIC test values.\n"
                f"Root CA         : {ROOT_PASS.decode()}\n"
                f"Issuing CA      : {INT_PASS.decode()}\n"
                f"All signer keys : {SIGNER_PASS.decode()}\n")
    print("done ->", S)


if __name__ == "__main__":
    main()
