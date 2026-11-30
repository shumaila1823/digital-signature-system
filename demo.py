"""Narrated end-to-end demonstration (for the live/recorded demo).

    python demo.py

Uses the shipped samples. Each step prints what is being shown and the result.
"""
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)

from dsigcert.keys import load_private_key, read_json  # noqa: E402
from dsigcert.signer import sign_document  # noqa: E402
from dsigcert.trust import TrustStore  # noqa: E402
from dsigcert.verifier import verify_with_record, verify_with_truststore  # noqa: E402

S = os.path.join(ROOT, "samples")
store = TrustStore.from_directory(os.path.join(S, "pki", "trust"))


def step(title):
    print("\n" + "=" * 72 + f"\n{title}\n" + "=" * 72)


def show(r):
    print(r.pretty())


doc_path = os.path.join(S, "documents", "exam_notice.txt")
doc = open(doc_path, "rb").read()
cert = next(c for c in store.certificates.values()
            if c["subject"]["common_name"] == "Controller of Examinations")

step("1. Controller of Examinations signs the exam notice (RSA-PSS, SHA-256)")
key = load_private_key(os.path.join(S, "keys", "controller_of_examinations.key.pem"),
                       b"demo-signer-pass")
sig = sign_document(doc, "exam_notice.txt", key, certificate=cert, doc_version="EX-2026-114")
print("signed attributes:", sig["signed_attributes"]["document"])
print("signature (first 48 base64 chars):", sig["signature_b64"][:48], "...")

step("2. Verifier checks document + signature against the trusted directory")
show(verify_with_truststore(doc, sig, store))

step("3. Someone changes the exam time 09:00 -> 08:00 (one character)")
show(verify_with_truststore(doc.replace(b"09:00", b"08:00"), sig, store))

step("4. One bit of the signature is flipped")
import base64  # noqa: E402
raw = bytearray(base64.b64decode(sig["signature_b64"])); raw[5] ^= 1
show(verify_with_truststore(doc, dict(sig, signature_b64=base64.b64encode(raw).decode()), store))

step("5. Verification with the WRONG public key (Registrar's record)")
show(verify_with_record(doc, sig, read_json(os.path.join(S, "keys", "registrar.pub.json"))))

step("6. Impostor: own key, but a record that copies the Controller's name")
imp = load_private_key(os.path.join(S, "keys", "impostor_unenrolled.key.pem"), b"demo-signer-pass")
imp_rec = read_json(os.path.join(S, "keys", "impostor_unenrolled.pub.json"))
fake = sign_document(doc.replace(b"09:00", b"08:00"), "exam_notice.txt", imp, public_record=imp_rec)
print("-> with ONLY the impostor's self-made record, maths says:")
show(verify_with_record(doc.replace(b"09:00", b"08:00"), fake, imp_rec))
print("\n-> with the trusted directory (certificates):")
show(verify_with_truststore(doc.replace(b"09:00", b"08:00"), fake, store))

step("7. Signer whose certificate was revoked")
show(verify_with_truststore(doc, read_json(os.path.join(
    S, "signatures", "exam_notice.txt.revoked-signer.sig.json")), store))

step("8. Missing / malformed signature file")
show(verify_with_truststore(doc, b"", store))

print("\nDemo complete. Run 'python -m dsigcert elgamal-demo' for the ElGamal comparison "
      "and k-reuse attack.")
