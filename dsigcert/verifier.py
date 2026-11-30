"""Verification workflow.

Two separate questions are answered and reported separately:

1. MATHEMATICAL VERIFICATION  - Verify(pk, M, sigma) in {accept, reject}
   * the signature container is well formed,
   * SHA-256(exact document bytes) equals the hash inside the signed attributes,
   * the RSA-PSS signature over the signed attributes verifies under pk.

2. TRUST / IDENTITY (classroom trust model)
   * does pk really belong to the named official?  -> certificate chain to a
     pinned root, validity period, key usage, revocation (CRL).

A document is reported VALID only if both succeed. A mathematically valid
signature with an unknown/uncertified key is NOT reported as valid.
Even VALID never proves real-world intent or legal authorisation.
"""
import json
import re
from dataclasses import dataclass, field

from .canonical import b64d_strict, canonical_json, from_iso, sha256_hex
from .keys import ALGORITHM, key_id, load_public_key_record, load_public_pem, rsa_pss_verify
from .signer import FORMAT
from .trust import TrustStore, USAGE_DOC_SIGNING

MAX_CONTAINER_BYTES = 200_000
HEX64 = re.compile(r"^[0-9a-f]{64}$")
HEX16 = re.compile(r"^[0-9a-f]{16}$")


class MalformedSignature(ValueError):
    pass


@dataclass
class VerificationReport:
    valid: bool = False                 # overall verdict
    code: str = "NOT_CHECKED"           # primary reason code
    message: str = ""
    signature_valid: bool = False       # mathematical result only
    document_hash_matches: bool = False
    trust_code: str = "NOT_CHECKED"
    signer: dict = field(default_factory=dict)
    document: dict = field(default_factory=dict)
    checks: list = field(default_factory=list)   # (name, passed, detail)

    def add(self, name, passed, detail=""):
        self.checks.append((name, passed, detail))

    def to_dict(self):
        return {"valid": self.valid, "code": self.code, "message": self.message,
                "signature_valid": self.signature_valid,
                "document_hash_matches": self.document_hash_matches,
                "trust_code": self.trust_code, "signer": self.signer,
                "document": self.document,
                "checks": [{"check": n, "passed": p, "detail": d} for n, p, d in self.checks]}

    def pretty(self) -> str:
        lines = []
        verdict = "VALID" if self.valid else "INVALID"
        lines.append(f"RESULT: {verdict}  [{self.code}]")
        lines.append(f"  {self.message}")
        if self.signer:
            lines.append(f"  Signer claimed : {self.signer.get('common_name')} "
                         f"({self.signer.get('role')}), key_id {self.signer.get('key_id')}")
        if self.document:
            lines.append(f"  Document       : {self.document.get('filename')} "
                         f"version {self.document.get('version')}, {self.document.get('size')} bytes")
        lines.append("  Checks:")
        for n, p, d in self.checks:
            mark = "PASS" if p else ("----" if p is None else "FAIL")
            lines.append(f"   [{mark}] {n}" + (f" - {d}" if d else ""))
        lines.append("  Note: a valid signature shows integrity and possession of the signing")
        lines.append("  key. It does not by itself prove real-world identity, intent or authority.")
        return "\n".join(lines)


# ------------------------------------------------------------- parsing
def parse_container(raw) -> dict:
    """Accepts bytes/str/dict and validates the container schema strictly."""
    if isinstance(raw, (bytes, bytearray)):
        if len(raw) == 0:
            raise MalformedSignature("signature file is empty")
        if len(raw) > MAX_CONTAINER_BYTES:
            raise MalformedSignature("signature file is too large")
        try:
            raw = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise MalformedSignature("signature file is not UTF-8 text") from None
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise MalformedSignature(f"signature file is not valid JSON ({exc.msg})") from None
    c = raw
    if not isinstance(c, dict):
        raise MalformedSignature("signature container must be a JSON object")
    attrs = c.get("signed_attributes")
    if not isinstance(attrs, dict):
        raise MalformedSignature("missing 'signed_attributes'")
    if "signature_b64" not in c:
        raise MalformedSignature("missing 'signature_b64'")
    if attrs.get("format") != FORMAT:
        raise MalformedSignature(f"unsupported container format {attrs.get('format')!r}")
    if attrs.get("algorithm") != ALGORITHM:
        raise MalformedSignature(f"unsupported algorithm {attrs.get('algorithm')!r}")
    doc = attrs.get("document")
    if not isinstance(doc, dict) or not isinstance(doc.get("sha256"), str) \
            or not HEX64.match(doc["sha256"]) or not isinstance(doc.get("size"), int):
        raise MalformedSignature("document section missing or malformed")
    signer = attrs.get("signer")
    if not isinstance(signer, dict) or not isinstance(signer.get("key_id"), str) \
            or not HEX16.match(signer["key_id"]):
        raise MalformedSignature("signer section missing or malformed")
    try:
        from_iso(attrs.get("signed_at_utc"))
    except (ValueError, TypeError):
        raise MalformedSignature("signed_at_utc missing or malformed") from None
    try:
        sig = b64d_strict(c["signature_b64"])
    except ValueError as exc:
        raise MalformedSignature(f"signature is not valid base64 ({exc})") from None
    if len(sig) == 0:
        raise MalformedSignature("signature is empty")
    c = dict(c)
    c["_signature_bytes"] = sig
    return c


# --------------------------------------------------------- core checks
def _math_checks(report, doc_bytes, container, public_key):
    attrs = container["signed_attributes"]
    sig = container["_signature_bytes"]

    # (a) document hash
    actual = sha256_hex(doc_bytes)
    report.document_hash_matches = (actual == attrs["document"]["sha256"]
                                    and len(doc_bytes) == attrs["document"]["size"])
    report.add("Document SHA-256 matches signed hash", report.document_hash_matches,
               "" if report.document_hash_matches else
               f"signed {attrs['document']['sha256'][:16]}..., actual {actual[:16]}...")

    # (b) key id
    kid_ok = key_id(public_key) == attrs["signer"]["key_id"]
    report.add("Verification key id matches signer key id", kid_ok,
               "" if kid_ok else f"signature names {attrs['signer']['key_id']}, "
                                 f"key supplied is {key_id(public_key)}")

    # (c) signature length + RSA-PSS
    expected_len = (public_key.key_size + 7) // 8
    if len(sig) != expected_len:
        report.signature_valid = False
        report.add("RSA-PSS signature verifies", False,
                   f"signature length {len(sig)} bytes, expected {expected_len}")
    else:
        report.signature_valid = rsa_pss_verify(public_key, canonical_json(attrs), sig)
        report.add("RSA-PSS signature verifies", report.signature_valid)

    if not report.signature_valid:
        report.code = "WRONG_KEY" if not kid_ok else "SIGNATURE_INVALID"
        report.message = ("signature does not verify with the supplied public key"
                          if not kid_ok else
                          "signature or signed attributes have been altered (or forged)")
        return False
    if not report.document_hash_matches:
        report.code = "DOCUMENT_MODIFIED"
        report.message = "the document bytes differ from the document that was signed"
        return False
    return True


def _start(doc_bytes, sig_raw):
    report = VerificationReport()
    try:
        container = parse_container(sig_raw)
        report.add("Signature container well-formed", True)
    except MalformedSignature as exc:
        report.add("Signature container well-formed", False, str(exc))
        report.code, report.message = "MALFORMED_SIGNATURE", str(exc)
        return report, None
    if doc_bytes is None:
        report.code, report.message = "MISSING_DOCUMENT", "no document supplied"
        return report, None
    report.signer = container["signed_attributes"]["signer"]
    report.document = container["signed_attributes"]["document"]
    return report, container


# --------------------------------------------------------- public API
def verify_with_public_key(doc_bytes, sig_raw, public_key) -> VerificationReport:
    """Mathematical verification only (no identity claim at all)."""
    report, container = _start(doc_bytes, sig_raw)
    if container is None:
        return report
    if _math_checks(report, doc_bytes, container, public_key):
        report.valid = True
        report.code = "VALID_MATH_ONLY"
        report.trust_code = "NOT_CHECKED"
        report.message = ("signature is mathematically valid for this key; "
                          "key ownership was NOT checked")
    return report


def verify_with_record(doc_bytes, sig_raw, record: dict) -> VerificationReport:
    """Verify against a plain public-key record (key id + owner label)."""
    try:
        pk = load_public_key_record(record)
    except ValueError as exc:
        r = VerificationReport(code="BAD_KEY_RECORD", message=str(exc))
        r.add("Public-key record valid", False, str(exc))
        return r
    report = verify_with_public_key(doc_bytes, sig_raw, pk)
    if report.valid:
        report.code = "VALID_KEY_RECORD"
        report.trust_code = "KEY_RECORD_ONLY"
        report.message = (f"signature valid for key {record['key_id']} labelled "
                          f"'{record['owner']}'. The label is only as trustworthy as "
                          "the way you obtained this record (no certificate checked).")
    return report


def verify_with_truststore(doc_bytes, sig_raw, store: TrustStore, at=None) -> VerificationReport:
    """Full verification: maths + classroom certificate chain + revocation."""
    report, container = _start(doc_bytes, sig_raw)
    if container is None:
        return report
    kid = container["signed_attributes"]["signer"]["key_id"]

    cert = store.certificates.get(kid)
    source = "trusted directory"
    if cert is None and isinstance(container.get("certificate"), dict):
        cert = container["certificate"]          # will be chain-validated below
        source = "embedded in signature (validated against pinned root)"
    if cert is None or cert.get("subject_key_id") != kid:
        report.add("Signer certificate found", False, f"no certificate for key id {kid}")
        report.code, report.trust_code = "UNKNOWN_SIGNER", "UNKNOWN_SIGNER"
        report.message = "signer's key is not enrolled in the trusted directory"
        return report
    report.add("Signer certificate found", True, source)

    try:
        pk = load_public_pem(cert["subject_public_key_pem"])
    except ValueError as exc:
        report.add("Certificate public key loads", False, str(exc))
        report.code = report.trust_code = "CERT_MALFORMED"
        report.message = str(exc)
        return report

    if not _math_checks(report, doc_bytes, container, pk):
        return report

    ser = container["signed_attributes"]["signer"].get("certificate_serial")
    if ser and ser != cert.get("serial"):
        report.add("Certificate serial matches signed attributes", False,
                   f"signed {ser}, found {cert.get('serial')}")
        report.code = report.trust_code = "CERT_MISMATCH"
        report.message = "the certificate does not match the one named at signing time"
        return report

    # validity is evaluated at verification time (no trusted timestamp)
    chain = store.validate(cert, USAGE_DOC_SIGNING, at=at)
    report.add("Certificate chain / validity / revocation", chain.ok, chain.message)
    report.trust_code = chain.code
    if not chain.ok:
        report.code, report.message = chain.code, chain.message
        return report
    subj = cert["subject"]
    report.valid = True
    report.code = "VALID"
    report.message = (f"signed by '{subj.get('common_name')}' ({subj.get('role')}, "
                      f"{subj.get('organization')}); {chain.message}")
    return report


def verify_files(doc_path, sig_path, *, store=None, record=None, public_key=None, at=None):
    with open(doc_path, "rb") as fh:
        doc = fh.read()
    with open(sig_path, "rb") as fh:
        sig = fh.read(MAX_CONTAINER_BYTES + 1)
    if store is not None:
        return verify_with_truststore(doc, sig, store, at=at)
    if record is not None:
        return verify_with_record(doc, sig, record)
    return verify_with_public_key(doc, sig, public_key)
