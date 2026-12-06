"""Signing workflow: detached signature container (.sig.json).

What is signed
--------------
We do not sign the raw document directly; we sign a small canonical
"signed attributes" object (the same idea as CMS/PKCS#7 signed attributes):

    signed_attributes = {
        format, algorithm,
        document: {filename, size, sha256, version},
        signer:   {key_id, common_name, role, certificate_serial},
        signed_at_utc            # claimed by signer, NOT a trusted timestamp
    }
    sigma = RSA-PSS-Sign(sk, canonical_json(signed_attributes))

Because SHA-256(document bytes) is inside the signed attributes, changing
even one byte of the document changes the hash and breaks verification;
and the metadata (version, signer label, time) is protected too.
"""
import os

from .canonical import b64e, canonical_json, sha256_hex, to_iso, utc_now
from .keys import ALGORITHM, key_id, rsa_pss_sign

FORMAT = "DSCV-SIG/1"
MAX_DOCUMENT_BYTES = 50 * 1024 * 1024


def build_signed_attributes(doc_bytes: bytes, filename: str, signer: dict,
                            doc_version: str = "v1", signed_at=None) -> dict:
    return {
        "format": FORMAT,
        "algorithm": ALGORITHM,
        "document": {
            "filename": os.path.basename(filename),
            "size": len(doc_bytes),
            "sha256": sha256_hex(doc_bytes),
            "version": doc_version,
        },
        "signer": signer,
        "signed_at_utc": to_iso(signed_at or utc_now()),
    }


def sign_document(doc_bytes: bytes, filename: str, private_key, *,
                  certificate: dict = None, public_record: dict = None,
                  doc_version: str = "v1", signed_at=None) -> dict:
    """Return a detached signature container (a dict, saved as JSON)."""
    if len(doc_bytes) > MAX_DOCUMENT_BYTES:
        raise ValueError("document too large")
    kid = key_id(private_key.public_key())
    if certificate is not None:
        if certificate["subject_key_id"] != kid:
            raise ValueError("private key does not match the signer certificate")
        signer = {
            "key_id": kid,
            "common_name": certificate["subject"].get("common_name", ""),
            "role": certificate["subject"].get("role", ""),
            "certificate_serial": certificate["serial"],
        }
    elif public_record is not None:
        if public_record["key_id"] != kid:
            raise ValueError("private key does not match the public-key record")
        signer = {"key_id": kid, "common_name": public_record.get("owner", ""),
                  "role": public_record.get("role", ""), "certificate_serial": None}
    else:
        signer = {"key_id": kid, "common_name": "", "role": "", "certificate_serial": None}

    attrs = build_signed_attributes(doc_bytes, filename, signer, doc_version, signed_at)
    signature = rsa_pss_sign(private_key, canonical_json(attrs))
    container = {"signed_attributes": attrs, "signature_b64": b64e(signature)}
    if certificate is not None:
        container["certificate"] = certificate   # convenience copy; NOT trusted by itself
    return container


def sign_file(path: str, private_key, **kw) -> dict:
    if os.path.getsize(path) > MAX_DOCUMENT_BYTES:
        raise ValueError("document too large")
    with open(path, "rb") as fh:
        data = fh.read()
    return sign_document(data, path, private_key, **kw)
