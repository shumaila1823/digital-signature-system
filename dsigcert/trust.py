"""CLASSROOM TRUST MODEL: certificate records, chain building, revocation.

!! This is a teaching model, not a production PKI. !!

It reproduces the *ideas* of X.509 / RFC 5280 in small readable JSON:

    Root CA (self-signed, pinned by the verifier as a trust anchor)
      └── Intermediate CA (e.g. "Examinations Office CA")
            └── End-entity signer (e.g. "Controller of Examinations")

A certificate record binds: subject name/role  <->  public key  <->
validity period  <->  allowed key usage, and is signed by the issuer with
RSA-PSS over its canonical JSON ("to-be-signed" part).

A Certificate Revocation List (CRL) is a list of revoked serial numbers,
also signed by the issuing CA.

Production systems would use real X.509 certificates, OCSP / CRL
distribution points, hardware-protected CA keys, audited enrollment and
identity-proofing procedures. None of those are simulated here.
"""
import os
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from .canonical import b64d_strict, b64e, canonical_json, from_iso, to_iso, utc_now
from .keys import (ALGORITHM, fingerprint, key_id, load_public_pem, public_pem,
                   read_json, rsa_pss_sign, rsa_pss_verify)

CERT_TYPE = "classroom-certificate"
CRL_TYPE = "classroom-crl"
USAGE_DOC_SIGNING = "document-signing"
USAGE_CERT_SIGNING = "cert-signing"
USAGE_CRL_SIGNING = "crl-signing"
MAX_CHAIN_DEPTH = 4

CERT_FIELDS = ("cert_type", "version", "serial", "subject", "subject_key_id",
               "subject_public_key_pem", "issuer", "issuer_key_id",
               "not_before", "not_after", "is_ca", "key_usage",
               "signature_algorithm")


def _tbs(obj: dict) -> bytes:
    """The 'to-be-signed' bytes: everything except the signature itself."""
    return canonical_json({k: v for k, v in obj.items() if k != "signature_b64"})


def new_serial() -> str:
    return secrets.token_hex(8)


# ------------------------------------------------------------ issuance
def make_certificate(subject: dict, subject_public_key, issuer_cert,
                     issuer_private_key, *, is_ca: bool, key_usage: list,
                     valid_days: int = 365, not_before: datetime = None,
                     serial: str = None) -> dict:
    """Issue a certificate. If issuer_cert is None the cert is self-signed."""
    nb = not_before or utc_now()
    na = nb + timedelta(days=valid_days)
    if issuer_cert is None:                       # self-signed root
        issuer_name = subject
        issuer_kid = key_id(subject_public_key)
        if key_id(issuer_private_key.public_key()) != issuer_kid:
            raise ValueError("self-signed cert: private key does not match")
    else:
        if not issuer_cert.get("is_ca") or USAGE_CERT_SIGNING not in issuer_cert["key_usage"]:
            raise ValueError("issuer certificate is not allowed to sign certificates")
        if key_id(issuer_private_key.public_key()) != issuer_cert["subject_key_id"]:
            raise ValueError("issuer private key does not match issuer certificate")
        issuer_name = issuer_cert["subject"]
        issuer_kid = issuer_cert["subject_key_id"]
    cert = {
        "cert_type": CERT_TYPE,
        "version": 1,
        "serial": serial or new_serial(),
        "subject": subject,
        "subject_key_id": key_id(subject_public_key),
        "subject_fingerprint_sha256": fingerprint(subject_public_key),
        "subject_public_key_pem": public_pem(subject_public_key),
        "issuer": issuer_name,
        "issuer_key_id": issuer_kid,
        "not_before": to_iso(nb),
        "not_after": to_iso(na),
        "is_ca": bool(is_ca),
        "key_usage": list(key_usage),
        "signature_algorithm": ALGORITHM,
        "notice": "CLASSROOM TRUST MODEL - not a real certificate",
    }
    cert["signature_b64"] = b64e(rsa_pss_sign(issuer_private_key, _tbs(cert)))
    return cert


def make_crl(issuer_cert, issuer_private_key, revoked: list,
             next_update_days: int = 365) -> dict:
    """revoked: list of {"serial", "revoked_at", "reason"}."""
    if USAGE_CRL_SIGNING not in issuer_cert["key_usage"]:
        raise ValueError("issuer is not allowed to sign CRLs")
    now = utc_now()
    crl = {
        "crl_type": CRL_TYPE,
        "issuer": issuer_cert["subject"],
        "issuer_key_id": issuer_cert["subject_key_id"],
        "this_update": to_iso(now),
        "next_update": to_iso(now + timedelta(days=next_update_days)),
        "revoked": sorted(revoked, key=lambda r: r["serial"]),
        "signature_algorithm": ALGORITHM,
        "notice": "CLASSROOM TRUST MODEL - simulated revocation list",
    }
    crl["signature_b64"] = b64e(rsa_pss_sign(issuer_private_key, _tbs(crl)))
    return crl


# ---------------------------------------------------------- verification
def check_cert_structure(cert) -> None:
    if not isinstance(cert, dict) or cert.get("cert_type") != CERT_TYPE:
        raise ValueError("not a classroom certificate record")
    for f in CERT_FIELDS + ("signature_b64",):
        if f not in cert:
            raise ValueError(f"certificate missing field '{f}'")
    if cert["signature_algorithm"] != ALGORITHM:
        raise ValueError("unsupported certificate signature algorithm")
    if not isinstance(cert["key_usage"], list):
        raise ValueError("key_usage must be a list")
    pk = load_public_pem(cert["subject_public_key_pem"])
    if key_id(pk) != cert["subject_key_id"]:
        raise ValueError("certificate subject_key_id does not match its public key")


def cert_signature_ok(cert: dict, issuer_public_key) -> bool:
    try:
        sig = b64d_strict(cert["signature_b64"])
    except ValueError:
        return False
    return rsa_pss_verify(issuer_public_key, _tbs(cert), sig)


def crl_signature_ok(crl: dict, issuer_public_key) -> bool:
    try:
        sig = b64d_strict(crl["signature_b64"])
    except (ValueError, KeyError):
        return False
    return rsa_pss_verify(issuer_public_key, _tbs(crl), sig)


@dataclass
class ChainResult:
    ok: bool
    code: str
    message: str
    chain: list = field(default_factory=list)   # [end-entity, ..., root]


class TrustStore:
    """A simulated trusted-key directory.

    * anchors      - pinned root certificates (the verifier's trust anchors,
                     obtained out-of-band, e.g. installed with the software)
    * certificates - intermediate and end-entity certificates (the directory)
    * crls         - revocation lists, one per issuing CA
    """

    def __init__(self):
        self.anchors = {}        # key_id -> cert
        self.certificates = {}   # key_id -> cert
        self.crls = {}           # issuer_key_id -> crl

    # ---- loading
    @classmethod
    def from_directory(cls, path: str) -> "TrustStore":
        """Layout: <path>/anchors/*.json, <path>/certs/*.json, <path>/crl/*.json"""
        ts = cls()
        for sub, adder in (("anchors", ts.add_anchor), ("certs", ts.add_certificate),
                           ("crl", ts.add_crl)):
            d = os.path.join(path, sub)
            if os.path.isdir(d):
                for name in sorted(os.listdir(d)):
                    if name.endswith(".json"):
                        adder(read_json(os.path.join(d, name)))
        return ts

    def add_anchor(self, cert: dict):
        check_cert_structure(cert)
        pk = load_public_pem(cert["subject_public_key_pem"])
        if cert["issuer_key_id"] != cert["subject_key_id"] or not cert_signature_ok(cert, pk):
            raise ValueError("trust anchor must be a valid self-signed certificate")
        self.anchors[cert["subject_key_id"]] = cert

    def add_certificate(self, cert: dict):
        check_cert_structure(cert)
        self.certificates[cert["subject_key_id"]] = cert

    def add_crl(self, crl: dict):
        if not isinstance(crl, dict) or crl.get("crl_type") != CRL_TYPE:
            raise ValueError("not a classroom CRL")
        self.crls[crl["issuer_key_id"]] = crl

    def lookup(self, kid: str):
        return self.certificates.get(kid) or self.anchors.get(kid)

    # ---- revocation
    def _revocation_status(self, cert: dict, issuer_cert: dict, at: datetime):
        """Returns (revoked: bool|None, info). None means 'status unknown'."""
        crl = self.crls.get(cert["issuer_key_id"])
        if crl is None:
            return None, "no CRL available from issuer"
        issuer_pk = load_public_pem(issuer_cert["subject_public_key_pem"])
        if not crl_signature_ok(crl, issuer_pk):
            return None, "CRL signature invalid - CRL ignored"
        if USAGE_CRL_SIGNING not in issuer_cert["key_usage"]:
            return None, "issuer not authorised to sign CRLs"
        for entry in crl.get("revoked", []):
            if entry.get("serial") == cert["serial"]:
                revoked_at = from_iso(entry["revoked_at"])
                if revoked_at <= at:
                    return True, f"revoked at {entry['revoked_at']} ({entry.get('reason', 'unspecified')})"
        if from_iso(crl["next_update"]) < at:
            return None, "CRL is out of date"
        return False, "not revoked"

    # ---- chain validation
    def validate(self, end_entity: dict, usage: str = USAGE_DOC_SIGNING,
                 at: datetime = None) -> ChainResult:
        at = at or utc_now()
        try:
            check_cert_structure(end_entity)
        except ValueError as exc:
            return ChainResult(False, "CERT_MALFORMED", str(exc))
        if usage not in end_entity["key_usage"]:
            return ChainResult(False, "CERT_WRONG_USAGE",
                               f"certificate is not authorised for '{usage}'")
        chain = [end_entity]
        cert = end_entity
        for _ in range(MAX_CHAIN_DEPTH):
            # validity period
            if not (from_iso(cert["not_before"]) <= at <= from_iso(cert["not_after"])):
                return ChainResult(False, "CERT_EXPIRED",
                                   f"certificate {cert['serial']} ({cert['subject'].get('common_name')}) "
                                   f"is outside its validity period "
                                   f"{cert['not_before']} .. {cert['not_after']}", chain)
            # reached a pinned anchor?
            if cert["subject_key_id"] in self.anchors and \
                    cert == self.anchors[cert["subject_key_id"]]:
                return ChainResult(True, "CHAIN_OK",
                                   "chain verified up to pinned root: "
                                   + " <- ".join(c["subject"].get("common_name", "?") for c in reversed(chain)),
                                   chain)
            issuer = self.lookup(cert["issuer_key_id"])
            if issuer is None:
                return ChainResult(False, "CHAIN_UNTRUSTED",
                                   "issuer certificate not found in the trusted directory", chain)
            if issuer["subject_key_id"] == cert["subject_key_id"]:
                return ChainResult(False, "CHAIN_UNTRUSTED",
                                   "self-signed certificate that is not a pinned trust anchor", chain)
            if not issuer.get("is_ca") or USAGE_CERT_SIGNING not in issuer["key_usage"]:
                return ChainResult(False, "CHAIN_INVALID",
                                   "issuer is not a CA allowed to sign certificates", chain)
            issuer_pk = load_public_pem(issuer["subject_public_key_pem"])
            if not cert_signature_ok(cert, issuer_pk):
                return ChainResult(False, "CERT_SIGNATURE_INVALID",
                                   f"certificate {cert['serial']} has an invalid issuer signature "
                                   "(forged or modified certificate)", chain)
            revoked, info = self._revocation_status(cert, issuer, at)
            if revoked:
                return ChainResult(False, "CERT_REVOKED",
                                   f"certificate {cert['serial']} {info}", chain)
            if revoked is None:
                return ChainResult(False, "REVOCATION_UNKNOWN",
                                   f"revocation status of {cert['serial']} unknown: {info}", chain)
            chain.append(issuer)
            cert = issuer
        return ChainResult(False, "CHAIN_TOO_LONG", "certificate chain too long", chain)
