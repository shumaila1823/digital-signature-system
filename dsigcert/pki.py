"""Helpers that manage a classroom PKI directory on disk.

    <pki>/
      private/            CA private keys (encrypted)  - CA side only, never shared
      ca_state.json       revocation bookkeeping
      trust/              <- this folder is what verifiers receive
        anchors/root_ca.json
        certs/intermediate_ca.json, <signer>.json ...
        crl/root_ca.crl.json, intermediate_ca.crl.json
"""
import os
import re

from .canonical import to_iso, utc_now
from .keys import (generate_keypair, load_private_key, read_json, save_private_key,
                   write_json, DEFAULT_KEY_BITS)
from .trust import (USAGE_CERT_SIGNING, USAGE_CRL_SIGNING, USAGE_DOC_SIGNING,
                    make_certificate, make_crl)


def slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_") or "key"


def paths(pki):
    return {
        "root_key": os.path.join(pki, "private", "root_ca.key.pem"),
        "int_key": os.path.join(pki, "private", "intermediate_ca.key.pem"),
        "state": os.path.join(pki, "ca_state.json"),
        "root_cert": os.path.join(pki, "trust", "anchors", "root_ca.json"),
        "int_cert": os.path.join(pki, "trust", "certs", "intermediate_ca.json"),
        "certs": os.path.join(pki, "trust", "certs"),
        "root_crl": os.path.join(pki, "trust", "crl", "root_ca.crl.json"),
        "int_crl": os.path.join(pki, "trust", "crl", "intermediate_ca.crl.json"),
        "trust": os.path.join(pki, "trust"),
    }


def init_pki(pki, organization, root_pass: bytes, int_pass: bytes,
             int_name="Examinations Office CA", bits=DEFAULT_KEY_BITS):
    P = paths(pki)
    root_key = generate_keypair(bits)
    root_subject = {"common_name": f"{organization} Classroom Root CA",
                    "organization": organization, "role": "Root Certification Authority"}
    root = make_certificate(root_subject, root_key.public_key(), None, root_key,
                            is_ca=True, key_usage=[USAGE_CERT_SIGNING, USAGE_CRL_SIGNING],
                            valid_days=3650)
    int_key = generate_keypair(bits)
    int_subject = {"common_name": int_name, "organization": organization,
                   "role": "Issuing Certification Authority"}
    inter = make_certificate(int_subject, int_key.public_key(), root, root_key,
                             is_ca=True, key_usage=[USAGE_CERT_SIGNING, USAGE_CRL_SIGNING],
                             valid_days=1825)
    save_private_key(root_key, P["root_key"], root_pass)
    save_private_key(int_key, P["int_key"], int_pass)
    write_json(P["root_cert"], root)
    write_json(P["int_cert"], inter)
    write_json(P["state"], {"revoked": {root["subject_key_id"]: [],
                                        inter["subject_key_id"]: []}})
    write_json(P["root_crl"], make_crl(root, root_key, []))
    write_json(P["int_crl"], make_crl(inter, int_key, []))
    return root, inter


def issue_signer_certificate(pki, int_pass: bytes, record: dict, valid_days=365,
                             not_before=None, usage=(USAGE_DOC_SIGNING,)):
    from .keys import load_public_key_record
    P = paths(pki)
    inter = read_json(P["int_cert"])
    int_key = load_private_key(P["int_key"], int_pass)
    pk = load_public_key_record(record)
    subject = {"common_name": record["owner"], "role": record.get("role", ""),
               "organization": record.get("organization", "") or inter["subject"]["organization"]}
    cert = make_certificate(subject, pk, inter, int_key, is_ca=False,
                            key_usage=list(usage), valid_days=valid_days,
                            not_before=not_before)
    out = os.path.join(P["certs"], f"{slug(record['owner'])}_{cert['subject_key_id']}.json")
    write_json(out, cert)
    return cert, out


def revoke(pki, int_pass: bytes, serial: str, reason="keyCompromise", revoked_at=None):
    P = paths(pki)
    inter = read_json(P["int_cert"])
    int_key = load_private_key(P["int_key"], int_pass)
    state = read_json(P["state"])
    lst = state["revoked"].setdefault(inter["subject_key_id"], [])
    if not any(e["serial"] == serial for e in lst):
        lst.append({"serial": serial, "reason": reason,
                    "revoked_at": to_iso(revoked_at or utc_now())})
    write_json(P["state"], state)
    crl = make_crl(inter, int_key, lst)
    write_json(P["int_crl"], crl)
    return crl


def refresh_crls(pki, root_pass: bytes, int_pass: bytes):
    """Re-issue both CRLs (CRLs expire - next_update - and must be refreshed)."""
    P = paths(pki)
    state = read_json(P["state"])
    root, inter = read_json(P["root_cert"]), read_json(P["int_cert"])
    write_json(P["root_crl"], make_crl(root, load_private_key(P["root_key"], root_pass),
                                       state["revoked"].get(root["subject_key_id"], [])))
    write_json(P["int_crl"], make_crl(inter, load_private_key(P["int_key"], int_pass),
                                      state["revoked"].get(inter["subject_key_id"], [])))
