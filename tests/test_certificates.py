"""Classroom trust model: chain, expiry, revocation, forged certificates (TP-6 support)."""
import copy
from datetime import timedelta

from conftest import BITS, DOC, IP, RP
from dsigcert.canonical import utc_now
from dsigcert.keys import generate_keypair, load_private_key, make_public_key_record, read_json
from dsigcert.pki import issue_signer_certificate, paths, revoke
from dsigcert.signer import sign_document
from dsigcert.trust import (USAGE_DOC_SIGNING, TrustStore, make_certificate)
from dsigcert.verifier import verify_with_truststore


def _new_signer(pki, **kw):
    key = generate_keypair(BITS)
    rec = make_public_key_record(key.public_key(), kw.pop("name", "Signer"), "Role")
    cert, _ = issue_signer_certificate(pki, IP, rec, **kw)
    return key, rec, cert


def test_chain_ok(store, signer):
    res = store.validate(signer["cert"])
    assert res.ok and res.code == "CHAIN_OK" and len(res.chain) == 3


def test_unknown_signer_rejected(store, other_key):
    s = sign_document(DOC, "t", other_key["key"], public_record=other_key["record"])
    r = verify_with_truststore(DOC, s, store)
    assert not r.valid and r.code == "UNKNOWN_SIGNER"


def test_same_name_different_key_is_not_trusted(store, signer):
    """A record claiming the same owner name gives no trust without a certificate."""
    imp = generate_keypair(BITS)
    rec = make_public_key_record(imp.public_key(), signer["record"]["owner"], "Controller")
    s = sign_document(DOC, "t", imp, public_record=rec)
    assert verify_with_truststore(DOC, s, store).code == "UNKNOWN_SIGNER"


def test_forged_certificate_rejected(store, signer):
    imp = generate_keypair(BITS)
    rec = make_public_key_record(imp.public_key(), "x", "y")
    forged = copy.deepcopy(signer["cert"])
    forged.update(subject_public_key_pem=rec["public_key_pem"], subject_key_id=rec["key_id"])
    s = sign_document(DOC, "t", imp, public_record=rec)
    s["certificate"] = forged
    r = verify_with_truststore(DOC, s, store)
    assert not r.valid and r.code == "CERT_SIGNATURE_INVALID"


def test_self_signed_certificate_not_trusted(store):
    k = generate_keypair(BITS)
    cert = make_certificate({"common_name": "Fake Root"}, k.public_key(), None, k,
                            is_ca=False, key_usage=[USAGE_DOC_SIGNING])
    s = sign_document(DOC, "t", k, certificate=cert)
    r = verify_with_truststore(DOC, s, store)
    assert not r.valid and r.code == "CHAIN_UNTRUSTED"


def test_certificate_from_untrusted_ca_rejected(store):
    ca = generate_keypair(BITS)
    ca_cert = make_certificate({"common_name": "Rogue CA"}, ca.public_key(), None, ca,
                               is_ca=True, key_usage=["cert-signing", "crl-signing"])
    k = generate_keypair(BITS)
    cert = make_certificate({"common_name": "Controller of Examinations"}, k.public_key(),
                            ca_cert, ca, is_ca=False, key_usage=[USAGE_DOC_SIGNING])
    s = sign_document(DOC, "t", k, certificate=cert)
    assert verify_with_truststore(DOC, s, store).code == "CHAIN_UNTRUSTED"


def test_expired_certificate_rejected(pki):
    key, rec, cert = _new_signer(pki, valid_days=10, not_before=utc_now() - timedelta(days=30))
    store = TrustStore.from_directory(paths(pki)["trust"])
    s = sign_document(DOC, "t", key, certificate=cert)
    assert verify_with_truststore(DOC, s, store).code == "CERT_EXPIRED"


def test_not_yet_valid_certificate_rejected(pki):
    key, rec, cert = _new_signer(pki, valid_days=10, not_before=utc_now() + timedelta(days=5))
    store = TrustStore.from_directory(paths(pki)["trust"])
    s = sign_document(DOC, "t", key, certificate=cert)
    assert verify_with_truststore(DOC, s, store).code == "CERT_EXPIRED"


def test_revoked_certificate_rejected(pki):
    key, rec, cert = _new_signer(pki, name="Leaving Officer")
    s = sign_document(DOC, "t", key, certificate=cert)
    store = TrustStore.from_directory(paths(pki)["trust"])
    assert verify_with_truststore(DOC, s, store).valid
    revoke(pki, IP, cert["serial"], "keyCompromise")
    store = TrustStore.from_directory(paths(pki)["trust"])
    r = verify_with_truststore(DOC, s, store)
    assert not r.valid and r.code == "CERT_REVOKED"


def test_tampered_crl_ignored_and_status_unknown(pki, signer):
    store = TrustStore.from_directory(paths(pki)["trust"])
    crl = store.crls[signer["cert"]["issuer_key_id"]]
    crl["revoked"] = []                     # attacker strips entries -> signature breaks
    crl["this_update"] = "2000-01-01T00:00:00Z"
    res = store.validate(signer["cert"])
    assert not res.ok and res.code == "REVOCATION_UNKNOWN"


def test_missing_crl_means_unknown(pki, signer):
    store = TrustStore.from_directory(paths(pki)["trust"])
    store.crls.clear()
    assert store.validate(signer["cert"]).code == "REVOCATION_UNKNOWN"


def test_wrong_key_usage_rejected(pki):
    key = generate_keypair(BITS)
    rec = make_public_key_record(key.public_key(), "Web Server", "tls")
    cert, _ = issue_signer_certificate(pki, IP, rec, usage=("tls-server",))
    store = TrustStore.from_directory(paths(pki)["trust"])
    s = sign_document(DOC, "t", key, certificate=cert)
    assert verify_with_truststore(DOC, s, store).code == "CERT_WRONG_USAGE"


def test_end_entity_cannot_issue_certificates(pki, signer):
    import pytest
    k = generate_keypair(BITS)
    with pytest.raises(ValueError):
        make_certificate({"common_name": "x"}, k.public_key(), signer["cert"], signer["key"],
                         is_ca=False, key_usage=[USAGE_DOC_SIGNING])


def test_modified_certificate_subject_rejected(store, signer):
    s = sign_document(DOC, "t", signer["key"], certificate=signer["cert"])
    cert = copy.deepcopy(signer["cert"])
    cert["subject"]["role"] = "Vice Chancellor"          # privilege escalation attempt
    store.certificates[cert["subject_key_id"]] = cert
    assert verify_with_truststore(DOC, s, store).code == "CERT_SIGNATURE_INVALID"


def test_ca_private_keys_are_encrypted(pki):
    import pytest
    from dsigcert.keys import WrongPassphrase
    with pytest.raises(WrongPassphrase):
        load_private_key(paths(pki)["root_key"], b"wrong-passphrase")
    assert load_private_key(paths(pki)["root_key"], RP)


def test_trust_folder_contains_no_private_keys(pki):
    import os
    for dirpath, _, files in os.walk(paths(pki)["trust"]):
        for f in files:
            assert b"PRIVATE KEY" not in open(os.path.join(dirpath, f), "rb").read()
    assert read_json(paths(pki)["root_cert"])["is_ca"] is True
