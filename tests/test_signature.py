"""Minimum Test Plan from the project brief (TP-1 .. TP-5) plus extra cases."""
import copy
import json

from conftest import DOC
from dsigcert.canonical import b64d_strict, b64e
from dsigcert.keys import key_id, rsa_pss_sign, rsa_pss_verify
from dsigcert.signer import sign_document
from dsigcert.verifier import (verify_with_public_key, verify_with_record,
                               verify_with_truststore)


def test_tp1_correct_document_and_signature_verify(signed, store):
    """TP-1: correct document and signature verify successfully."""
    r = verify_with_truststore(DOC, signed, store)
    assert r.valid and r.code == "VALID"
    assert r.signature_valid and r.document_hash_matches


def test_tp2_one_byte_modified_document_rejected(signed, store):
    """TP-2: modified document (one character) is rejected."""
    modified = DOC.replace(b": A", b": B")
    r = verify_with_truststore(modified, signed, store)
    assert not r.valid and r.code == "DOCUMENT_MODIFIED"


def test_tp2_every_single_bit_flip_rejected(signed, store):
    """TP-2 (exhaustive variant): flipping any one of the first 256 bits is detected."""
    for bit in range(256):
        m = bytearray(DOC)
        m[bit // 8] ^= 1 << (bit % 8)
        assert not verify_with_truststore(bytes(m), signed, store).valid


def test_tp2_appended_byte_rejected(signed, store):
    assert verify_with_truststore(DOC + b" ", signed, store).code == "DOCUMENT_MODIFIED"


def test_tp3_modified_signature_rejected(signed, store):
    """TP-3: modified signature is rejected (one bit flipped in sigma)."""
    s = copy.deepcopy(signed)
    raw = bytearray(b64d_strict(s["signature_b64"]))
    raw[0] ^= 0x80
    s["signature_b64"] = b64e(bytes(raw))
    r = verify_with_truststore(DOC, s, store)
    assert not r.valid and r.code == "SIGNATURE_INVALID"


def test_tp3_edited_signed_attributes_rejected(signed, store):
    s = copy.deepcopy(signed)
    s["signed_attributes"]["document"]["version"] = "v9"
    assert verify_with_truststore(DOC, s, store).code == "SIGNATURE_INVALID"


def test_tp3_recomputed_hash_for_modified_document_rejected(signed, store):
    """Attacker edits the document AND replaces the hash - cannot re-sign without sk."""
    import hashlib
    modified = DOC.replace(b": A", b": B")
    s = copy.deepcopy(signed)
    s["signed_attributes"]["document"]["sha256"] = hashlib.sha256(modified).hexdigest()
    assert verify_with_truststore(modified, s, store).code == "SIGNATURE_INVALID"


def test_tp4_unrelated_public_key_rejected(signed, other_key):
    """TP-4: signature checked with an unrelated public key is rejected."""
    r = verify_with_public_key(DOC, signed, other_key["key"].public_key())
    assert not r.valid and r.code == "WRONG_KEY"
    r = verify_with_record(DOC, signed, other_key["record"])
    assert not r.valid


def test_signature_by_unrelated_key_with_victim_key_id_rejected(signer, other_key):
    """Attacker signs with own key but writes the victim's key id into the container."""
    s = sign_document(DOC, "t.txt", other_key["key"])
    s["signed_attributes"]["signer"]["key_id"] = signer["record"]["key_id"]
    r = verify_with_public_key(DOC, s, signer["key"].public_key())
    assert not r.valid and r.code == "SIGNATURE_INVALID"


def test_record_mode_valid_but_labelled_as_record_only(signed, signer):
    r = verify_with_record(DOC, signed, signer["record"])
    assert r.valid and r.code == "VALID_KEY_RECORD" and r.trust_code == "KEY_RECORD_ONLY"


def test_tampered_public_key_record_rejected(signed, signer, other_key):
    rec = dict(signer["record"])
    rec["public_key_pem"] = other_key["record"]["public_key_pem"]      # key_id now inconsistent
    r = verify_with_record(DOC, signed, rec)
    assert not r.valid and r.code == "BAD_KEY_RECORD"


def test_pss_is_randomised_but_both_verify(signer):
    """RSA-PSS uses a random salt: two signatures of the same data differ, both valid."""
    k = signer["key"]
    s1, s2 = rsa_pss_sign(k, b"m"), rsa_pss_sign(k, b"m")
    assert s1 != s2
    assert rsa_pss_verify(k.public_key(), b"m", s1) and rsa_pss_verify(k.public_key(), b"m", s2)


def test_signature_does_not_conceal_document(signed):
    """A signature is not encryption: the container reveals the document hash, not secrecy."""
    text = json.dumps(signed)
    assert signed["signed_attributes"]["document"]["sha256"] in text


def test_sign_rejects_mismatched_certificate(signer, other_key):
    import pytest
    with pytest.raises(ValueError):
        sign_document(DOC, "t", other_key["key"], certificate=signer["cert"])


def test_empty_document_can_be_signed_and_verified(signer, store):
    s = sign_document(b"", "empty.txt", signer["key"], certificate=signer["cert"])
    assert verify_with_truststore(b"", s, store).valid
    assert not verify_with_truststore(b"x", s, store).valid


def test_large_document(signer, store):
    big = bytes(range(256)) * 40000          # ~10 MB
    s = sign_document(big, "big.bin", signer["key"], certificate=signer["cert"])
    assert verify_with_truststore(big, s, store).valid


def test_key_id_is_derived_from_public_key(signer):
    assert key_id(signer["key"].public_key()) == signer["record"]["key_id"]
    assert len(signer["record"]["key_id"]) == 16
