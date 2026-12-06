"""TP-5: missing or malformed signatures are handled safely (no crash, clear code)."""
import copy
import json

import pytest

from conftest import DOC
from dsigcert.verifier import verify_with_truststore


def _code(store, sig):
    return verify_with_truststore(DOC, sig, store).code


@pytest.mark.parametrize("raw", [b"", b"   ", b"not json", b"[1,2,3]", b"\xff\xfe\x00",
                                 b'{"signed_attributes": 5}', b"{}", b"null"])
def test_tp5_garbage_inputs(store, raw):
    r = verify_with_truststore(DOC, raw, store)
    assert not r.valid and r.code == "MALFORMED_SIGNATURE"


def test_tp5_truncated_json(store, signed):
    raw = json.dumps(signed).encode()
    assert _code(store, raw[: len(raw) // 2]) == "MALFORMED_SIGNATURE"


def test_tp5_missing_signature_field(store, signed):
    s = copy.deepcopy(signed); del s["signature_b64"]
    assert _code(store, s) == "MALFORMED_SIGNATURE"


def test_tp5_empty_signature_value(store, signed):
    s = copy.deepcopy(signed); s["signature_b64"] = ""
    assert _code(store, s) == "MALFORMED_SIGNATURE"


def test_tp5_non_base64_signature(store, signed):
    s = copy.deepcopy(signed); s["signature_b64"] = "@@@@"
    assert _code(store, s) == "MALFORMED_SIGNATURE"


def test_tp5_wrong_length_signature(store, signed):
    s = copy.deepcopy(signed); s["signature_b64"] = "AAAA"
    r = verify_with_truststore(DOC, s, store)
    assert not r.valid and r.code == "SIGNATURE_INVALID"


@pytest.mark.parametrize("field,value", [
    ("algorithm", "RSA-PKCS1v15-MD5"), ("format", "OTHER/9"), ("signed_at_utc", "yesterday")])
def test_tp5_unsupported_or_bad_attributes(store, signed, field, value):
    s = copy.deepcopy(signed); s["signed_attributes"][field] = value
    assert _code(store, s) == "MALFORMED_SIGNATURE"


def test_tp5_bad_hash_field(store, signed):
    s = copy.deepcopy(signed); s["signed_attributes"]["document"]["sha256"] = "zz"
    assert _code(store, s) == "MALFORMED_SIGNATURE"


def test_tp5_oversized_container(store):
    assert _code(store, b"{" + b" " * 300_000 + b"}") == "MALFORMED_SIGNATURE"


def test_missing_document(store, signed):
    assert verify_with_truststore(None, signed, store).code == "MISSING_DOCUMENT"
