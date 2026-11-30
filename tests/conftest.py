import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dsigcert.keys import generate_keypair, make_public_key_record  # noqa: E402
from dsigcert.pki import init_pki, issue_signer_certificate, paths  # noqa: E402
from dsigcert.signer import sign_document  # noqa: E402
from dsigcert.trust import TrustStore  # noqa: E402

BITS = 2048          # smaller keys keep the test-suite fast; production default is 3072
RP, IP = b"test-root-pass", b"test-int-pass"
DOC = (b"DEMO UNIVERSITY\nTranscript of Ayesha Example\n"
       b"MATH-4712 Introduction to Cryptography: A\n")


@pytest.fixture(scope="session")
def pki(tmp_path_factory):
    d = str(tmp_path_factory.mktemp("pki"))
    root, inter = init_pki(d, "Test University", RP, IP, bits=BITS)
    return d


@pytest.fixture(scope="session")
def signer(pki):
    key = generate_keypair(BITS)
    rec = make_public_key_record(key.public_key(), "Controller of Examinations",
                                 "Controller", "Test University")
    cert, _ = issue_signer_certificate(pki, IP, rec, 365)
    return {"key": key, "record": rec, "cert": cert}


@pytest.fixture(scope="session")
def other_key():
    key = generate_keypair(BITS)
    return {"key": key, "record": make_public_key_record(key.public_key(), "Unrelated", "x")}


@pytest.fixture()
def store(pki):
    return TrustStore.from_directory(paths(pki)["trust"])


@pytest.fixture()
def signed(signer):
    return sign_document(DOC, "transcript.txt", signer["key"], certificate=signer["cert"])
