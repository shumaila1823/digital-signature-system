import os
import stat

import pytest

from dsigcert.keys import (WrongPassphrase, generate_keypair, load_private_key,
                           make_public_key_record, save_private_key)


def test_small_keys_refused():
    with pytest.raises(ValueError):
        generate_keypair(1024)


def test_private_key_saved_encrypted_with_0600(tmp_path, signer):
    p = str(tmp_path / "k.pem")
    save_private_key(signer["key"], p, b"correct horse battery")
    data = open(p, "rb").read()
    assert b"ENCRYPTED PRIVATE KEY" in data
    if os.name != "nt":   # Unix file permissions do not exist on Windows (NTFS uses ACLs)
        assert stat.S_IMODE(os.stat(p).st_mode) == 0o600
    with pytest.raises(WrongPassphrase):
        load_private_key(p, b"wrong passphrase")
    assert load_private_key(p, b"correct horse battery").key_size == signer["key"].key_size


def test_short_passphrase_refused(tmp_path, signer):
    with pytest.raises(ValueError):
        save_private_key(signer["key"], str(tmp_path / "k.pem"), b"123")


def test_public_record_contains_no_private_material(signer):
    rec = make_public_key_record(signer["key"].public_key(), "A", "B")
    assert "PRIVATE" not in str(rec)
    assert {"key_id", "owner", "public_key_pem"} <= set(rec)


def test_wrong_passphrase_error_does_not_leak(tmp_path, signer):
    p = str(tmp_path / "k.pem")
    save_private_key(signer["key"], p, b"secret-passphrase")
    with pytest.raises(WrongPassphrase) as e:
        load_private_key(p, b"guess-passphrase")
    assert "guess" not in str(e.value) and "secret" not in str(e.value)
