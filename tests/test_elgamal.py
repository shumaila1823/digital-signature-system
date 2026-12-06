"""ElGamal signature (educational comparison scheme)."""
import pytest

from dsigcert import elgamal as eg


def test_stinson_hand_worked_example():
    key, sig = eg.stinson_example()
    assert key.beta == 132 and sig == (29, 51)
    assert eg.verify_int(key.params, key.beta, 100, sig)


def test_toy_signature_rejects_other_message():
    key, sig = eg.stinson_example()
    assert not eg.verify_int(key.params, key.beta, 101, sig)


def test_2048_bit_sign_verify_and_tamper():
    p = eg.rfc3526_params()
    key = eg.keygen(p)
    s = eg.sign(key, b"official notice")
    assert eg.verify(p, key.beta, b"official notice", s)
    assert not eg.verify(p, key.beta, b"official notice.", s)
    assert not eg.verify(p, key.beta, b"official notice", (s[0], (s[1] + 1) % (p.p - 1)))
    other = eg.keygen(p)
    assert not eg.verify(p, other.beta, b"official notice", s)


def test_signatures_are_randomised():
    p = eg.rfc3526_params()
    key = eg.keygen(p)
    assert eg.sign(key, b"m") != eg.sign(key, b"m")


def test_out_of_range_gamma_rejected():
    key, sig = eg.stinson_example()
    assert not eg.verify_int(key.params, key.beta, 100, (0, sig[1]))
    assert not eg.verify_int(key.params, key.beta, 100, (467, sig[1]))


def test_k_must_be_coprime():
    key, _ = eg.stinson_example()
    with pytest.raises(ValueError):
        eg.sign_int(key, 100, k=2)          # gcd(2, 466) = 2


@pytest.mark.parametrize("trial", range(5))
def test_k_reuse_reveals_private_key(trial):
    p = eg.rfc3526_params()
    key = eg.keygen(p)
    k = eg.random_k(p.p)
    m1, m2 = b"msg one %d" % trial, b"msg two %d" % trial
    s1, s2 = eg.sign(key, m1, k), eg.sign(key, m2, k)
    x1, x2 = eg.hash_to_int(m1, p.p - 1), eg.hash_to_int(m2, p.p - 1)
    k_rec, a_rec = eg.recover_key_from_k_reuse(p, key.beta, x1, s1, x2, s2)
    assert pow(p.alpha, a_rec, p.p) == key.beta           # equivalent private key
    forged = eg.sign(eg.ElGamalKey(p, a_rec, key.beta), b"forged")
    assert eg.verify(p, key.beta, b"forged", forged)


def test_k_reuse_on_toy_group():
    key = eg.keygen(eg.toy_params(), a=127)
    s1, s2 = eg.sign_int(key, 100, k=213), eg.sign_int(key, 200, k=213)
    res = eg.recover_key_from_k_reuse(key.params, key.beta, 100, s1, 200, s2)
    assert res is not None and pow(2, res[1], 467) == 132


def test_modinv_and_egcd():
    assert eg.modinv(213, 466) * 213 % 466 == 1
    with pytest.raises(ValueError):
        eg.modinv(2, 466)
