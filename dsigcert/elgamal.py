"""ElGamal digital signatures - EDUCATIONAL implementation (for comparison).

!! Do not use this module to protect real documents. !!
It is written from the textbook equations so the mathematics is visible.
Real systems should use library-provided schemes (RSA-PSS, ECDSA, Ed25519).

Scheme (p prime, alpha a generator of Z_p^*):
    KeyGen : secret a in [1, p-2],  public beta = alpha^a mod p
    Sign   : x = H(M) mod (p-1);  pick fresh random k with gcd(k, p-1) = 1
             gamma = alpha^k mod p
             delta = (x - a*gamma) * k^{-1} mod (p-1)
    Verify : accept iff 0 < gamma < p and beta^gamma * gamma^delta = alpha^x (mod p)

Security rests on the discrete logarithm problem in Z_p^*.
Danger: re-using k for two messages reveals the private key a (see
`recover_key_from_k_reuse`).
"""
import hashlib
import secrets
from dataclasses import dataclass
from math import gcd

# RFC 3526, 2048-bit MODP Group 14 (safe prime p = 2q + 1, generator 2)
RFC3526_P2048 = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05"
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB"
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718"
    "3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF", 16)
RFC3526_G = 2

# Stinson, "Cryptography: Theory and Practice", Example 7.1 (hand-workable)
TOY_P, TOY_ALPHA = 467, 2


@dataclass
class ElGamalParams:
    p: int
    alpha: int


@dataclass
class ElGamalKey:
    params: ElGamalParams
    a: int        # private
    beta: int     # public


def egcd(a, b):
    """Extended Euclid: returns (g, x, y) with a*x + b*y = g."""
    x0, x1, y0, y1 = 1, 0, 0, 1
    while b:
        q, a, b = a // b, b, a % b
        x0, x1 = x1, x0 - q * x1
        y0, y1 = y1, y0 - q * y1
    return a, x0, y0


def modinv(a, m):
    g, x, _ = egcd(a % m, m)
    if g != 1:
        raise ValueError(f"{a} has no inverse modulo {m}")
    return x % m


def hash_to_int(message: bytes, modulus: int) -> int:
    return int.from_bytes(hashlib.sha256(message).digest(), "big") % modulus


def toy_params() -> ElGamalParams:
    return ElGamalParams(TOY_P, TOY_ALPHA)


def rfc3526_params() -> ElGamalParams:
    return ElGamalParams(RFC3526_P2048, RFC3526_G)


def keygen(params: ElGamalParams, a: int = None) -> ElGamalKey:
    p = params.p
    if a is None:
        a = secrets.randbelow(p - 3) + 1          # CSPRNG, a in [1, p-3]
    if not 1 <= a <= p - 2:
        raise ValueError("private key out of range")
    return ElGamalKey(params, a, pow(params.alpha, a, p))


def random_k(p: int) -> int:
    while True:
        k = secrets.randbelow(p - 3) + 2
        if gcd(k, p - 1) == 1:
            return k


def sign_int(key: ElGamalKey, x: int, k: int = None):
    """Sign an integer x in Z_{p-1}. k may be supplied ONLY for demonstrations."""
    p, alpha = key.params.p, key.params.alpha
    k = k if k is not None else random_k(p)
    if gcd(k, p - 1) != 1:
        raise ValueError("k must be coprime to p-1")
    gamma = pow(alpha, k, p)
    delta = ((x - key.a * gamma) * modinv(k, p - 1)) % (p - 1)
    return gamma, delta


def verify_int(params: ElGamalParams, beta: int, x: int, sig) -> bool:
    p, alpha = params.p, params.alpha
    gamma, delta = sig
    if not (0 < gamma < p and 0 <= delta < p - 1):
        return False
    return (pow(beta, gamma, p) * pow(gamma, delta, p)) % p == pow(alpha, x, p)


def sign(key: ElGamalKey, message: bytes, k: int = None):
    return sign_int(key, hash_to_int(message, key.params.p - 1), k)


def verify(params: ElGamalParams, beta: int, message: bytes, sig) -> bool:
    return verify_int(params, beta, hash_to_int(message, params.p - 1), sig)


# ------------------------------------------------------------ attack demo
def solve_linear_congruence(a, b, m):
    """All x in [0, m) with a*x = b (mod m)."""
    a, b = a % m, b % m
    g = gcd(a, m)
    if b % g:
        return []
    a2, b2, m2 = a // g, b // g, m // g
    x0 = (b2 * modinv(a2, m2)) % m2 if m2 > 1 else 0
    return [x0 + i * m2 for i in range(g)]


def recover_key_from_k_reuse(params, beta, x1, sig1, x2, sig2):
    """Two signatures that share gamma (=> same k) leak k and then a.

    delta1 - delta2 = k^{-1}(x1 - x2)  =>  k*(delta1 - delta2) = x1 - x2  (mod p-1)
    a*gamma = x1 - k*delta1                                               (mod p-1)
    Candidates are checked against gamma = alpha^k and beta = alpha^a.
    If alpha has order q < p-1 (e.g. RFC 3526 groups) the recovered a may differ
    from the original by a multiple of q - it is an EQUIVALENT private key
    (same beta), which is all an attacker needs to forge signatures.
    """
    p, alpha = params.p, params.alpha
    (g1, d1), (g2, d2) = sig1, sig2
    if g1 != g2:
        raise ValueError("signatures do not share gamma - k was not reused")
    for k in solve_linear_congruence(d1 - d2, x1 - x2, p - 1):
        if pow(alpha, k, p) != g1:
            continue
        for a in solve_linear_congruence(g1, x1 - k * d1, p - 1):
            if pow(alpha, a, p) == beta:
                return k, a
    return None


def stinson_example():
    """Hand-worked example: p=467, alpha=2, a=127, x=100, k=213."""
    key = keygen(toy_params(), a=127)
    sig = sign_int(key, 100, k=213)
    return key, sig
