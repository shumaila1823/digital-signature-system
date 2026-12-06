"""Key generation, key identifiers, private-key protection, public-key records.

* Key generation uses RSA with public exponent 65537 (default 3072 bits,
  ~128-bit security level per NIST SP 800-57).
* Private keys are only ever written to disk encrypted with a passphrase
  (PKCS#8 + BestAvailableEncryption) and with file mode 0600 (Unix; on Windows the file is still encrypted, but access is governed by NTFS user permissions).
* A key identifier is derived from the public key itself:
  key_id = first 16 hex chars of SHA-256(DER(SubjectPublicKeyInfo)).
"""
import json
import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from .canonical import sha256_hex, to_iso, utc_now

DEFAULT_KEY_BITS = 3072
MIN_KEY_BITS = 2048
ALGORITHM = "RSA-PSS-SHA256"


# ----------------------------------------------------------------- RSA-PSS
def pss_padding():
    """RSA-PSS with MGF1-SHA256 and a 32-byte (digest-length) salt."""
    return padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                       salt_length=padding.PSS.DIGEST_LENGTH)


def rsa_pss_sign(private_key, data: bytes) -> bytes:
    return private_key.sign(data, pss_padding(), hashes.SHA256())


def rsa_pss_verify(public_key, data: bytes, signature: bytes) -> bool:
    from cryptography.exceptions import InvalidSignature
    try:
        public_key.verify(signature, data, pss_padding(), hashes.SHA256())
        return True
    except InvalidSignature:
        return False


# ------------------------------------------------------------ generation
def generate_keypair(bits: int = DEFAULT_KEY_BITS):
    if bits < MIN_KEY_BITS:
        raise ValueError(f"RSA keys below {MIN_KEY_BITS} bits are not allowed")
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def public_der(public_key) -> bytes:
    return public_key.public_bytes(serialization.Encoding.DER,
                                   serialization.PublicFormat.SubjectPublicKeyInfo)


def fingerprint(public_key) -> str:
    return sha256_hex(public_der(public_key))


def key_id(public_key) -> str:
    return fingerprint(public_key)[:16]


def public_pem(public_key) -> str:
    return public_key.public_bytes(serialization.Encoding.PEM,
                                   serialization.PublicFormat.SubjectPublicKeyInfo).decode("ascii")


def load_public_pem(pem: str):
    if not isinstance(pem, str):
        raise ValueError("public key PEM must be a string")
    key = serialization.load_pem_public_key(pem.encode("ascii"))
    if not isinstance(key, rsa.RSAPublicKey):
        raise ValueError("only RSA public keys are supported")
    if key.key_size < MIN_KEY_BITS:
        raise ValueError("public key too small")
    return key


# ------------------------------------------------------- private-key files
def save_private_key(private_key, path: str, passphrase: bytes) -> None:
    if not passphrase or len(passphrase) < 8:
        raise ValueError("passphrase must be at least 8 bytes")
    data = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(passphrase))
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    os.chmod(path, 0o600)


class WrongPassphrase(Exception):
    pass


def load_private_key(path: str, passphrase: bytes):
    with open(path, "rb") as fh:
        data = fh.read()
    try:
        key = serialization.load_pem_private_key(data, password=passphrase)
    except (ValueError, TypeError):
        # Deliberately generic: never echo key material or passphrase.
        raise WrongPassphrase("could not decrypt private key (wrong passphrase "
                              "or corrupted key file)") from None
    if not isinstance(key, rsa.RSAPrivateKey):
        raise ValueError("only RSA private keys are supported")
    return key


# ------------------------------------------------------ public-key records
def make_public_key_record(public_key, owner: str, role: str = "",
                           organization: str = "") -> dict:
    """A plain (uncertified) public-key record: key id + owner label.

    NOTE: a record only *claims* an owner. Anyone can write one. The
    certificate layer (trust.py) is what binds a key to an identity.
    """
    return {
        "record_type": "public-key-record",
        "key_id": key_id(public_key),
        "fingerprint_sha256": fingerprint(public_key),
        "owner": owner,
        "role": role,
        "organization": organization,
        "algorithm": ALGORITHM,
        "key_size": public_key.key_size,
        "created_utc": to_iso(utc_now()),
        "public_key_pem": public_pem(public_key),
    }


def load_public_key_record(record: dict):
    """Validate a public-key record and return the RSA public key."""
    for field in ("key_id", "owner", "public_key_pem"):
        if field not in record:
            raise ValueError(f"public-key record missing '{field}'")
    pk = load_public_pem(record["public_key_pem"])
    if key_id(pk) != record["key_id"]:
        raise ValueError("public-key record key_id does not match its public key")
    return pk


def write_json(path: str, obj) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, indent=2, ensure_ascii=False)
        fh.write("\n")


def read_json(path: str, max_bytes: int = 1_000_000):
    size = os.path.getsize(path)
    if size > max_bytes:
        raise ValueError(f"{path}: file too large for a JSON record")
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)
