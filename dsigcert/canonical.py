"""Canonical encodings used everywhere something is signed.

A signature is computed over bytes, so every structured object (signed
attributes, certificates, revocation lists) must be turned into ONE
well-defined byte string. We use canonical JSON: sorted keys, no
insignificant whitespace, UTF-8.
"""
import base64
import binascii
import hashlib
import json
from datetime import datetime, timezone


def canonical_json(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d_strict(text: str) -> bytes:
    """Strict base64 decode: rejects non-alphabet characters."""
    if not isinstance(text, str):
        raise ValueError("base64 field must be a string")
    try:
        return base64.b64decode(text.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError) as exc:
        raise ValueError(f"invalid base64: {exc}") from None


def utc_now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def to_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def from_iso(text: str) -> datetime:
    if not isinstance(text, str):
        raise ValueError("timestamp must be a string")
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
