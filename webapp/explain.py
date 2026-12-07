"""Plain-language explanation for every verdict code (same wording as the browser lab)."""
WHY = {
    "VALID": "Everything lined up. The document's fingerprint matches, the signature verifies under the signer's public key, and the certificate chain reaches the trusted root and is not revoked.",
    "VALID_MATH_ONLY": "The maths checks out, but nobody asked whose key this is. An impostor can produce exactly this result. Identity needs a certificate chain, so this is not a full pass.",
    "VALID_KEY_RECORD": "The signature verifies with the plain public-key record you supplied. That proves the key matches, not who owns it: without a certificate chain, identity is unchecked.",
    "DOCUMENT_MODIFIED": "The signature itself is fine, but the document's current SHA-256 differs from the hash that was signed. Any edit, even one letter, changes the whole hash (the avalanche effect).",
    "SIGNATURE_INVALID": "The RSA-PSS check failed. Either the signature bytes were altered (for example one flipped bit) or the signed attributes, such as the version label, were changed after signing.",
    "WRONG_KEY": "You verified with another person's public key. A signature only verifies under the key pair that made it, so the maths cannot line up.",
    "UNKNOWN_SIGNER": "No certificate in the trusted directory belongs to this key id, so the verifier cannot say who signed. This is the impostor case.",
    "CERT_REVOKED": "The signature is mathematically fine, but the CA has listed the signer's certificate serial on its revocation list, so trust was withdrawn.",
    "CERT_EXPIRED": "The certificate is outside its validity dates, so it is no longer accepted. There is no trusted timestamp here, so expiry is judged at verification time.",
    "CHAIN_UNTRUSTED": "The chain of certificates does not end at a pinned trust anchor, so the verifier has no reason to believe it.",
    "CERT_SIGNATURE_INVALID": "The certificate's own signature does not verify under its issuer's key. A forged or edited certificate looks like this. The document signature may be fine, but the claimed identity cannot be trusted.",
    "CERT_MISMATCH": "The certificate found is not the one named in the signed attributes at signing time.",
    "CERT_WRONG_USAGE": "The certificate is not allowed to sign documents, so it cannot vouch for this one.",
    "CHAIN_INVALID": "An issuer in the chain is not a CA that may sign certificates.",
    "REVOCATION_UNKNOWN": "The revocation list is missing, out of date or unverifiable, so the verifier cannot show the certificate is still good and fails safe.",
    "MALFORMED_SIGNATURE": "The signature file is not a well-formed container: it may be empty, truncated, not JSON, or name an unsupported format or algorithm. Nothing is checked beyond that.",
}
