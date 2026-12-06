"""dsigcert - Digital Signature and Certificate Verification System.

Educational prototype for "Introduction to Cryptography" (BS Semester VII),
Artifact 2. Real cryptographic operations (RSA-PSS, SHA-256, key encryption)
use the maintained `cryptography` library (https://cryptography.io/).

The certificate / trust-directory layer is a CLASSROOM TRUST MODEL. It is
modelled on X.509 ideas (issuer, subject, validity, key usage, revocation)
but it is NOT a production PKI.
"""

__version__ = "1.0.0"
