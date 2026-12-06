"""Command-line interface:  python -m dsigcert <command> ...

Passphrases are never taken as command-line arguments (they would appear
in shell history / process lists). They are read interactively with
getpass, or from an environment variable named with --passphrase-env.
"""
import argparse
import getpass
import json
import os
import sys

from . import __version__, elgamal
from .keys import (DEFAULT_KEY_BITS, WrongPassphrase, generate_keypair, load_private_key,
                   make_public_key_record, read_json, save_private_key, write_json)
from .pki import init_pki, issue_signer_certificate, refresh_crls, revoke, slug
from .signer import sign_file
from .trust import TrustStore
from .verifier import parse_container, MalformedSignature, verify_files


def _pass(env_name, prompt, confirm=False) -> bytes:
    if env_name:
        val = os.environ.get(env_name)
        if not val:
            sys.exit(f"error: environment variable {env_name} is not set")
        return val.encode()
    p = getpass.getpass(prompt)
    if confirm and getpass.getpass("Repeat passphrase: ") != p:
        sys.exit("error: passphrases do not match")
    return p.encode()


def cmd_init_pki(a):
    rp = _pass(a.root_passphrase_env, "Root CA passphrase: ", True)
    ip = _pass(a.int_passphrase_env, "Intermediate CA passphrase: ", True)
    root, inter = init_pki(a.pki, a.org, rp, ip, bits=a.bits)
    print(f"Root CA         : {root['subject']['common_name']}  key_id {root['subject_key_id']}")
    print(f"Intermediate CA : {inter['subject']['common_name']}  key_id {inter['subject_key_id']}")
    print(f"Distribute to verifiers: {os.path.join(a.pki, 'trust')}")


def cmd_keygen(a):
    pw = _pass(a.passphrase_env, "New private-key passphrase: ", True)
    key = generate_keypair(a.bits)
    base = os.path.join(a.out, slug(a.name))
    save_private_key(key, base + ".key.pem", pw)
    rec = make_public_key_record(key.public_key(), a.name, a.role, a.org)
    write_json(base + ".pub.json", rec)
    print(f"key_id      : {rec['key_id']}")
    print(f"private key : {base}.key.pem   (encrypted, mode 600 - keep secret)")
    print(f"public rec. : {base}.pub.json")


def cmd_issue(a):
    ip = _pass(a.int_passphrase_env, "Intermediate CA passphrase: ")
    cert, out = issue_signer_certificate(a.pki, ip, read_json(a.record), a.days)
    print(f"Issued certificate serial {cert['serial']} -> {out}")


def cmd_revoke(a):
    ip = _pass(a.int_passphrase_env, "Intermediate CA passphrase: ")
    crl = revoke(a.pki, ip, a.serial, a.reason)
    print(f"Serial {a.serial} revoked. CRL now lists {len(crl['revoked'])} certificate(s).")


def cmd_refresh(a):
    rp = _pass(a.root_passphrase_env, "Root CA passphrase: ")
    ip = _pass(a.int_passphrase_env, "Intermediate CA passphrase: ")
    refresh_crls(a.pki, rp, ip)
    print("CRLs re-issued.")


def cmd_sign(a):
    pw = _pass(a.passphrase_env, "Private-key passphrase: ")
    try:
        key = load_private_key(a.key, pw)
    except WrongPassphrase as exc:
        sys.exit(f"error: {exc}")
    kw = {"doc_version": a.version}
    if a.cert:
        kw["certificate"] = read_json(a.cert)
    elif a.record:
        kw["public_record"] = read_json(a.record)
    container = sign_file(a.doc, key, **kw)
    out = a.out or a.doc + ".sig.json"
    write_json(out, container)
    print(f"Signed {a.doc}\n  sha256 {container['signed_attributes']['document']['sha256']}"
          f"\n  signature -> {out}")


def cmd_verify(a):
    if not os.path.exists(a.doc):
        sys.exit(f"error: document not found: {a.doc}")
    if not os.path.exists(a.sig):
        print("RESULT: INVALID  [MISSING_SIGNATURE]\n  signature file not found")
        sys.exit(2)
    if a.trust:
        r = verify_files(a.doc, a.sig, store=TrustStore.from_directory(a.trust))
    elif a.record:
        r = verify_files(a.doc, a.sig, record=read_json(a.record))
    else:
        sys.exit("error: give --trust DIR (certificate verification) or --record FILE")
    print(json.dumps(r.to_dict(), indent=2) if a.json else r.pretty())
    sys.exit(0 if r.valid else 1)


def cmd_inspect(a):
    with open(a.sig, "rb") as fh:
        try:
            c = parse_container(fh.read())
        except MalformedSignature as exc:
            sys.exit(f"malformed: {exc}")
    c.pop("_signature_bytes")
    c["signature_b64"] = c["signature_b64"][:32] + "..."
    if "certificate" in c:
        c["certificate"] = {"serial": c["certificate"]["serial"], "...": "(embedded)"}
    print(json.dumps(c, indent=2))


def cmd_elgamal(a):
    print("== ElGamal signature (EDUCATIONAL) - Stinson Example 7.1 ==")
    key, sig = elgamal.stinson_example()
    print(f"p={key.params.p}, alpha={key.params.alpha}, a={key.a}, beta=alpha^a mod p={key.beta}")
    print(f"sign x=100 with k=213 -> gamma={sig[0]}, delta={sig[1]}")
    print(f"verify beta^gamma*gamma^delta = {pow(key.beta,sig[0],467)*pow(sig[0],sig[1],467)%467}"
          f", alpha^x = {pow(2,100,467)} -> {elgamal.verify_int(key.params, key.beta, 100, sig)}")
    print("\n== 2048-bit group (RFC 3526) with SHA-256 ==")
    params = elgamal.rfc3526_params()
    key = elgamal.keygen(params)
    m = b"Notice: mid-term exam rescheduled to Monday."
    s = elgamal.sign(key, m)
    print("valid signature verifies :", elgamal.verify(params, key.beta, m, s))
    print("modified message verifies:", elgamal.verify(params, key.beta, m + b"!", s))
    print("\n== Attack: re-using k for two messages ==")
    k = elgamal.random_k(params.p)
    m1, m2 = b"document one", b"document two"
    s1, s2 = elgamal.sign(key, m1, k), elgamal.sign(key, m2, k)
    x1, x2 = (elgamal.hash_to_int(m, params.p - 1) for m in (m1, m2))
    res = elgamal.recover_key_from_k_reuse(params, key.beta, x1, s1, x2, s2)
    ok = res is not None and pow(params.alpha, res[1], params.p) == key.beta
    print("private key recovered    :", ok, "(beta = alpha^a_recovered mod p)")
    if ok:
        forged_key = elgamal.ElGamalKey(params, res[1], key.beta)
        fm = b"FORGED: grade changed to A"
        print("forged signature verifies:", elgamal.verify(params, key.beta, fm,
                                                         elgamal.sign(forged_key, fm)))


def main(argv=None):
    p = argparse.ArgumentParser(prog="dsigcert",
                                description="Digital Signature & Certificate Verification System "
                                            "(educational prototype)")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("init-pki", help="create classroom Root + Intermediate CA")
    s.add_argument("--pki", required=True); s.add_argument("--org", required=True)
    s.add_argument("--bits", type=int, default=DEFAULT_KEY_BITS)
    s.add_argument("--root-passphrase-env"); s.add_argument("--int-passphrase-env")
    s.set_defaults(fn=cmd_init_pki)

    s = sub.add_parser("keygen", help="generate a signer key pair + public-key record")
    s.add_argument("--name", required=True); s.add_argument("--role", default="")
    s.add_argument("--org", default=""); s.add_argument("--out", default="keys")
    s.add_argument("--bits", type=int, default=DEFAULT_KEY_BITS)
    s.add_argument("--passphrase-env"); s.set_defaults(fn=cmd_keygen)

    s = sub.add_parser("issue-cert", help="CA issues a certificate for a public-key record")
    s.add_argument("--pki", required=True); s.add_argument("--record", required=True)
    s.add_argument("--days", type=int, default=365); s.add_argument("--int-passphrase-env")
    s.set_defaults(fn=cmd_issue)

    s = sub.add_parser("revoke", help="CA revokes a certificate (updates CRL)")
    s.add_argument("--pki", required=True); s.add_argument("--serial", required=True)
    s.add_argument("--reason", default="keyCompromise"); s.add_argument("--int-passphrase-env")
    s.set_defaults(fn=cmd_revoke)

    s = sub.add_parser("refresh-crl", help="re-issue CRLs (they expire)")
    s.add_argument("--pki", required=True)
    s.add_argument("--root-passphrase-env"); s.add_argument("--int-passphrase-env")
    s.set_defaults(fn=cmd_refresh)

    s = sub.add_parser("sign", help="sign a document (detached .sig.json)")
    s.add_argument("--doc", required=True); s.add_argument("--key", required=True)
    g = s.add_mutually_exclusive_group()
    g.add_argument("--cert"); g.add_argument("--record")
    s.add_argument("--version", default="v1", help="document version identifier")
    s.add_argument("--out"); s.add_argument("--passphrase-env"); s.set_defaults(fn=cmd_sign)

    s = sub.add_parser("verify", help="verify a document against its signature")
    s.add_argument("--doc", required=True); s.add_argument("--sig", required=True)
    s.add_argument("--trust", help="trusted directory (anchors/certs/crl)")
    s.add_argument("--record", help="plain public-key record")
    s.add_argument("--json", action="store_true"); s.set_defaults(fn=cmd_verify)

    s = sub.add_parser("inspect", help="show the contents of a signature file")
    s.add_argument("--sig", required=True); s.set_defaults(fn=cmd_inspect)

    s = sub.add_parser("elgamal-demo", help="ElGamal signature demo + k-reuse attack")
    s.set_defaults(fn=cmd_elgamal)

    a = p.parse_args(argv)
    a.fn(a)


if __name__ == "__main__":
    main()
