"""Minimal Flask interface for the Digital Signature & Certificate Verification System.

Run from the project root:   python webapp/app.py   then open http://127.0.0.1:5000
Binds to localhost only. Educational prototype - not hardened for deployment.
"""
import io
import json
import os
import sys
import copy
import hashlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from flask import Flask, render_template, request, send_file  # noqa: E402

from dsigcert.canonical import b64d_strict as b64d, b64e, canonical_json  # noqa: E402
from dsigcert.keys import WrongPassphrase, key_id, load_private_key, read_json  # noqa: E402
from dsigcert.signer import sign_document  # noqa: E402
from dsigcert.trust import TrustStore  # noqa: E402
from dsigcert.verifier import verify_with_record, verify_with_truststore  # noqa: E402

TRUST_DIR = os.environ.get("DSIG_TRUST", os.path.join(ROOT, "samples", "pki", "trust"))
KEYS_DIR = os.environ.get("DSIG_KEYS", os.path.join(ROOT, "samples", "keys"))

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 20 * 1024 * 1024


def signer_choices():
    """(name, key path, cert path) for every sample signer that has a certificate."""
    out = []
    if not os.path.isdir(KEYS_DIR):
        return out
    certs = {}
    certs_dir = os.path.join(TRUST_DIR, "certs")
    for f in os.listdir(certs_dir) if os.path.isdir(certs_dir) else []:
        c = read_json(os.path.join(certs_dir, f))
        certs[c["subject_key_id"]] = os.path.join(certs_dir, f)
    for f in sorted(os.listdir(KEYS_DIR)):
        if f.endswith(".pub.json"):
            rec = read_json(os.path.join(KEYS_DIR, f))
            out.append({"id": f[:-9], "owner": rec["owner"], "role": rec.get("role", ""),
                        "key": os.path.join(KEYS_DIR, f[:-9] + ".key.pem"),
                        "cert": certs.get(rec["key_id"]),
                        "record": os.path.join(KEYS_DIR, f)})
    return out


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/verify", methods=["GET", "POST"])
def verify():
    report = None
    error = None
    if request.method == "POST":
        doc = request.files.get("document")
        sig = request.files.get("signature")
        if not doc or not doc.filename:
            error = "Please choose the document file."
        elif not sig or not sig.filename:
            error = "Please choose the signature (.sig.json) file - verification needs both."
        else:
            doc_bytes, sig_bytes = doc.read(), sig.read()
            rec = request.files.get("record")
            if request.form.get("mode") == "record" and rec and rec.filename:
                try:
                    report = verify_with_record(doc_bytes, sig_bytes, json.loads(rec.read()))
                except (ValueError, json.JSONDecodeError) as exc:
                    error = f"Public-key record unreadable: {exc}"
            else:
                report = verify_with_truststore(doc_bytes, sig_bytes,
                                                TrustStore.from_directory(TRUST_DIR))
    return render_template("verify.html", report=report, error=error)


@app.route("/sign", methods=["GET", "POST"])
def sign():
    signers = signer_choices()
    error = None
    if request.method == "POST":
        doc = request.files.get("document")
        chosen = next((s for s in signers if s["id"] == request.form.get("signer")), None)
        if not doc or not doc.filename or chosen is None:
            error = "Choose a document and a signer."
        else:
            try:
                key = load_private_key(chosen["key"], request.form.get("passphrase", "").encode())
                kw = {"certificate": read_json(chosen["cert"])} if chosen["cert"] else \
                     {"public_record": read_json(chosen["record"])}
                container = sign_document(doc.read(), doc.filename, key,
                                          doc_version=request.form.get("version") or "v1", **kw)
                buf = io.BytesIO(json.dumps(container, indent=2).encode())
                return send_file(buf, as_attachment=True, mimetype="application/json",
                                 download_name=os.path.basename(doc.filename) + ".sig.json")
            except WrongPassphrase as exc:
                error = str(exc)
            except ValueError as exc:
                error = f"Signing failed: {exc}"
    return render_template("sign.html", signers=signers, error=error)


@app.route("/directory")
def directory():
    store = TrustStore.from_directory(TRUST_DIR)
    rows = []
    for c in list(store.anchors.values()) + list(store.certificates.values()):
        res = store.validate(c, usage=("cert-signing" if c["is_ca"] else "document-signing"))
        rows.append({"cert": c, "status": res})
    crls = list(store.crls.values())
    return render_template("directory.html", rows=rows, crls=crls, trust_dir=os.path.relpath(TRUST_DIR, ROOT))




# ---------------------------------------------------------------------------
# Lab: sign TEXT you type and show every backend step, then verify (optionally tampered)
# ---------------------------------------------------------------------------
DEFAULT_TEXT = ("DEMO UNIVERSITY - OFFICE OF THE CONTROLLER OF EXAMINATIONS\n"
                "SAMPLE DOCUMENT FOR CLASSROOM TESTING - NOT A REAL NOTICE\n\n"
                "The final examination will be held on 15 December 2026 at 09:00.\n")


def _bits_differ(a_hex, b_hex):
    return bin(int(a_hex, 16) ^ int(b_hex, 16)).count("1")


@app.route("/lab", methods=["GET", "POST"])
def lab():
    signers = signer_choices()
    f = request.form
    form = {"text": f.get("text", DEFAULT_TEXT), "signer": f.get("signer", ""),
            "passphrase": f.get("passphrase", "demo-signer-pass"), "version": f.get("version", "EX-2026-114"),
            "received": f.get("received", ""), "flip": bool(f.get("flip")), "relabel": bool(f.get("relabel"))}
    trace = error = None
    if request.method == "POST":
        chosen = next((s for s in signers if s["id"] == form["signer"]), None)
        if chosen is None or not form["text"]:
            error = "Choose a signer and type some document text."
        else:
            try:
                trace = _build_trace(form, chosen)
            except WrongPassphrase as exc:
                error = str(exc)
            except ValueError as exc:
                error = f"Signing failed: {exc}"
    return render_template("lab.html", signers=signers, form=form, trace=trace, error=error)


def _build_trace(form, chosen):
    doc = form["text"].replace("\r\n", "\n").encode("utf-8")
    key = load_private_key(chosen["key"], form["passphrase"].encode())
    kw = {"certificate": read_json(chosen["cert"])} if chosen["cert"] else {"public_record": read_json(chosen["record"])}
    container = sign_document(doc, "typed_text.txt", key, doc_version=form["version"] or "v1", **kw)
    attrs = container["signed_attributes"]
    canon = canonical_json(attrs)
    sig = b64d(container["signature_b64"])
    nums = key.public_key().public_numbers()
    # what the attacker / network may change before the verifier sees it
    received_text = form["received"].replace("\r\n", "\n") if form["received"].strip() else form["text"].replace("\r\n", "\n")
    received = received_text.encode("utf-8")
    sent = copy.deepcopy(container)
    if form["relabel"]:
        sent["signed_attributes"]["document"]["version"] = "FINAL-v9"
    if form["flip"]:
        raw = bytearray(b64d(sent["signature_b64"]))
        raw[10] ^= 1
        sent["signature_b64"] = b64e(bytes(raw))
    report = verify_with_truststore(received, json.dumps(sent).encode(), TrustStore.from_directory(TRUST_DIR))
    recv_hash = hashlib.sha256(received).hexdigest()
    return {
        "doc_len": len(doc), "hash": attrs["document"]["sha256"], "attrs_json": json.dumps(attrs, indent=2),
        "canon": canon.decode(), "canon_len": len(canon), "sig_hex": sig.hex(), "sig_b64": container["signature_b64"],
        "sig_len": len(sig), "n_bits": nums.n.bit_length(), "e": nums.e, "key_id": key_id(key.public_key()),
        "signer": attrs["signer"], "container_json": json.dumps(container, indent=2),
        "recv_hash": recv_hash, "bits_diff": _bits_differ(recv_hash, attrs["document"]["sha256"]),
        "tampered_text": received != doc, "flip": form["flip"], "relabel": form["relabel"], "report": report,
    }


# ---------------------------------------------------------------------------
# ElGamal calculator: every value editable through the form
# ---------------------------------------------------------------------------
def _is_prime(n):
    if n < 2:
        return False
    d = 2
    while d * d <= n:
        if n % d == 0:
            return False
        d += 1
    return True


def _prime_factors(n):
    out, d = [], 2
    while d * d <= n:
        if n % d == 0:
            out.append(d)
            while n % d == 0:
                n //= d
        d += 1
    return out + ([n] if n > 1 else [])


def _int(name, default):
    try:
        return int(request.args.get(name, default))
    except ValueError:
        raise ValueError(f"{name} must be a whole number")


@app.route("/elgamal")
def elgamal_page():
    vals = {"p": 467, "alpha": 2, "a": 127, "x": 100, "k": 213}
    err = res = None
    try:
        vals = {n: _int(n, d) for n, d in vals.items()}
        p, al, a, x, k = (vals[n] for n in ("p", "alpha", "a", "x", "k"))
        if p > 1_000_000 or not _is_prime(p):
            raise ValueError(f"p = {p} must be a prime below 1,000,000")
        if not (1 < al < p) or any(pow(al, (p - 1) // q, p) == 1 for q in _prime_factors(p - 1)):
            raise ValueError(f"alpha = {al} is not a generator of Z*{p}")
        if not 1 <= a <= p - 2:
            raise ValueError(f"private key a must be between 1 and {p - 2}")
        from math import gcd
        if not 1 <= k < p - 1 or gcd(k, p - 1) != 1:
            raise ValueError(f"k = {k} must be coprime to p - 1 = {p - 1}")
        m = p - 1
        beta, gamma, kinv = pow(al, a, p), pow(al, k, p), pow(k, -1, m)
        delta = (x - a * gamma) * kinv % m
        lhs = pow(beta, gamma, p) * pow(gamma, delta, p) % p
        rhs = pow(al, x % m, p)
        res = dict(m=m, beta=beta, gamma=gamma, kinv=kinv, delta=delta, lhs=lhs, rhs=rhs, ok=lhs == rhs)
    except ValueError as exc:
        err = str(exc)
    return render_template("elgamal.html", v=vals, res=res, err=err)


# ---------------------------------------------------------------------------
# Backend engine: the full pipeline with plain explanation + "behind the scenes" detail per step
# ---------------------------------------------------------------------------
def _mgf1(seed, length):
    out, c = b"", 0
    while len(out) < length:
        out += hashlib.sha256(seed + c.to_bytes(4, "big")).digest()
        c += 1
    return out[:length]


def _pss_decode(sig, n, e, msg_bytes):
    """Undo the signature with the public key and take the PSS encoded message apart."""
    mod_bits = n.bit_length()
    em_len = (mod_bits - 1 + 7) // 8
    em = pow(int.from_bytes(sig, "big"), e, n).to_bytes(em_len, "big")
    h_len = 32
    masked, H, bc = em[:em_len - h_len - 1], em[em_len - h_len - 1:-1], em[-1]
    mask = _mgf1(H, len(masked))
    db = bytearray(a ^ b for a, b in zip(masked, mask))
    top = 8 * em_len - (mod_bits - 1)
    if top:
        db[0] &= 0xFF >> top
    sep = 0
    while sep < len(db) and db[sep] == 0:
        sep += 1
    sep_ok = sep < len(db) and db[sep] == 1
    salt = bytes(db[sep + 1:]) if sep_ok else b""
    m_hash = hashlib.sha256(msg_bytes).digest()
    h_prime = hashlib.sha256(b"\x00" * 8 + m_hash + salt).digest()
    return {"em_len": em_len, "em_hex": em.hex(), "H": H.hex(), "bc": f"{bc:02x}", "salt": salt.hex(),
            "salt_len": len(salt), "sep": sep, "sep_ok": sep_ok, "H2": h_prime.hex(),
            "ok": bc == 0xBC and sep_ok and h_prime == H, "m_hash": m_hash.hex()}


def _egcd(a, b):
    x0, x1 = 1, 0
    while b:
        q = a // b
        a, b = b, a % b
        x0, x1 = x1, x0 - q * x1
    return a, x0


def _toy_rsa(args):
    from math import gcd
    try:
        p, q, e, m, m2 = (int(args.get(k, d)) for k, d in (("rp", 61), ("rq", 53), ("re", 17), ("rm", 65), ("rm2", 65)))
    except ValueError:
        return {"err": "Enter whole numbers in every RSA field."}
    if p > 100000 or q > 100000:
        return {"err": "Keep p and q below 100,000."}
    if not (_is_prime(p) and _is_prime(q)) or p == q:
        return {"err": "p and q must be two different primes."}
    n, phi = p * q, (p - 1) * (q - 1)
    if not (1 < e < phi) or gcd(e, phi) != 1:
        return {"err": f"e must be between 2 and {phi - 1} and coprime to phi = {phi}."}
    if m >= n or m2 >= n:
        return {"err": f"m and m' must be smaller than n = {n}."}
    d = pow(e, -1, phi)
    s = pow(m, d, n)
    back = pow(s, e, n)
    return {"p": p, "q": q, "e": e, "m": m, "m2": m2, "n": n, "phi": phi, "d": d, "s": s, "back": back, "ok": back == m2}


@app.route("/engine")
def engine():
    signers = signer_choices()
    a = request.args
    form = {"msg": a.get("msg", "Exam on 15 Dec at 09:00"), "signer": a.get("signer", "controller_of_examinations"),
            "version": a.get("version", "v1"), "tamper": bool(a.get("tamper")),
            "passphrase": a.get("passphrase", "demo-signer-pass")}
    rsa = _toy_rsa(a)
    steps, final, error = [], None, None
    chosen = next((s for s in signers if s["id"] == form["signer"]), None)
    try:
        if chosen is None:
            raise ValueError("Unknown signer.")
        msg = form["msg"].encode("utf-8")
        key = load_private_key(chosen["key"], form["passphrase"].encode())
        kw = {"certificate": read_json(chosen["cert"])} if chosen["cert"] else {"public_record": read_json(chosen["record"])}
        container = sign_document(msg, "message.txt", key, doc_version=form["version"] or "v1", **kw)
        attrs = container["signed_attributes"]
        canon = canonical_json(attrs)
        sig = b64d(container["signature_b64"])
        nums = key.public_key().public_numbers()
        pss = _pss_decode(sig, nums.n, nums.e, canon)
        recv = (form["msg"] + "!").encode() if form["tamper"] else msg
        recv_hash = hashlib.sha256(recv).hexdigest()
        report = verify_with_truststore(recv, json.dumps(container).encode(), TrustStore.from_directory(TRUST_DIR))
        hash_ok = recv_hash == attrs["document"]["sha256"]
        S = lambda n, t, plain, tech, val="", st=None: steps.append(dict(n=n, title=t, plain=plain, tech=tech, val=val, st=st))
        S(1, "Message to bytes", f"Computers sign bytes, not text. Your {len(form['msg'])} characters become {len(msg)} UTF-8 bytes.",
          "str.encode('utf-8') converts each character to bytes. A trailing space or a different line ending gives different bytes and so a different hash.",
          " ".join(f"{b:02x}" for b in msg[:32]) + (" ..." if len(msg) > 32 else ""))
        S(2, "SHA-256 fingerprint", "The bytes are compressed into a fixed 256-bit digest. It is one way: the message cannot be rebuilt from it.",
          "dsigcert.canonical.sha256_hex runs SHA-256: 64 rounds of mixing over 512-bit blocks. Any change to the message gives an unrelated hash (avalanche effect).",
          attrs["document"]["sha256"])
        S(3, "Build the signed attributes", "The hash is packaged with the signer, version and time, so those facts are protected by the signature too.",
          f"signer.build_signed_attributes() creates the record, canonical_json() sorts the keys and removes spaces. Result: {len(canon)} exact bytes that signer and verifier will both reproduce.",
          canon.decode())
        S(4, "RSA-PSS padding", "Before the private-key maths, a random salt is mixed in, so signing the same message twice gives different signatures.",
          f"mHash = SHA-256(attributes) = {pss['m_hash'][:16]}...<br>M' = 00 x8 || mHash || salt(32 random bytes) -> H = SHA-256(M')<br>"
          "DB = zeros || 01 || salt -> maskedDB = DB XOR MGF1(H)<br>EM = maskedDB || H || BC. Below is the real EM recovered from this signature (step 5 explains how).",
          f"H = {pss['H']}<br>salt = {pss['salt']}<br>EM ends with byte {pss['bc'].upper()}")
        S(5, "Sign with the private key", f"EM is raised to the private exponent: sigma = EM^d mod n. The result is {len(sig)} bytes ({nums.n.bit_length()}-bit key).",
          "keys.rsa_pss_sign calls the cryptography library. Only the holder of d can compute this. The verifier needs only the public pair (n, e).",
          sig.hex()[:96] + "...")
        S(6, "Receiver re-hashes the message", "Tamper is ON: the receiver got the message with an extra \"!\" on the end." if form["tamper"] else "The receiver hashes the bytes they actually received.",
          "If the new hash differs from the hash inside the signed attributes, the document is not the one that was signed.",
          f"received {recv_hash}<br>signed&nbsp;&nbsp;&nbsp;{attrs['document']['sha256']}", "ok" if hash_ok else "bad")
        S(7, "Verify sigma with the public key", "sigma is raised to e, the padding is decoded, and the result is compared with a fresh hash of the attributes.",
          f"EM = sigma^e mod n ({pss['em_len']} bytes). Split into maskedDB || H || BC, remove the mask with MGF1(H), find the 01 separator at byte {pss['sep']}, "
          f"recover the {pss['salt_len']}-byte salt, then recompute H' = SHA-256(00x8 || mHash || salt).",
          f"H&nbsp; = {pss['H']}<br>H' = {pss['H2']}<br>{'equal: signature matches' if pss['ok'] else 'different'}", "ok" if report.signature_valid else "bad")
        if chosen["cert"]:
            S(8, "Who owns this key? Certificate chain", "The signer's certificate must chain to the trusted root, be in date, and not be revoked.",
              "trust.TrustStore.validate checks each issuer's RSA-PSS signature over the certificate, validity dates, key usage and the revocation list. This turns maths into identity.",
              report.trust_code + ": " + report.message, "ok" if report.trust_code in ("CHAIN_OK", "VALID") or report.valid else "bad")
        else:
            S(8, "Who owns this key? Certificate chain", "This signer has no certificate, so nothing links the key to the name it claims.",
              "verifier.verify_with_truststore finds no certificate for the key id and stops with UNKNOWN_SIGNER.", "UNKNOWN_SIGNER", "bad")
        final = report
    except WrongPassphrase as exc:
        error = str(exc)
    except ValueError as exc:
        error = f"Signing failed: {exc}"
    return render_template("engine.html", signers=signers, form=form, steps=steps, final=final, error=error, rsa=rsa)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", 5000)), debug=False)
