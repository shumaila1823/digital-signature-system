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
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from flask import Flask, render_template, request, send_file  # noqa: E402

from dsigcert.canonical import b64d_strict as b64d, b64e, canonical_json  # noqa: E402
from dsigcert.keys import WrongPassphrase, key_id, load_private_key, read_json  # noqa: E402
from dsigcert.signer import sign_document  # noqa: E402
from dsigcert.trust import TrustStore  # noqa: E402
from dsigcert.verifier import verify_with_record, verify_with_truststore  # noqa: E402
import scenarios  # noqa: E402
from explain import WHY  # noqa: E402

TRUST_DIR = os.environ.get("DSIG_TRUST", os.path.join(ROOT, "samples", "pki", "trust"))
KEYS_DIR = os.environ.get("DSIG_KEYS", os.path.join(ROOT, "samples", "keys"))

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 20 * 1024 * 1024


@app.context_processor
def _inject():
    return {"why": lambda code: WHY.get(code, "")}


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


@app.route("/how")
def how():
    return render_template("index.html")


@app.route("/verify", methods=["GET", "POST"])
def verify():
    report = None
    error = None
    scen = None
    sid = request.args.get("scenario")
    if request.method == "GET" and sid:
        run = scenarios.run_scenario(sid)
        if run is None:
            error = f"Unknown scenario {sid}."
        else:
            sc, report, dname, sname = run
            scen = {"id": sc[0], "label": sc[1], "expect": sc[5], "doc": dname, "sig": sname,
                    "ok": report.code == sc[5], "mode": sc[4]}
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
    return render_template("verify.html", report=report, error=error, scen=scen, scenarios=scenarios.SCENARIOS)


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


@app.route("/", methods=["GET", "POST"])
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


def _solve_lin(a, b, m):
    """All x in [0, m) with a*x = b (mod m)."""
    from math import gcd
    a, b = a % m, b % m
    g = gcd(a, m) or m
    if b % g:
        return []
    a2, b2, m2 = a // g, b // g, m // g
    x0 = 0 if m2 == 1 else (b2 * pow(a2, -1, m2)) % m2
    return [x0 + i * m2 for i in range(g)]


@app.route("/elgamal")
def elgamal_page():
    import random
    from math import gcd
    vals = {"p": 467, "alpha": 2, "a": 127, "x": 100, "k": 213, "x1": 100, "x2": 200}
    err = res = atk = None
    try:
        vals = {n: _int(n, d) for n, d in vals.items()}
        p, al, a, x, k = (vals[n] for n in ("p", "alpha", "a", "x", "k"))
        if p > 1_000_000 or not _is_prime(p):
            raise ValueError(f"p = {p} must be a prime below 1,000,000")
        if not (1 < al < p) or any(pow(al, (p - 1) // q, p) == 1 for q in _prime_factors(p - 1)):
            raise ValueError(f"alpha = {al} is not a generator of Z*{p}")
        if not 1 <= a <= p - 2:
            raise ValueError(f"private key a must be between 1 and {p - 2}")
        m = p - 1
        if request.args.get("rk"):
            while True:
                k = random.randrange(2, m)
                if gcd(k, m) == 1:
                    break
            vals["k"] = k
        if not 1 <= k < m or gcd(k, m) != 1:
            raise ValueError(f"k = {k} must be coprime to p - 1 = {m} (gcd = {gcd(k, m)})")
        beta, gamma, kinv = pow(al, a, p), pow(al, k, p), pow(k, -1, m)
        raw = x % m - a * gamma
        delta = raw * kinv % m
        lhs = pow(beta, gamma, p) * pow(gamma, delta, p) % p
        rhs = pow(al, x % m, p)
        res = dict(m=m, xr=x % m, beta=beta, gamma=gamma, kinv=kinv, kk=k * kinv, raw=raw, delta=delta,
                   lhs=lhs, rhs=rhs, ok=lhs == rhs)
        # attack: the same k used for two different messages
        x1, x2 = vals["x1"] % m, vals["x2"] % m
        if x1 == x2:
            atk = {"err": "Use two different messages (x1 and x2 must differ mod p - 1)."}
        else:
            d1, d2 = (x1 - a * gamma) * kinv % m, (x2 - a * gamma) * kinv % m
            found = None
            for kc in _solve_lin(d1 - d2, x1 - x2, m):
                if pow(al, kc, p) != gamma:
                    continue
                for ac in _solve_lin(gamma, x1 - kc * d1, m):
                    if pow(al, ac, p) == beta:
                        found = (kc, ac)
                        break
                if found:
                    break
            atk = {"x1": x1, "x2": x2, "d1": d1, "d2": d2, "found": found,
                   "check": pow(al, found[1], p) if found else None}
    except ValueError as exc:
        err = str(exc)
    return render_template("elgamal.html", v=vals, res=res, err=err, atk=atk)


# ---------------------------------------------------------------------------
# Backend engine: every step of sign + verify with the real values, plus toy RSA by hand
# ---------------------------------------------------------------------------
def _mgf1(seed, length):
    out, c = b"", 0
    while len(out) < length:
        out += hashlib.sha256(seed + c.to_bytes(4, "big")).digest()
        c += 1
    return out[:length]


def _pss_open(sig, pub_numbers, signed_bytes):
    """Undo the RSA step with the public key and read the PSS fields (salt, H, H')."""
    n, e = pub_numbers.n, pub_numbers.e
    mod_bits = n.bit_length()
    em_len = (mod_bits - 1 + 7) // 8
    em = pow(int.from_bytes(sig, "big"), e, n).to_bytes(em_len, "big")
    h_len = 32
    masked, h, trailer = em[:em_len - h_len - 1], em[em_len - h_len - 1:-1], em[-1]
    db = bytearray(a ^ b for a, b in zip(masked, _mgf1(h, len(masked))))
    db[0] &= 0xFF >> (8 * em_len - (mod_bits - 1))
    idx = next((i for i, b in enumerate(db) if b != 0), None)
    ok_sep = idx is not None and db[idx] == 1
    salt = bytes(db[idx + 1:]) if ok_sep else b""
    m_hash = hashlib.sha256(signed_bytes).digest()
    h2 = hashlib.sha256(b"\x00" * 8 + m_hash + salt).digest()
    return {"em": em, "masked": bytes(masked), "h": h, "h2": h2, "salt": salt, "trailer": trailer,
            "m_hash": m_hash, "ok": ok_sep and trailer == 0xBC and h == h2, "em_len": em_len}


def _hx(b, n=32):
    return " ".join(f"{x:02x}" for x in b[:n]) + (" ..." if len(b) > n else "")


def _toy_rsa():
    a = request.args
    d = {"rp": "61", "rq": "53", "re": "17", "rm": "65", "rm2": a.get("rm", "65")}
    vals = {k: a.get(k, v).strip() for k, v in d.items()}
    if "rm2" not in a:
        vals["rm2"] = vals["rm"]
    out = {"v": vals, "err": None, "w": None}
    from math import gcd
    try:
        if not all(x.isdigit() for x in vals.values()):
            raise ValueError("Enter whole numbers in every field.")
        p, q, e, m, m2 = (int(vals[k]) for k in ("rp", "rq", "re", "rm", "rm2"))
        if p > 100000 or q > 100000:
            raise ValueError("Keep p and q below 100,000.")
        if not (_is_prime(p) and _is_prime(q)):
            raise ValueError("p and q must both be prime.")
        if p == q:
            raise ValueError("p and q must be different.")
        n, phi = p * q, (p - 1) * (q - 1)
        if not (1 < e < phi) or gcd(e, phi) != 1:
            raise ValueError(f"e must be between 2 and {phi - 1} and coprime to phi = {phi}. Try 17.")
        if m >= n or m2 >= n:
            raise ValueError(f"m and m' must be smaller than n = {n}.")
        dd = pow(e, -1, phi)
        sg = pow(m, dd, n)
        back = pow(sg, e, n)
        out["w"] = dict(p=p, q=q, e=e, m=m, m2=m2, n=n, phi=phi, d=dd, ed=e * dd, sig=sg, back=back, ok=back == m2)
    except ValueError as exc:
        out["err"] = str(exc)
    return out


@app.route("/engine")
def engine():
    signers = signer_choices()
    a = request.args
    default = next((s["id"] for s in signers if s["cert"]), signers[0]["id"] if signers else "")
    form = {"message": a.get("message", "Exam on 15 Dec at 09:00"), "signer": a.get("signer", default),
            "version": a.get("version", "v1"), "tamper": bool(a.get("tamper"))}
    chosen = next((s for s in signers if s["id"] == form["signer"]), None)
    t = err = None
    if chosen is None:
        err = "Choose a signer."
    else:
        try:
            msg = form["message"].replace("\r\n", "\n").encode("utf-8")
            key = load_private_key(chosen["key"], b"demo-signer-pass")
            cert = read_json(chosen["cert"]) if chosen["cert"] else None
            kw = {"certificate": cert} if cert else {"public_record": read_json(chosen["record"])}
            cont = sign_document(msg, "message.txt", key, doc_version=form["version"] or "v1", **kw)
            attrs = cont["signed_attributes"]
            canon = canonical_json(attrs)
            sig = b64d(cont["signature_b64"])
            pub = key.public_key()
            nums = pub.public_numbers()
            recv = msg + b"!" if form["tamper"] else msg
            rh = hashlib.sha256(recv).hexdigest()
            from dsigcert.keys import rsa_pss_verify
            math_ok = rsa_pss_verify(pub, canon, sig)
            pss = _pss_open(sig, nums, canon)
            chain = None
            if cert:
                store = TrustStore.from_directory(TRUST_DIR)
                chain = store.validate(cert, usage="document-signing")
            t = {"msg_len": len(form["message"]), "bytes_len": len(msg), "bytes_hex": _hx(msg), "hash": attrs["document"]["sha256"],
                 "canon": canon.decode(), "canon_len": len(canon), "pss": pss, "mhash": pss["m_hash"].hex(), "h": pss["h"].hex(), "h2": pss["h2"].hex(), "salt": pss["salt"].hex(),
                 "masked": _hx(pss["masked"], 24), "em": _hx(pss["em"], 24),
                 "sig_len": len(sig), "sig_hex": _hx(sig, 48), "n_bits": nums.n.bit_length(), "e": nums.e,
                 "recv_hash": rh, "hash_ok": rh == attrs["document"]["sha256"], "math_ok": math_ok,
                 "has_cert": bool(cert), "chain_ok": bool(chain and chain.ok),
                 "chain_msg": chain.message if chain else "UNKNOWN_SIGNER: no certificate in the trusted directory",
                 "signer": chosen["owner"], "tamper": form["tamper"]}
            t["final"] = t["hash_ok"] and t["math_ok"] and t["chain_ok"]
        except WrongPassphrase as exc:
            err = str(exc)
        except ValueError as exc:
            err = f"Signing failed: {exc}"
    return render_template("engine.html", signers=signers, form=form, t=t, err=err, toy=_toy_rsa())


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", 5000)), debug=False)
