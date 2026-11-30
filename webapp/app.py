"""Minimal Flask interface for the Digital Signature & Certificate Verification System.

Run from the project root:   python webapp/app.py   then open http://127.0.0.1:5000
Binds to localhost only. Educational prototype - not hardened for deployment.
"""
import io
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from flask import Flask, render_template, request, send_file  # noqa: E402

from dsigcert import elgamal  # noqa: E402
from dsigcert.keys import WrongPassphrase, load_private_key, read_json  # noqa: E402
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


@app.route("/elgamal")
def elgamal_page():
    key, sig = elgamal.stinson_example()
    p = key.params.p
    lhs = pow(key.beta, sig[0], p) * pow(sig[0], sig[1], p) % p
    return render_template("elgamal.html", key=key, sig=sig, lhs=lhs, rhs=pow(2, 100, p))


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", 5000)), debug=False)
