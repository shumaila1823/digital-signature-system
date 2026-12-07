"""End-to-end: CLI round trip and the shipped sample scenarios."""
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def run(*args, env=None):
    e = dict(os.environ, **(env or {}))
    return subprocess.run([sys.executable, "-m", "dsigcert", *args], cwd=ROOT, env=e,
                          capture_output=True, text=True)


def test_cli_full_workflow(tmp_path):
    env = {"RP": "cli-root-pass", "IP": "cli-int-pass", "SP": "cli-signer-pass"}
    pki, keys = str(tmp_path / "pki"), str(tmp_path / "keys")
    assert run("init-pki", "--pki", pki, "--org", "CLI Uni", "--bits", "2048",
               "--root-passphrase-env", "RP", "--int-passphrase-env", "IP", env=env).returncode == 0
    assert run("keygen", "--name", "Registrar", "--role", "Registrar", "--out", keys,
               "--bits", "2048", "--passphrase-env", "SP", env=env).returncode == 0
    rec = os.path.join(keys, "registrar.pub.json")
    r = run("issue-cert", "--pki", pki, "--record", rec, "--int-passphrase-env", "IP", env=env)
    assert r.returncode == 0
    cert = r.stdout.strip().split("-> ")[-1]
    doc = tmp_path / "letter.txt"
    doc.write_text("Letter of recommendation (synthetic)\n")
    assert run("sign", "--doc", str(doc), "--key", os.path.join(keys, "registrar.key.pem"),
               "--cert", cert, "--passphrase-env", "SP", env=env).returncode == 0
    sig = str(doc) + ".sig.json"
    ok = run("verify", "--doc", str(doc), "--sig", sig, "--trust", os.path.join(pki, "trust"))
    assert ok.returncode == 0 and "RESULT: VALID" in ok.stdout
    doc.write_text("Letter of recommendation (synthetic)!\n")
    bad = run("verify", "--doc", str(doc), "--sig", sig, "--trust", os.path.join(pki, "trust"))
    assert bad.returncode == 1 and "DOCUMENT_MODIFIED" in bad.stdout
    missing = run("verify", "--doc", str(doc), "--sig", sig + ".nope", "--trust", pki)
    assert missing.returncode == 2 and "MISSING_SIGNATURE" in missing.stdout
    wrong = run("sign", "--doc", str(doc), "--key", os.path.join(keys, "registrar.key.pem"),
                "--passphrase-env", "RP", env=env)
    assert wrong.returncode != 0 and "wrong passphrase" in wrong.stderr


def test_shipped_sample_scenarios():
    sys.path.insert(0, os.path.join(ROOT, "scripts"))
    import verify_samples
    rows = verify_samples.run()
    failed = [r for r in rows if r["outcome"] != "PASS"]
    assert not failed, failed


def test_web_app_verify_page():
    sys.path.insert(0, os.path.join(ROOT, "webapp"))
    import io
    import app as webapp
    c = webapp.app.test_client()
    assert c.get("/").status_code == 200
    assert b"CHAIN_OK" in c.get("/directory").data
    s = os.path.join(ROOT, "samples")
    with open(os.path.join(s, "documents", "exam_notice.txt"), "rb") as d, \
         open(os.path.join(s, "signatures", "exam_notice.txt.sig.json"), "rb") as g:
        r = c.post("/verify", data={"document": (io.BytesIO(d.read()), "exam_notice.txt"),
                                    "signature": (io.BytesIO(g.read()), "x.sig.json"),
                                    "mode": "trust"}, content_type="multipart/form-data")
    # the page now also lists sample scenarios (which mention INVALID codes), so check the verdict box itself
    assert b'class="verdict ok">VALID' in r.data and b'class="verdict bad"' not in r.data
    r = c.post("/verify", data={"document": (io.BytesIO(b"x"), "a.txt"), "mode": "trust"},
               content_type="multipart/form-data")
    assert b"needs both" in r.data


def test_web_app_sample_scenarios_and_pages():
    sys.path.insert(0, os.path.join(ROOT, "webapp"))
    import app as webapp
    c = webapp.app.test_client()
    for url in ("/", "/lab", "/how", "/sign", "/verify", "/directory", "/elgamal"):
        assert c.get(url).status_code == 200, url
    import scenarios
    for sc in scenarios.SCENARIOS:
        assert b"AS EXPECTED" in c.get("/verify?scenario=" + sc[0]).data, sc[0]
    assert b"Private key recovered" in c.get("/elgamal").data
