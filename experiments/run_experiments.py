"""Experiments for the report (reproducible):

E1  Performance: RSA-PSS key generation / signing / verification for
    2048, 3072, 4096-bit keys, and educational ElGamal (2048-bit group).
E2  Signature size and document size independence (signing time vs document size).
E3  Tamper-detection rate: N random single-bit flips in the document and in
    the signature; every one must be rejected.

    python experiments/run_experiments.py [--quick]

Writes experiments/results/*.csv and *.png. Timings depend on the machine;
the shape of the results (not the exact numbers) is what matters.
"""
import argparse
import csv
import os
import secrets
import statistics
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from dsigcert import elgamal as eg  # noqa: E402
from dsigcert.canonical import b64d_strict, b64e  # noqa: E402
from dsigcert.keys import generate_keypair, rsa_pss_sign, rsa_pss_verify  # noqa: E402
from dsigcert.signer import sign_document  # noqa: E402
from dsigcert.verifier import verify_with_public_key  # noqa: E402

OUT = os.path.join(ROOT, "experiments", "results")


def timeit(fn, n):
    ts = []
    for _ in range(n):
        t = time.perf_counter(); fn(); ts.append((time.perf_counter() - t) * 1000)
    return statistics.median(ts)


def e1(quick):
    rows = []
    msg = b"x" * 1024
    for bits in (2048, 3072, 4096):
        nk = 3 if quick else 8
        kg = timeit(lambda: generate_keypair(bits), nk)
        k = generate_keypair(bits); pk = k.public_key()
        sig = rsa_pss_sign(k, msg)
        n = 20 if quick else 100
        rows.append({"scheme": f"RSA-PSS-{bits}", "keygen_ms": kg,
                     "sign_ms": timeit(lambda: rsa_pss_sign(k, msg), n),
                     "verify_ms": timeit(lambda: rsa_pss_verify(pk, msg, sig), n),
                     "signature_bytes": len(sig)})
    p = eg.rfc3526_params()
    key = eg.keygen(p); s = eg.sign(key, msg)
    n = 10 if quick else 40
    rows.append({"scheme": "ElGamal-2048 (pure Python)", "keygen_ms": timeit(lambda: eg.keygen(p), n),
                 "sign_ms": timeit(lambda: eg.sign(key, msg), n),
                 "verify_ms": timeit(lambda: eg.verify(p, key.beta, msg, s), n),
                 "signature_bytes": 2 * 256})
    return rows


def e2(quick):
    k = generate_keypair(3072)
    rows = []
    for size in (1_000, 100_000, 1_000_000, 10_000_000):
        doc = secrets.token_bytes(size)
        n = 3 if quick else 10
        t_sign = timeit(lambda: sign_document(doc, "d", k), n)
        c = sign_document(doc, "d", k)
        t_ver = timeit(lambda: verify_with_public_key(doc, c, k.public_key()), n)
        rows.append({"document_bytes": size, "sign_ms": t_sign, "verify_ms": t_ver,
                     "signature_bytes": len(b64d_strict(c["signature_b64"]))})
    return rows


def e3(quick):
    k = generate_keypair(3072); pk = k.public_key()
    doc = open(os.path.join(ROOT, "samples", "documents", "transcript_DU-2023-0457.csv"), "rb").read()
    c = sign_document(doc, "t.csv", k)
    sig = b64d_strict(c["signature_b64"])
    trials = 200 if quick else 1000
    doc_rej = sig_rej = 0
    for _ in range(trials):
        m = bytearray(doc); b = secrets.randbelow(len(m) * 8); m[b // 8] ^= 1 << (b % 8)
        doc_rej += not verify_with_public_key(bytes(m), c, pk).valid
        s = bytearray(sig); b = secrets.randbelow(len(s) * 8); s[b // 8] ^= 1 << (b % 8)
        c2 = dict(c, signature_b64=b64e(bytes(s)))
        sig_rej += not verify_with_public_key(doc, c2, pk).valid
    base_ok = verify_with_public_key(doc, c, pk).valid
    return [{"target": "original (control)", "trials": 1, "rejected": int(not base_ok), "rate_%": 0.0 if base_ok else 100.0},
            {"target": "document 1-bit flip", "trials": trials, "rejected": doc_rej, "rate_%": 100 * doc_rej / trials},
            {"target": "signature 1-bit flip", "trials": trials, "rejected": sig_rej, "rate_%": 100 * sig_rej / trials}]


def save(name, rows):
    with open(os.path.join(OUT, name), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0])); w.writeheader()
        for r in rows:
            w.writerow({k: (f"{v:.3f}" if isinstance(v, float) else v) for k, v in r.items()})


def plot(r1, r2):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    plt.rcParams.update({"font.size": 10, "axes.spines.top": False, "axes.spines.right": False})
    fig, ax = plt.subplots(figsize=(7, 3.6), dpi=150)
    names = [r["scheme"].replace(" (pure Python)", "\n(pure Python)") for r in r1]
    x = range(len(r1)); w = 0.38
    ax.bar([i - w / 2 for i in x], [r["sign_ms"] for r in r1], w, label="sign", color="#1f4e8c")
    ax.bar([i + w / 2 for i in x], [r["verify_ms"] for r in r1], w, label="verify", color="#7fa7d9")
    ax.set_yscale("log"); ax.set_ylabel("median time (ms, log scale)")
    ax.set_xticks(list(x)); ax.set_xticklabels(names)
    ax.set_title("E1. Signing and verification time per operation")
    ax.legend(frameon=False); fig.tight_layout()
    fig.savefig(os.path.join(OUT, "e1_sign_verify_times.png")); plt.close(fig)

    fig, ax = plt.subplots(figsize=(7, 3.4), dpi=150)
    xs = [r["document_bytes"] for r in r2]
    ax.plot(xs, [r["sign_ms"] for r in r2], "o-", color="#1f4e8c", label="sign (hash + RSA-PSS)")
    ax.plot(xs, [r["verify_ms"] for r in r2], "s-", color="#c2571a", label="verify (hash + RSA-PSS)")
    ax.set_xscale("log"); ax.set_yscale("log")
    ax.set_xlabel("document size (bytes)"); ax.set_ylabel("median time (ms)")
    ax.set_title("E2. RSA-3072 workflow time vs document size (signature stays 384 bytes)")
    ax.legend(frameon=False); fig.tight_layout()
    fig.savefig(os.path.join(OUT, "e2_document_size.png")); plt.close(fig)


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--quick", action="store_true")
    a = ap.parse_args()
    os.makedirs(OUT, exist_ok=True)
    print("E1 ..."); r1 = e1(a.quick); save("e1_performance.csv", r1)
    print("E2 ..."); r2 = e2(a.quick); save("e2_document_size.csv", r2)
    print("E3 ..."); r3 = e3(a.quick); save("e3_tamper_detection.csv", r3)
    plot(r1, r2)
    for name, rows in (("E1", r1), ("E2", r2), ("E3", r3)):
        print(f"\n{name}")
        for r in rows:
            print("  " + ", ".join(f"{k}={v:.2f}" if isinstance(v, float) else f"{k}={v}" for k, v in r.items()))


if __name__ == "__main__":
    main()
