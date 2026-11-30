# Demonstration script (≈ 8 minutes)

| Time | Show | Say |
|---|---|---|
| 0:00 | README §6 | Problem: scanned signatures prove nothing; goal = integrity + evidence of key possession + certified identity. |
| 0:45 | `docs/diagrams/architecture.png` | Three parties: classroom CA (offline), signer, verifier. Only the `trust/` folder is public. |
| 1:30 | `python demo.py` steps 1–2 | Sign with RSA-PSS: we sign canonical attributes containing SHA-256 of the file. Verify → VALID, chain to pinned root. |
| 2:30 | steps 3–4 | One character changed → DOCUMENT_MODIFIED. One bit of σ flipped → SIGNATURE_INVALID. |
| 3:15 | step 5 | Unrelated public key → WRONG_KEY. |
| 3:45 | step 6 | Impostor copies the Controller's name: maths alone says valid for *that* key, trust check says UNKNOWN_SIGNER. Key point of the project. |
| 4:30 | step 7, 8 | Revoked certificate → CERT_REVOKED; empty signature file handled safely. |
| 5:00 | `python webapp/app.py` | Sign the research summary in the browser, download `.sig.json`, verify it, then verify the tampered notice. Show trusted directory page. |
| 6:30 | `python -m dsigcert elgamal-demo` | Hand example p=467; 2048-bit ElGamal; k reuse recovers the private key and forges a signature. |
| 7:15 | `python -m pytest -q`, `experiments/results/*.png` | 73 tests pass; 1000/1000 bit flips rejected; timings. |
| 7:45 | Report §9 | Limitations: classroom trust model, no timestamping, signature ≠ legal intent. |
