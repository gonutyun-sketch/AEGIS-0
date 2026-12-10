# Verification record

- Full original v35 regression suite: **196/196 passed** (118.353 s, exit 0). Ran `python -m unittest -v` on the original extracted source. All included `enterprise*.py` and `test*.py` files are byte-identical to that source.
- New public demo: **7/7 scenarios passed**, exit 0, on the packaged source (`python demo.py`).
- Runtime: Python 3.13.5, SQLite 3.46.1, cryptography 46.0.4 (OpenSSL 3.5.5). See environment.txt and raw logs.
- Candidate update to cryptography 51.0.1: official release documentation checked; download failed in this environment. No tests were run on this candidate. The old pin is retained solely as historical evidence, not a deployment recommendation. Security fixes exist after 46.0.4. An advisory scan was not run; pip-audit is unavailable.
- Basic pattern scan of selected text files found no matches for four common credential patterns; it is not comprehensive secret detection.
- No independent audit, real-world deployment, hardware tests, external penetration test, full memory isolation, controlled comparison, or live recovery was performed. The archived v18 vault and its tests are not part of this release.

Raw logs: full-suite.txt, demo.txt, environment.txt, dependency-download.txt, basic-secret-check.txt. Results are bounded evidence of functional behavior in a synthetic lab, not a security rating.
