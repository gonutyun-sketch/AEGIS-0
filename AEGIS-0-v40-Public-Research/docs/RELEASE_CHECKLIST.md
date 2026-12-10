# Maintainer checklist

- [x] Separate current policy source from historical vault archives and version logs.
- [x] Document threat assumptions, exclusions, research focus and disclosure process.
- [x] Create a local synthetic demonstration and candidate dependency pin.
- [ ] Confirm ownership and redistribution rights, including AI-assisted code; choose a license (MIT is a possible option if appropriate). Add the actual LICENSE only after owner approval. Until then no open-source license is granted by this package.
- [ ] Install a patched dependency in a clean environment; rerun all tests and demo against it.
- [ ] Run an independent dependency advisory scan and secret scan; resolve findings.
- [ ] Enable private vulnerability reporting; ensure the maintainer can review disclosures.
- [ ] Review code with a human who can explain the trust boundaries; do not use real data.
- [ ] Create a GitHub repository without personal identifying information or credentials; check the chosen community rules before posting.
- [ ] Controlled baseline benchmark and external review (not prerequisites for asking for design feedback, but prerequisites for comparative/security claims).
