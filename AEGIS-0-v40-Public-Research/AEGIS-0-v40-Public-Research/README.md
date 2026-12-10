# AEGIS-0 | Public Research Edition v40-rc1

**Local research prototype for limiting sensitive-data exposure after an account compromise.**

AEGIS-0 demonstrates how tenant-scoped authorization, two-person export approval, persistent exposure budgets, selective export suspension, encrypted records and independently anchored audit checks can cooperate in a small reference monitor. It is not a new cryptographic primitive, a production enterprise security product, or a claim of resistance to every attacker.

> Synthetic data only. Do not deploy as a network service, use real credentials or store personal information. An AI-assisted prototype; no independent security audit.

## Architecture

```mermaid
flowchart TD
    A[Local request] --> B[Strict gateway]
    B --> C[Password and TOTP session]
    C --> D[Tenant and role policy]
    D --> E[Exposure budgets and export approvals]
    E --> F[Authenticated encrypted fixture records]
    E --> G[Transactional audit]
    G --> H[Independent checkpoint verification]
    H --> I[Encrypted snapshot inspection]
```

The current entry point is `enterprise_v35.AssuranceStore` with `enterprise_v35.gateway()`. Earlier modules remain as dependencies and regression targets; their standalone entry points are not the intended interface. The historical standalone vault archive is intentionally excluded: its separate Rust, post-quantum signing and hardware experiments were not integrated into this reference monitor. No network listener is provided.

## Quick start (disposable local environment)

Python 3.13+ with SQLite defensive configuration support is required. The candidate dependency in `requirements.txt` is a newer official release, **not yet tested in our environment**. Use a clean virtual environment; do not treat successful installation as a security assessment.

```sh
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python demo.py
python -m unittest -v
```

The demo uses generated test credentials and keys, an ephemeral SQLite DB, and a fixed test clock. It shows masked reads, MFA replay rejection, tenant separation, dual approval, selective export suspension, logout and exact-checkpoint snapshot inspection. It prints no credentials or raw private records.

See [verification](verification/RESULTS.md) for what was actually executed, [threat model](docs/THREAT_MODEL.md) for the assumptions, [comparison scope](docs/COMPARISON.md) for non-benchmark distinctions, and [security reporting](SECURITY.md) for disclosure guidance.

## What is not implemented

Production identity provisioning, SSO/WebAuthn, real device attestation, distributed limits, network defense, endpoint protection, hardware-backed keys, privileged-host defense, independent audit storage, live restore, high availability, independent security review. TOTP is not phishing-resistant. The fixed fixture roles, data and thresholds are not enterprise defaults. Audit capacity and global login limits can deny legitimate service. The backup inspector is not a restoration service. A same-process checkpoint in the demo is illustrative, not an independent trust anchor.

## Project status

This is a publication candidate, not a production release. v40-rc1 is a packaging/documentation/demo revision of v35, not a claim of new security strength. The source license has not been authorized by its owner; see [release checklist](docs/RELEASE_CHECKLIST.md). No GitHub repository or Reddit post has been created by this package.
