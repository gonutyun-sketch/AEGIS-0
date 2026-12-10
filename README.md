# AEGIS-0 | Public Research Edition v40-rc1

**Local research prototype for limiting sensitive-data exposure after an account compromise.**

AEGIS-0 demonstrates how tenant-scoped authorization, two-person export approval, persistent exposure budgets, selective export suspension, encrypted records and independently anchored audit checks can cooperate in a small reference monitor. It is not a new cryptographic primitive, a production enterprise security product, or a claim of resistance to every attacker.

> Synthetic data only. Do not deploy as a network service, use real credentials or store personal information. An AI-assisted prototype; no independent security audit.

## Repository status

Initial documentation only; the full v40 source and test package has not yet been uploaded. The original local publication candidate reported 196 automated tests and seven demonstration scenarios, but this repository does not yet contain the artifacts necessary to reproduce those results. A newer dependency candidate remains untested. No open-source license has yet been granted by the owner.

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

## What is not implemented

Production identity provisioning, SSO/WebAuthn, real device attestation, distributed limits, network defense, endpoint protection, hardware-backed keys, privileged-host defense, independent audit storage, live restore, high availability, independent security review. TOTP is not phishing-resistant. The backup inspector is not a restoration service.
