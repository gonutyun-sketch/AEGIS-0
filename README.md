# AEGIS-0 | Public Research Edition v40-rc1

A local, AI-assisted cybersecurity research prototype exploring how to limit sensitive-data exposure after an account compromise.

Instead of assuming every intrusion can be prevented, AEGIS-0 investigates how independent authorization and data-release controls can reduce potential damage.

> **Research only.** Use synthetic data in a disposable local environment. Do not deploy as a network service or use real credentials or personal information. This project has not undergone independent security review.

## Research features

- Authenticated AES-256 encryption for fixture records and backups
- Password and time-based one-time password (TOTP) authentication
- Tenant-scoped access control and least-privilege policies
- Two-person approval for sensitive-data exports
- Persistent cumulative access limits and selective export suspension
- Tamper-evident audit records and encrypted snapshot inspection

## Architecture

```mermaid
flowchart TD
    A[Local request] --> B[Request validation]
    B --> C[Password and TOTP session]
    C --> D[Tenant and role policy]
    D --> E[Exposure budgets and export approvals]
    E --> F[Authenticated encrypted fixture records]
    E --> G[Transactional audit]
    G --> H[Checkpoint verification]
    H --> I[Encrypted snapshot inspection]
```

## Source and documentation

The original research package is available in [AEGIS-0-v40-Public-Research/](AEGIS-0-v40-Public-Research/). Its 41 tracked files have been preserved without content changes; the redundant outer directory has been removed.

- [Project README and local demo instructions](AEGIS-0-v40-Public-Research/README.md)
- [Threat model](AEGIS-0-v40-Public-Research/docs/THREAT_MODEL.md)
- [Verification record and raw logs](AEGIS-0-v40-Public-Research/verification/RESULTS.md)
- [Comparison scope](AEGIS-0-v40-Public-Research/docs/COMPARISON.md)
- [Security reporting guidance](AEGIS-0-v40-Public-Research/SECURITY.md)
- [한국어 설명서](AEGIS-0-v40-Public-Research/README.ko.md)

## Verification and limitations

The supplied local verification record reports 196 passing regression tests and seven successful demonstration scenarios using Python 3.13.5 and cryptography 46.0.4. These are historical functional-test results, not an independent security assessment. The newer dependency candidate was not tested; the historical dependency is not recommended for deployment. The repository reorganization does not constitute a new test run.

Production identity integration, distributed authorization limits, network and endpoint defense, hardware-backed keys, privileged-host protection, live recovery, independent audit storage and independent security review are outside this prototype's verified scope. TOTP is not phishing-resistant.

No open-source license has yet been authorized by the owner. See the [release checklist](AEGIS-0-v40-Public-Research/docs/RELEASE_CHECKLIST.md).

## Feedback welcome

Feedback on the threat model, authorization invariants, audit trust assumptions and practical deployment limitations is welcome. Please follow the security reporting guidance for suspected vulnerabilities.

## Research update: v44-rc1

[Local v44 verification report](research-updates/v44/RESULTS.md) — 169 completed tests reported in the local research environment. The v44 source package and raw logs are not yet uploaded; the source directory above remains v40-rc1. This is a report-only update, not a new source release.
