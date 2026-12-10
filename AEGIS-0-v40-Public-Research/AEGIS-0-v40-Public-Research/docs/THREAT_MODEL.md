# Threat model

## Research question
Can a small application-level reference monitor limit the exposure of synthetic customer records under a stolen ordinary user session, while preserving useful masked reads and requiring independent approval for sensitive exports?

## Assets and boundaries
- Record contents, session credentials, TOTP seeds, export approvals, exposure counters and audit state.
- Trusted: local OS, Python process, local provisioning operator, SQLite engine, supplied keys, test clock and independently retained audit/backup anchors.
- Untrusted: request bodies and credentials presented at the in-process gateway. Users may request only their assigned tenant/role functions. Privileged fixture methods are outside this boundary and must not be exposed to clients.
- Synthetic fixtures are public and contain no real personal information. The prototype does not protect their literal values as secrets.

| Claim to test | Mechanism | Limitation |
|---|---|---|
| Tenant and role boundaries | Explicit request scope and fixed roles | Not protection against a compromised host or direct DB access |
| Limit authorized-session exposure | Per-user and per-tenant budgets; two distinct approvers | An authorized output can still be copied; independent approver trust assumed |
| Contain suspect exports | Operator-triggered pause and invalidation | No automatic incident detection; in-flight or already returned data cannot be recalled |
| Verify stored data | Authenticated AES-GCM record encryption with bound identity | Keys and plaintext exist in trusted process memory; not a full-disk encryption system |
| Verify audit continuity | Exact trusted checkpoint and hash-chain verification | No externally operated anchor service; an unkeyed chain alone is not authentic |
| Verify snapshots | Authenticated encryption, trusted digest, schema and DB checks | Inspection only; no live restore or independently verified disaster recovery |

## Excluded threats
Compromised administrator/root or kernel, host malware, memory acquisition, malicious dependencies, physical compromise, device attestation failures, phishing-resistant authentication, distributed attacks and production availability. No assurance claim is made for these. Do not connect the demo to an external system.

## Evidence policy
Unit tests describe bounded scenarios, not a proof. A passing test count is not a security rating. No production breach prevention, formal verification, third-party audit, compliance certification or comparative superiority is claimed.
