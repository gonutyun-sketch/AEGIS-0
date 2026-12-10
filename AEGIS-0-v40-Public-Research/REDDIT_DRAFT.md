# Draft (publish only after reviewing repository and community rules)

**Title:** AEGIS-0: a local prototype for limiting sensitive-data exposure after account compromise — design feedback welcome

I have been building an AI-assisted, synthetic-data-only research prototype to explore a specific question: how can application-level authorization limit the amount of sensitive data exposed if an ordinary user session is compromised?

The prototype combines tenant-scoped access control, TOTP-based sessions, persistent exposure budgets, two-person export approval, selective export suspension, authenticated record encryption and checkpoint-based audit/backup verification. The demo runs locally with generated fixtures; there is no server or live customer data.

This is not a new cipher, a production-ready security product, or an independently audited system. It assumes a trusted host and operator. Hardware protection, distributed policy enforcement, production identity management and live restore remain out of scope. The repository documents the actual test environment and dependency update limitations.

I would appreciate design feedback on:
- Whether the threat model and trust boundaries are stated clearly.
- Whether the authorization, approval and exposure-budget policies make sense for this narrow research question.
- Which established architecture or evaluation baseline would be appropriate for a fair comparison.

Source and reproducible demo: [insert repository URL after publishing]

Thanks for any constructive feedback. Please report sensitive findings privately using the repository's security policy after the reporting channel is configured.
