# Evidence

Redacted outputs from real runs in my own AWS account (us-east-2). Account ID, full access key IDs and email addresses are masked.

| File | What it shows |
|---|---|
| `before-report-2026-12-03.csv` | First run: 2 High findings (no CloudTrail, no password policy) and 3 Medium |
| `after-report-2026-12-03.csv` | Report after remediation: 0 High findings. The only remaining Medium is the expected single-account SCP notice. |

## HR-reconciled access review (2026-12-06)

[`access-review-2026-12-06/`](access-review-2026-12-06/) is one run of `python -m access_review` against the same account, reconciled with the fictional roster in `data/hr_roster.csv`. Account ID and access key IDs are masked.

| File | What it shows |
|---|---|
| `summary.md` | Exception counts by type and the PCI DSS requirements covered |
| `exceptions.csv` | 5 exceptions: 2 High, 3 Medium |
| `signoff_packet_aws.md` / `.pdf` | Every account with access level and HR status, the exceptions, a Keep / Remove / Modify column and the 7.2.4 attestation block |

Three of the accounts are seeded test users (no password, no access keys), each caught by the rule it was built for:

| Test user | Exception raised |
|---|---|
| `test-terminated-user` | Terminated user still has access (High; 8.2.5, 7.2.4) |
| `test-overprivileged` | Admin access not justified by job function (High; 7.2.1, 7.2.2) |
| `test-orphan` | Account with no owner (Medium; 8.2.1, 8.2.2) |

The other two exceptions are real: `John` and `BruceWayne` have no owner because the roster is fictional. The packet is **unsigned**, so it is review evidence, not yet management's acknowledgment.
