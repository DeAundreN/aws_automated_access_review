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
| `signoff_packet_aws.md` / `.pdf` | The blank packet as generated: every account with access level and HR status, the exceptions, a Keep / Remove / Modify column and the 7.2.4 attestation block |
| `signoff_packet_aws_completed.pdf` | **Signed.** A decision and justification for every account, John's independent review of BruceWayne (the reviewer's own account) and Bruce Wayne's attestation, dated 2026-12-09 |

Three of the accounts are seeded test users (no password, no access keys), each caught by the rule it was built for:

| Test user | Exception raised |
|---|---|
| `test-terminated-user` | Terminated user still has access (High; 8.2.5, 7.2.4) |
| `test-overprivileged` | Admin access not justified by job function (High; 7.2.1, 7.2.2) |
| `test-orphan` | Account with no owner (Medium; 8.2.1, 8.2.2) |

The other two exceptions are real: `John` and `BruceWayne` had no owner because the roster is fictional. Both now carry an owner tag.

## Remediation results (2026-12-08)

[`access-review-2026-12-08/`](access-review-2026-12-08/) is a read-only rerun after remediation, showing every exception from 2026-12-06 closed.

| File | What it shows |
|---|---|
| `summary.md` | 2 accounts, 0 exceptions |
| `exceptions.csv` | Header only: no exceptions |
| `signoff_packet_aws_remediation.pdf` | **Signed.** Before and after counts (5 to 0), how each finding was resolved with its CloudTrail event, a Keep decision for each remaining account, and the attestation, dated 2026-12-09 |

Two findings stay on the record even though they are closed:

- **Late removal.** `test-terminated-user` was removed 23 days after termination. 8.2.5 requires immediate revocation, so this is recorded as a process finding, not hidden.
- **Admin in practice.** `BruceWayne` has `IAMFullAccess`, which can grant any permission. The tool rates him Standard because the access policy only counts `AdministratorAccess` as admin; the packet records this as an observation.

The signed PDFs are flattened: signatures are part of the page, not editable annotations. Git records each file's hash, so any later change shows up in history.
