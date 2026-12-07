# Access review summary: 2026-12-06

| Item | Value |
|---|---|
| Generated | 2026-12-07 04:10 UTC |
| Review period | 2026-06-07 to 2026-12-06 |
| AWS region | us-east-2 |
| Systems reviewed | AWS IAM (5 accounts) |
| HR source | hr_roster.csv |
| Access policy | config/access_policy.yaml |

*GitHub not reviewed: no --github-org given.*

## Exceptions by type and system

| Exception | Severity | PCI DSS | AWS IAM | Total |
|---|---|---|---|---|
| Terminated user still has access | High | 8.2.5, 7.2.4 | 1 | 1 |
| Admin access not justified by job function | High | 7.2.1, 7.2.2 | 1 | 1 |
| Console user without MFA | High | 8.4.1 | 0 | 0 |
| Account with no owner | Medium | 8.2.1, 8.2.2 | 3 | 3 |
| Inactive 90+ days | Medium | 8.2.6 | 0 | 0 |
| **Total** |  |  | 5 | 5 |

## PCI DSS v4.0.1 requirements covered

| Requirement | What this run provides | Result |
|---|---|---|
| 7.2.1, 7.2.2 | Admin access compared with each person's job function, using config/access_policy.yaml | 1 exception(s) |
| 7.2.4 | Review of every account, a tracked list of exceptions, and a sign-off packet for management's acknowledgment | Review done; sign-off packet awaits reviewer signature |
| 8.2.1, 8.2.2 | Every account tied to a person or an owner | 3 exception(s) |
| 8.2.5 | Access of terminated users | 1 exception(s) |
| 8.2.6 | Accounts inactive 90+ days | Checked, none found |
| 8.4.1 | MFA for console (interactive) access | Checked, none found |

## Files

- `exceptions.csv`: every exception with severity, requirement and action
- `signoff_packet_aws.md`
- `signoff_packet_aws.pdf`

## Next step

The reviewer marks a decision for every account in each sign-off packet, records the ticket for each removal or change, and signs the attestation. 7.2.4 needs that signed acknowledgment; the tool cannot provide it.
