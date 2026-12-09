# User access review sign-off: AWS IAM

> **Status: signed.** This is the blank packet as the tool generated it. The completed copy, with decisions, justifications, the independent review of BruceWayne by John and the signed attestation (2026-12-09), is [`signoff_packet_aws_completed.pdf`](signoff_packet_aws_completed.pdf). Remediation results are in [`../access-review-2026-12-08/`](../access-review-2026-12-08/).

| Item | Value |
|---|---|
| System | AWS IAM |
| Review period | 2026-06-07 to 2026-12-06 |
| Generated | 2026-12-07 04:10 UTC |
| Accounts reviewed | 5 |
| Exceptions | 5 (2 High, 3 Medium) |
| HR source | hr_roster.csv |
| Access policy | config/access_policy.yaml |

> PCI DSS v4.0.1 Requirement 7.2.4 requires this review of all user accounts and related access privileges at least once every six months.

## 1. Accounts

| # | Account | Access level | Sign-in | Last activity | HR match | HR status | Exceptions | Decision (Keep / Remove / Modify) | Justification |
|---|---|---|---|---|---|---|---|---|---|
| 1 | BruceWayne | Standard | No console | Never | No match | Not in HR | Account with no owner (Medium) | [ ] Keep  [ ] Remove  [ ] Modify |  |
| 2 | John | Standard | Console, MFA on | 2026-12-07 | No match | Not in HR | Account with no owner (Medium) | [ ] Keep  [ ] Remove  [ ] Modify |  |
| 3 | test-orphan | Standard | No console | Never | No match | Not in HR | Account with no owner (Medium) | [ ] Keep  [ ] Remove  [ ] Modify |  |
| 4 | test-overprivileged | Admin (AdministratorAccess) | No console | Never | Priya Raman, Marketing Coordinator (Marketing) | Active | Admin access not justified by job function (High) | [ ] Keep  [ ] Remove  [ ] Modify |  |
| 5 | test-terminated-user | Standard | No console | Never | Jordan Blake, Accounts Payable Analyst (Finance) | Terminated | Terminated user still has access (High) | [ ] Keep  [ ] Remove  [ ] Modify |  |

## 2. Flagged exceptions

| Account | Exception | Severity | PCI DSS | Detail | Recommended action |
|---|---|---|---|---|---|
| test-overprivileged | Admin access not justified by job function | High | 7.2.1, 7.2.2 | Has admin access via AdministratorAccess; 'Marketing Coordinator' in Marketing is not allowed admin access in AWS under config/access_policy.yaml. | Remove admin access or document the business need and update config/access_policy.yaml. |
| test-terminated-user | Terminated user still has access | High | 8.2.5, 7.2.4 | HR shows Jordan Blake terminated on 2026-11-14, but the AWS account still exists. | Remove the account now and confirm the removal date against the termination date. |
| BruceWayne | Account with no owner | Medium | 8.2.1, 8.2.2 | Not in the HR roster and has no owner tag, so no one is accountable for it. | Assign an owner (HR record or owner tag) or remove the account. |
| John | Account with no owner | Medium | 8.2.1, 8.2.2 | Not in the HR roster and has no owner tag, so no one is accountable for it. | Assign an owner (HR record or owner tag) or remove the account. |
| test-orphan | Account with no owner | Medium | 8.2.1, 8.2.2 | Not in the HR roster and has no owner tag, so no one is accountable for it. | Assign an owner (HR record or owner tag) or remove the account. |

## 3. Access detail

| Account | Groups | Policies | Access keys | Created |
|---|---|---|---|---|
| BruceWayne | PCIGroup | AmazonS3FullAccess, ReadOnlyAccess (group PCIGroup) | none | 2026-11-30 |
| John | PCIGroup | IAMFullAccess, AmazonSESFullAccess, AWSSecurityHubFullAccess, AmazonS3FullAccess, AmazonCloudWatchRUMFullAccess, AmazonEventBridgeFullAccess, AmazonBedrockFullAccess, AWSCloudFormationFullAccess, AWSLambda_FullAccess, AccessReviewCreateAnalyzer (inline), AccessReviewCreateTrail (inline), ReadOnlyAccess (group PCIGroup) | AKIA…M3OSO active, 3 days old, last used 2026-12-07 | 2026-06-24 |
| test-orphan | none | ViewOnlyAccess | none | 2026-12-07 |
| test-overprivileged | none | AdministratorAccess | none | 2026-12-07 |
| test-terminated-user | none | ViewOnlyAccess | none | 2026-12-07 |

## 4. Reviewer instructions

1. For every account, mark one decision and write a justification. Flagged accounts need a justification whatever the decision.
2. For each Remove or Modify decision, record the ticket or change that makes it, and keep it with this packet.
3. Do not review your own account; ask another manager to cover it.
4. Sign and date the attestation, then store the signed packet as evidence.

## 5. Attestation

I have reviewed the accounts above and confirm access remains appropriate based on job function, and that exceptions have been addressed.

| | |
|---|---|
| Reviewer name | |
| Title | |
| Signature | |
| Date | |
