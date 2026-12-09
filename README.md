# Automated AWS Access Review — PCI DSS Evidence on a Schedule

> Built by DeAundre Nelson, PCI QSA · CISA · CISM

## The problem
As a QSA, I ask every client for proof that access is reviewed and that audit logging is on and tamper-evident. Most teams produce it by hand, once a year, with screenshots. This project produces that evidence automatically every 30 days.

## What it does
A scheduled Lambda function reviews an AWS account and emails a timestamped, severity-rated report:

| Check | What it looks for |
|---|---|
| IAM | MFA gaps, stale access keys, overly broad permissions |
| CloudTrail | Multi-region trail, log file validation |
| IAM Access Analyzer | Resources exposed outside the account |
| Security Hub | High/critical IAM-related findings |
| SCPs | Organization guardrails (not applicable: single account) |

Output: a CSV saved to S3 and emailed through SES. An AI summary from Claude Haiku 4.5 on Amazon Bedrock is built in (see "Known issues").

## Architecture
![Architecture](docs/architecture.png)

*Editable source: [`docs/architecture.dot`](docs/architecture.dot) (Graphviz).*

EventBridge (every 30 days) → Lambda → IAM / CloudTrail / Access Analyzer / Security Hub → CSV in S3 → Bedrock summary → SES email
Deployed with CloudFormation (stack: `aws-access-review`, region us-east-2).

## Results
| | Before | After |
|---|---|---|
| High findings | 2 | **0** |
| Remaining Medium | — | 1 expected SCP notice (single account, no AWS Organizations) |

Fixes I made:
- Enforced a strong account password policy
- Enabled a multi-region CloudTrail trail with log file validation
- Created an IAM Access Analyzer
- Rotated a 162-day-old access key, then deactivated and deleted the old one

Evidence: see [`evidence/`](evidence/) (redacted).

## HR-reconciled access review and reviewer sign-off
The scheduled Lambda finds misconfigurations, but it can't say whether each person *should* have their access. This local CLI answers that: it reconciles every IAM user against an HR roster and produces the sign-off packet a manager completes for PCI DSS 7.2.4.

**What it does**
1. Collects every IAM user with read-only calls: groups, attached and inline policies, admin access (`AdministratorAccess` or any policy allowing `*` on `*`), console password, MFA, access key age and last use, and the `owner` tag. GitHub org members are collected too when `--github-org` is given, through the signed-in `gh` CLI, so no token is stored.
2. Matches each account to `data/hr_roster.csv` (fictional people) by username.
3. Flags exceptions:

| Exception | Severity | PCI DSS v4.0.1 |
|---|---|---|
| Terminated user still has access | High | 8.2.5, 7.2.4 |
| Admin access not justified by job function (rules in `config/access_policy.yaml`) | High | 7.2.1, 7.2.2 |
| Console user without MFA | High | 8.4.1 |
| Account with no owner: no HR match and no owner tag | Medium | 8.2.1, 8.2.2 |
| Inactive 90+ days | Medium | 8.2.6 |

4. Writes to `reports/<date>/`: `exceptions.csv`, `signoff_packet_<system>.md` and `.pdf` (every account with access level and HR status, exceptions, a Keep / Remove / Modify decision column with justification, and the attestation block with reviewer name, title, signature and date), and `summary.md`. Account IDs and access key IDs are masked in every file.

**Run it**
```bash
pip install -r requirements.txt
python -m access_review run --region us-east-2 --profile default \
  --hr data/hr_roster.csv --out reports/2026-12-06/
# optional: --github-org <org>   --period-start YYYY-MM-DD   --no-pdf
```
`reports/` is git-ignored because it names real users. A redacted run and its signed sign-off packet are in [`evidence/access-review-2026-12-06/`](evidence/access-review-2026-12-06/); the post-remediation rerun (0 exceptions) and its signed packet are in [`evidence/access-review-2026-12-08/`](evidence/access-review-2026-12-08/).

**Seeded test results**

`scripts/seed_test_users.sh` creates three IAM users with no password and no access keys, under the path `/access-review-test/` and tagged `purpose=access-review-test`. `scripts/cleanup_test_users.sh` deletes only users with both markers. All three were caught:

| Test user | Setup | Exception raised |
|---|---|---|
| `test-terminated-user` | Roster: terminated 2026-11-14 | Terminated user still has access (High) |
| `test-overprivileged` | `AdministratorAccess`; roster: Marketing Coordinator | Admin access not justified by job function (High) |
| `test-orphan` | Not in roster, no owner tag | Account with no owner (Medium) |

**Sample output** (`summary.md`, 2026-12-06)

| Exception | Severity | PCI DSS | AWS IAM |
|---|---|---|---|
| Terminated user still has access | High | 8.2.5, 7.2.4 | 1 |
| Admin access not justified by job function | High | 7.2.1, 7.2.2 | 1 |
| Console user without MFA | High | 8.4.1 | 0 |
| Account with no owner | Medium | 8.2.1, 8.2.2 | 3 |
| Inactive 90+ days | Medium | 8.2.6 | 0 |

Two of the three ownerless accounts are my real IAM users, `John` and `BruceWayne`: the roster is fictional, so no one is on record as owning them. That is the finding an assessor would raise, and the fix is an `owner` tag or an HR record, not a code change.

**Tests:** `python -m pytest tests/unit/review_tool` runs 54 offline tests (moto and recorded fixtures), including one per exception rule, with no AWS calls.

## Credit, and what I added
This project starts from AJ Yawn's open-source [aws_automated_access_review](https://github.com/ajy0127/aws_automated_access_review), a lab from the GRC Engineering Club. His original README is kept in [`docs/ORIGINAL_README.md`](docs/ORIGINAL_README.md).

What I did on top of it:
- Deployed and ran it in my own AWS account, including troubleshooting a region mismatch and a Bedrock quota block
- Remediated every High finding the tool reported (2 → 0)
- Mapped each check to PCI DSS 4.0.1, SOC 2 and NIST 800-53, and wrote how an assessor would use the output
- Packaged the results as redacted, dated audit evidence

## Control mapping
Checked against the requirement text and testing procedures in PCI DSS v4.0.1 (June 2024). "Supports" means the tool produces evidence for part of the requirement; the gap column says what an assessor would still ask for.

| What the tool checks | PCI DSS v4.0.1 | Fit | Gap to close | SOC 2 | NIST 800-53 |
|---|---|---|---|---|---|
| Recurring review of IAM users, keys and permissions; HR-reconciled access review with exceptions, recommended actions and a sign-off packet | 7.2.4 | Meets, for AWS IAM | All three elements are evidenced for the 2026-12-06 review: the review of every account, remediation of each exception (tracked to CloudTrail events and confirmed by a 0-exception rerun on 2026-12-08), and management's signed acknowledgment, with an independent reviewer for the reviewer's own account. Other in-scope systems (GitHub, databases, applications) need the same review, and it must repeat at least every six months. | CC6.2, CC6.3 | AC-2 |
| Overly broad IAM permissions; external access found by IAM Access Analyzer; admin access compared with HR job function | 7.2.1, 7.2.2, 7.2.5 | Supports | Admin access is now checked against each person's job function using `config/access_policy.yaml`. Non-admin permissions are listed for the reviewer but not judged, and application and system accounts (7.2.5) still need a documented system need. | CC6.1, CC6.3 | AC-6 |
| Multi-region CloudTrail trail enabled | 10.2.1, 10.2.1.2 | Meets, for the AWS control plane | CloudTrail records AWS API activity, including administrative actions. Operating system, database and application logs on in-scope systems need their own logging. | CC7.2 | AU-2, AU-12 |
| CloudTrail log file validation enabled | 10.3.4 | Partial | Validation produces digest files that prove whether logs changed, but 10.3.4 requires that changes generate alerts. Closing it needs scheduled validation with alerting. | CC7.2 | AU-9 |
| Account password policy | 8.3.6 | Meets, if configured to the minimum | 8.3.6 requires at least 12 characters with both numeric and alphabetic characters. Applies to console passwords for user accounts. | CC6.1 | IA-5(1) |
| Terminated users who still have an account (HR roster vs. IAM) | 8.2.5 | Supports | 8.2.5 requires access to be revoked immediately at termination. A periodic review detects what offboarding missed; immediate revocation needs an HR-triggered offboarding process. | CC6.2 | AC-2(3), PS-4 |
| Accounts unused for 90+ days (sign-in or access key) | 8.2.6 | Supports | The tool flags accounts; 8.2.6 requires them to be removed or disabled within 90 days, which is still a manual step after review. | CC6.2 | AC-2(3) |
| Console users without MFA | 8.4.1 | Supports | Signing in to the AWS console over the internet is "non-console" access in PCI terms. 8.4.1 covers personnel with administrative access; 8.4.2 extends MFA to all access into the CDE. The tool flags every console user without MFA but does not enforce it. | CC6.1 | IA-2(1) |
| Access key older than 90 days | 8.3.9, 8.6.3 (closest) | Related | No PCI requirement names AWS access keys. The closest are periodic changes of single-factor credentials (8.3.9) and of application/system account credentials (8.6.3). The tool cites CIS 1.4. | CC6.1 | IA-5(1) |

## How an assessor would use this
Each run produces a dated report showing what was checked, what was found and what changed. That's recurring evidence for 7.2.4 instead of a one-time screenshot, and it shows the review happened on schedule. Paired with a manager's sign-off on each report, it covers the review, remediation and acknowledgment elements of 7.2.4.

## Known issues and lessons learned
- **Region:** the scripts default to us-east-1. My stack runs in us-east-2, so every command needs `--region us-east-2`.
- **Bedrock quota:** new AWS accounts can start with a Bedrock quota of 0. AWS declined the quota increase for this new account; the tool falls back to a generic summary. Next step: AWS Sales review, or calling the Anthropic API directly with the key stored in Secrets Manager.
- **SCP finding:** expected in a single account without AWS Organizations.

## Run it
```bash
./scripts/deploy.sh --email you@example.com --region us-east-2
./scripts/run_report.sh --region us-east-2
./scripts/cleanup.sh --region us-east-2   # tear down
```
Cost: about $1/month (author's estimate).

## What I'd build next
- Count `IAMFullAccess` as admin in `config/access_policy.yaml`, since it can grant any permission
- Scheduled CloudTrail log validation with an alert on failure (closes 10.3.4)
- Store logs and reports in S3 with Object Lock so they can't be altered (10.3.2, 10.5.1)
- Map every finding to its PCI DSS requirement directly in the CSV
- Track findings over time to show continuous compliance

## What I'd do differently in production
- **Schedule it.** Run the access review on a schedule (EventBridge and Lambda, like the main report) at least every six months, with the date tracked so a missed review is visible.
- **Ticket every removal.** Open a ticket for each Remove or Modify decision and link it in the packet, so remediation is tracked to closure rather than noted.
- **Pull HR data from the HRIS.** Read the roster from Workday, BambooHR or similar through its API instead of a CSV export, so terminations show up without anyone remembering to export.
- **Add identity provider connectors.** Okta and Google Workspace hold most real sign-ins; reviewing them alongside AWS and GitHub covers the accounts people actually use.
- **Collect signatures electronically.** Route the packet to the right manager for an e-signature and store the signed copy in write-once storage.

## What I learned
- An HR reconciliation finds problems a configuration scan can't: my own two IAM users have no owner on record, which no AWS setting would ever show.
- IAM paths and tags make test data safe to clean up. The cleanup script deletes a user only if it has both, so it can't touch a real account.
- "Admin" has to be defined. `AdministratorAccess` is obvious, but `IAMFullAccess` is admin in practice because it can grant anything, so the definition lives in a config file a reviewer can change.
- Small details break evidence: AWS keeps `ViewOnlyAccess` under a `job-function/` path, and a UTC timestamp put tomorrow's date on a report generated in the evening.
- PCI's "non-console access" means network access, so an AWS console sign-in counts. Reading the requirement text matters more than the familiar word.
