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
| Recurring review of IAM users, keys and permissions (every 30 days) | 7.2.4 | Supports | 7.2.4 also requires that inappropriate access is addressed and that management acknowledges access remains appropriate. The report is the review evidence; a manager sign-off on each report is still needed. | CC6.2, CC6.3 | AC-2 |
| Overly broad IAM permissions; external access found by IAM Access Analyzer | 7.2.2, 7.2.5 | Supports | Findings show where least privilege is not met; access still has to be tied to job function (users) or system need (application and system accounts). | CC6.1, CC6.3 | AC-6 |
| Multi-region CloudTrail trail enabled | 10.2.1, 10.2.1.2 | Meets, for the AWS control plane | CloudTrail records AWS API activity, including administrative actions. Operating system, database and application logs on in-scope systems need their own logging. | CC7.2 | AU-2, AU-12 |
| CloudTrail log file validation enabled | 10.3.4 | Partial | Validation produces digest files that prove whether logs changed, but 10.3.4 requires that changes generate alerts. Closing it needs scheduled validation with alerting. | CC7.2 | AU-9 |
| Account password policy | 8.3.6 | Meets, if configured to the minimum | 8.3.6 requires at least 12 characters with both numeric and alphabetic characters. Applies to console passwords for user accounts. | CC6.1 | IA-5(1) |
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
- Manager sign-off on each report (closes the acknowledgment element of 7.2.4)
- Scheduled CloudTrail log validation with an alert on failure (closes 10.3.4)
- Store logs and reports in S3 with Object Lock so they can't be altered (10.3.2, 10.5.1)
- Map every finding to its PCI DSS requirement directly in the CSV
- Track findings over time to show continuous compliance
