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
| Control | PCI DSS 4.0.1 | SOC 2 | NIST 800-53 |
|---|---|---|---|
| Periodic review of user accounts and access | 7.2.4 | CC6.2, CC6.3 | AC-2 |
| Audit logs enabled for all users | 10.2.1 | CC7.2 | AU-2, AU-12 |
| Audit log integrity (file validation) | 10.3.4 | CC7.2 | AU-9 |
| Strong authentication settings | 8.3.6 | CC6.1 | IA-5 |

## How an assessor would use this
Each run produces a dated report showing what was checked, what was found and what changed. That's recurring evidence for 7.2.4 instead of a one-time screenshot, and it shows the review actually happened on schedule.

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
- Map every finding to its PCI DSS requirement directly in the CSV
- Store reports in S3 with Object Lock so evidence can't be altered
- Track findings over time to show continuous compliance
