# Evidence

Redacted outputs from real runs in my own AWS account (us-east-2). Account ID, full access key IDs and email addresses are masked.

| File | What it shows |
|---|---|
| `before-report-2026-12-03.csv` | First run: 2 High findings (no CloudTrail, no password policy) and 3 Medium |
| `after-report-2026-12-03.csv` | Report after remediation: 0 High findings. The only remaining Medium is the expected single-account SCP notice. |
