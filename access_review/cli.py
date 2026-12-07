"""Command line: python -m access_review run --hr data/hr_roster.csv ..."""

from __future__ import annotations

import argparse
import os
import sys
from datetime import date, datetime, timedelta, timezone
from typing import Dict, List, Optional

from access_review.hr import RosterError, load_roster
from access_review.models import Account
from access_review.policy import PolicyError, load_policy
from access_review.reports import RunInfo, system_name, write_reports
from access_review.rules import evaluate

DEFAULT_POLICY = os.path.join("config", "access_policy.yaml")
# 7.2.4 requires a review at least every six months, so that is the default
# review period.
DEFAULT_PERIOD_DAYS = 182


def _iso_date(value: str) -> date:
    try:
        return date.fromisoformat(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"'{value}' is not a YYYY-MM-DD date")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m access_review",
        description="HR-reconciled user access review with reviewer sign-off packets.",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("run", help="Collect accounts, reconcile, write reports")
    run.add_argument("--hr", required=True, help="HR roster CSV")
    run.add_argument("--region", default="us-east-2", help="AWS region for the session")
    run.add_argument("--profile", default=None, help="AWS CLI profile (optional)")
    run.add_argument(
        "--out", default=None, help="Output folder (default: reports/<today>/)"
    )
    run.add_argument("--policy", default=DEFAULT_POLICY, help="Access policy YAML")
    run.add_argument(
        "--github-org", default=None, help="Also review this GitHub org (uses gh)"
    )
    run.add_argument("--period-start", type=_iso_date, default=None)
    run.add_argument("--period-end", type=_iso_date, default=None)
    run.add_argument(
        "--no-pdf", action="store_true", help="Write Markdown packets only"
    )
    return parser


def collect(args: argparse.Namespace, policy: dict) -> Dict[str, List[Account]]:
    # Imported here so --help works even if boto3 is not installed.
    import boto3
    from botocore.exceptions import BotoCoreError, ClientError

    from access_review.aws_collector import collect_iam_accounts

    accounts: Dict[str, List[Account]] = {}
    session = boto3.Session(profile_name=args.profile, region_name=args.region)
    try:
        accounts["aws"] = collect_iam_accounts(session, policy["aws_admin_policies"])
    except (BotoCoreError, ClientError) as error:
        raise SystemExit(f"Could not read IAM: {error}")

    if args.github_org:
        from access_review.github_collector import GitHubError, collect_github_accounts

        try:
            accounts["github"] = collect_github_accounts(args.github_org)
        except GitHubError as error:
            raise SystemExit(f"Could not read GitHub: {error}")
    return accounts


def run(args: argparse.Namespace) -> int:
    now = datetime.now(timezone.utc)
    try:
        roster = load_roster(args.hr)
        policy = load_policy(args.policy)
    except (OSError, RosterError, PolicyError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2

    # Dates people read (review period, folder name) use the local date;
    # the Generated timestamp stays in UTC.
    today = now.astimezone().date()
    period_end = args.period_end or today
    period_start = args.period_start or period_end - timedelta(days=DEFAULT_PERIOD_DAYS)
    if period_start > period_end:
        print("Error: --period-start is after --period-end", file=sys.stderr)
        return 2
    out_dir = args.out or os.path.join("reports", today.isoformat())

    print("Collecting accounts (read-only)...")
    accounts = collect(args, policy)
    exceptions = evaluate(accounts, roster, policy, now)

    skipped = {}
    if not args.github_org:
        skipped["github"] = "no --github-org given"
    info = RunInfo(
        generated=now,
        period_start=period_start,
        period_end=period_end,
        roster_file=args.hr,
        policy_file=args.policy,
        region=args.region,
        skipped=skipped,
    )
    written = write_reports(
        out_dir, accounts, exceptions, roster, info, not args.no_pdf
    )

    for system, system_accounts in accounts.items():
        count = sum(1 for e in exceptions if e.system == system)
        print(
            f"  {system_name(system)}: {len(system_accounts)} accounts, {count} exceptions"
        )
    for e in exceptions:
        print(
            f"  [{e.severity}] {e.system}/{e.username}: {e.title} (PCI {e.pci_requirements})"
        )
    print(f"Wrote {len(written)} files to {out_dir}")
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "run":
        return run(args)
    return 1
