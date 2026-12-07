"""Report files and the full CLI run against moto (no real AWS calls)."""

import csv
import os
import re
from datetime import date

import boto3
import pytest
from moto import mock_aws

from access_review.cli import main
from access_review.models import AccessKey
from access_review.reports import ATTESTATION, RunInfo, write_reports
from access_review.rules import evaluate

from .conftest import NOW, days_ago, make_account, make_person

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))
FAKE_ACCOUNT_ID = "123456789012"


def info(**overrides):
    values = dict(
        generated=NOW,
        period_start=date(2026, 6, 7),
        period_end=date(2026, 12, 6),
        roster_file="data/hr_roster.csv",
        policy_file="config/access_policy.yaml",
        region="us-east-2",
        skipped={"github": "no --github-org given"},
    )
    values.update(overrides)
    return RunInfo(**values)


@pytest.fixture
def report_dir(tmp_path, policy):
    roster = [make_person("E1", "leaver", status="terminated")]
    accounts = {
        "aws": [
            make_account(
                "leaver",
                arn=f"arn:aws:iam::{FAKE_ACCOUNT_ID}:user/leaver",
                access_keys=[
                    AccessKey(
                        "AKIAIOSFODNN7EXAMPLE", "Active", days_ago(200), days_ago(1)
                    )
                ],
            ),
            make_account("orphan|pipe"),
        ]
    }
    exceptions = evaluate(accounts, roster, policy, NOW)
    for e in exceptions:
        e.detail += f" (arn:aws:iam::{FAKE_ACCOUNT_ID}:user/{e.username})"
    write_reports(str(tmp_path), accounts, exceptions, roster, info())
    return tmp_path


def test_all_files_are_written(report_dir):
    assert sorted(os.listdir(report_dir)) == [
        "exceptions.csv",
        "signoff_packet_aws.md",
        "signoff_packet_aws.pdf",
        "summary.md",
    ]
    assert (report_dir / "signoff_packet_aws.pdf").read_bytes().startswith(b"%PDF")


def test_exceptions_csv_has_one_row_per_exception(report_dir):
    with open(report_dir / "exceptions.csv", newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    assert {(r["username"], r["rule_id"]) for r in rows} == {
        ("leaver", "TERMINATED_ACCESS"),
        ("orphan|pipe", "NO_OWNER"),
    }
    assert all(
        r["severity"] and r["pci_dss_requirements"] and r["recommended_action"]
        for r in rows
    )


def test_packet_has_accounts_decisions_and_attestation(report_dir):
    text = (report_dir / "signoff_packet_aws.md").read_text(encoding="utf-8")
    assert "2026-06-07 to 2026-12-06" in text
    assert "Decision (Keep / Remove / Modify)" in text
    assert text.count("[ ] Keep  [ ] Remove  [ ] Modify") == 2
    assert ATTESTATION in text
    assert "at least once every six months" in text
    for field in ("Reviewer name", "Title", "Signature", "Date"):
        assert f"| {field} | |" in text
    assert "orphan\\|pipe" in text  # pipes can't break the Markdown table


def test_summary_counts_and_requirements(report_dir):
    text = (report_dir / "summary.md").read_text(encoding="utf-8")
    assert "| Terminated user still has access | High | 8.2.5, 7.2.4 | 1 | 1 |" in text
    assert "| Account with no owner | Medium | 8.2.1, 8.2.2 | 1 | 1 |" in text
    assert "| **Total** |  |  | 2 | 2 |" in text
    assert "GitHub not reviewed: no --github-org given" in text
    for requirement in ("7.2.1, 7.2.2", "7.2.4", "8.2.5", "8.2.6", "8.4.1"):
        assert f"| {requirement} |" in text


def test_no_account_id_or_full_key_in_any_output(report_dir):
    for name in os.listdir(report_dir):
        data = (report_dir / name).read_bytes()
        if name.endswith(".pdf"):
            continue  # PDF text is compressed; its input passes through mask()
        text = data.decode("utf-8")
        assert FAKE_ACCOUNT_ID not in text, name
        assert not re.search(r"AKIA[A-Z0-9]{16}", text), name


def test_cli_end_to_end_with_seeded_users(tmp_path, fake_aws_credentials, capsys):
    with mock_aws():
        iam = boto3.client("iam", region_name="us-east-2")
        tags = [{"Key": "purpose", "Value": "access-review-test"}]
        for name in ("test-terminated-user", "test-overprivileged", "test-orphan"):
            iam.create_user(UserName=name, Path="/access-review-test/", Tags=tags)
        iam.attach_user_policy(
            UserName="test-overprivileged",
            PolicyArn="arn:aws:iam::aws:policy/AdministratorAccess",
        )
        out = tmp_path / "out"
        code = main(
            [
                "run",
                "--region",
                "us-east-2",
                "--hr",
                os.path.join(REPO_ROOT, "data", "hr_roster.csv"),
                "--policy",
                os.path.join(REPO_ROOT, "config", "access_policy.yaml"),
                "--out",
                str(out),
            ]
        )
    assert code == 0
    with open(out / "exceptions.csv", newline="", encoding="utf-8") as handle:
        found = {(r["username"], r["rule_id"]) for r in csv.DictReader(handle)}
    assert found == {
        ("test-terminated-user", "TERMINATED_ACCESS"),
        ("test-overprivileged", "UNJUSTIFIED_ADMIN"),
        ("test-orphan", "NO_OWNER"),
    }
    assert "Wrote 4 files" in capsys.readouterr().out
    # moto's fake account ID must not appear in the packet.
    assert "123456789012" not in (out / "signoff_packet_aws.md").read_text(
        encoding="utf-8"
    )


def test_cli_reports_bad_roster(tmp_path, capsys):
    bad = tmp_path / "r.csv"
    bad.write_text("name\nA\n", encoding="utf-8")
    assert main(["run", "--hr", str(bad)]) == 2
    assert "missing columns" in capsys.readouterr().err


def test_cli_rejects_backwards_period(tmp_path, capsys):
    code = main(
        [
            "run",
            "--hr",
            os.path.join(REPO_ROOT, "data", "hr_roster.csv"),
            "--policy",
            os.path.join(REPO_ROOT, "config", "access_policy.yaml"),
            "--period-start",
            "2026-12-01",
            "--period-end",
            "2026-06-01",
        ]
    )
    assert code == 2
    assert "after" in capsys.readouterr().err
