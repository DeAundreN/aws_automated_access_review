"""HR roster, access policy, masking and the GitHub collector (with a fake gh)."""

import os
import subprocess

import pytest

from access_review.github_collector import GitHubError, collect_github_accounts
from access_review.hr import RosterError, find_owner, index_by_username, load_roster
from access_review.masking import mask
from access_review.policy import PolicyError, load_policy

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))
HEADER = (
    "employee_id,name,email,department,title,manager,status,"
    "termination_date,aws_username,github_username\n"
)


def write(tmp_path, name, text):
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return str(path)


# --- HR roster ---------------------------------------------------------------


def test_shipped_roster_loads_and_has_the_seeded_users():
    roster = load_roster(os.path.join(REPO_ROOT, "data", "hr_roster.csv"))
    index = index_by_username(roster, "aws")
    assert index["test-terminated-user"].is_terminated
    assert index["test-overprivileged"].title == "Marketing Coordinator"
    assert "test-orphan" not in index
    assert all(r.email.endswith("@example.com") for r in roster)


def test_roster_missing_column_is_rejected(tmp_path):
    path = write(tmp_path, "r.csv", "employee_id,name\nE1,A\n")
    with pytest.raises(RosterError, match="missing columns"):
        load_roster(path)


def test_roster_bad_status_and_date_are_rejected(tmp_path):
    bad_status = write(
        tmp_path, "a.csv", HEADER + "E1,A,a@example.com,D,T,M,gone,,a,\n"
    )
    with pytest.raises(RosterError, match="status"):
        load_roster(bad_status)
    bad_date = write(
        tmp_path,
        "b.csv",
        HEADER + "E1,A,a@example.com,D,T,M,terminated,14/11/2026,a,\n",
    )
    with pytest.raises(RosterError, match="YYYY-MM-DD"):
        load_roster(bad_date)


def test_duplicate_username_is_rejected(tmp_path):
    path = write(
        tmp_path,
        "r.csv",
        HEADER
        + "E1,A,a@example.com,D,T,M,active,,shared,\n"
        + "E2,B,b@example.com,D,T,M,active,,Shared,\n",
    )
    with pytest.raises(RosterError, match="both E1 and E2"):
        index_by_username(load_roster(path), "aws")


def test_find_owner_by_email_or_employee_id(tmp_path):
    roster = load_roster(
        write(tmp_path, "r.csv", HEADER + "E1,A,a@example.com,D,T,M,active,,,\n")
    )
    assert find_owner(roster, "A@Example.com").employee_id == "E1"
    assert find_owner(roster, "e1").employee_id == "E1"
    assert find_owner(roster, "") is None
    assert find_owner(roster, "someone-else") is None


# --- access policy -----------------------------------------------------------


def test_shipped_policy_loads():
    policy = load_policy(os.path.join(REPO_ROOT, "config", "access_policy.yaml"))
    assert policy["inactivity_days"] == 90
    assert (
        "Marketing Coordinator" not in policy["admin_access"]["aws"]["allowed_titles"]
    )
    assert "AdministratorAccess" in policy["aws_admin_policies"]


def test_policy_rejects_bad_inactivity_days(tmp_path):
    with pytest.raises(PolicyError):
        load_policy(write(tmp_path, "p.yaml", "inactivity_days: soon\n"))
    with pytest.raises(PolicyError):
        load_policy(write(tmp_path, "p.yaml", "inactivity_days: 0\n"))


# --- masking -----------------------------------------------------------------


def test_masks_account_ids_and_access_keys():
    text = (
        "arn:aws:iam::123456789012:user/x key AKIAIOSFODNN7EXAMPLE "
        "temp ASIAIOSFODNN7EXAMPL2"
    )
    masked = mask(text)
    assert "123456789012" not in masked
    assert "arn:aws:iam::************:user/x" in masked
    # Prefix and last 5 characters stay, so keys can still be told apart.
    assert "AKIA…AMPLE" in masked and "AKIAIOSFODNN7EXAMPLE" not in masked
    assert "ASIA…AMPL2" in masked and "ASIAIOSFODNN7EXAMPL2" not in masked


def test_masking_leaves_dates_and_short_numbers_alone():
    text = "2026-12-06T12:00:00.123456 user 42 phone 5551234567"
    assert mask(text) == text


# --- GitHub collector (fake gh, no network) ---------------------------------


class FakeGh:
    def __init__(self, members, admins, no_2fa=None):
        self.responses = {
            "role=all": members,
            "role=admin": admins,
            "filter=2fa_disabled": no_2fa,
        }
        self.commands = []

    def __call__(self, command, **kwargs):
        self.commands.append(command)
        query = command[5].split("?")[1].split("&")[0]
        logins = self.responses[query]
        if logins is None:
            return subprocess.CompletedProcess(
                command, 1, "", "HTTP 403: must be an owner"
            )
        return subprocess.CompletedProcess(command, 0, "\n".join(logins) + "\n", "")


def test_github_members_roles_and_2fa():
    gh = FakeGh(["alice", "bob"], ["alice"], no_2fa=["bob"])
    accounts = {a.username: a for a in collect_github_accounts("acme", runner=gh)}
    assert accounts["alice"].is_admin and accounts["alice"].mfa_enabled is True
    assert not accounts["bob"].is_admin and accounts["bob"].mfa_enabled is False
    assert all(a.interactive and a.system == "github" for a in accounts.values())
    assert all(c[:4] == ["gh", "api", "--method", "GET"] for c in gh.commands)


def test_github_2fa_unknown_without_owner_rights():
    gh = FakeGh(["alice"], [], no_2fa=None)
    assert collect_github_accounts("acme", runner=gh)[0].mfa_enabled is None


def test_github_errors_are_reported():
    def missing(*args, **kwargs):
        raise FileNotFoundError

    with pytest.raises(GitHubError, match="not installed"):
        collect_github_accounts("acme", runner=missing)
    with pytest.raises(GitHubError, match="failed"):
        collect_github_accounts("acme", runner=FakeGh(None, None))
