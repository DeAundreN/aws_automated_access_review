"""Shared fixtures for the access_review tests. Nothing here calls AWS or GitHub."""

import os
import sys
from datetime import date, datetime, timedelta, timezone

import pytest

# Make the repo root importable so `import access_review` works under pytest.
REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from access_review.models import AccessKey, Account, HRRecord  # noqa: E402

NOW = datetime(2026, 12, 6, 12, 0, tzinfo=timezone.utc)
POLICY = {
    "inactivity_days": 90,
    "admin_access": {
        "aws": {
            "allowed_titles": ["Cloud Security Engineer"],
            "allowed_departments": [],
        },
        "github": {"allowed_titles": [], "allowed_departments": ["Engineering"]},
    },
    "aws_admin_policies": ["AdministratorAccess"],
}


def days_ago(days):
    return NOW - timedelta(days=days)


def make_account(username, **overrides):
    values = dict(system="aws", username=username, created=days_ago(10))
    values.update(overrides)
    return Account(**values)


def make_person(employee_id, aws_username="", **overrides):
    values = dict(
        employee_id=employee_id,
        name=f"Person {employee_id}",
        email=f"{employee_id.lower()}@example.com",
        department="Security",
        title="Cloud Security Engineer",
        manager="Manager",
        status="active",
        aws_username=aws_username,
    )
    values.update(overrides)
    return HRRecord(**values)


@pytest.fixture
def now():
    return NOW


@pytest.fixture
def policy():
    return dict(POLICY)


@pytest.fixture
def fake_aws_credentials(monkeypatch):
    """Fake credentials so boto3 can never reach a real account."""
    for name in ("AWS_PROFILE", "AWS_DEFAULT_PROFILE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-2")
    monkeypatch.setenv("AWS_CONFIG_FILE", os.devnull)
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", os.devnull)
    # moto only knows AWS managed policies (AdministratorAccess etc.) if asked.
    monkeypatch.setenv("MOTO_IAM_LOAD_MANAGED_POLICIES", "true")


__all__ = [
    "AccessKey",
    "NOW",
    "POLICY",
    "date",
    "days_ago",
    "make_account",
    "make_person",
]
