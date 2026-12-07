"""Data shapes shared by the collectors, the rules and the reports.

Keeping these as plain dataclasses means the rules can be unit tested with
hand-built accounts, with no AWS or GitHub calls at all.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, datetime
from typing import Dict, List, Optional


@dataclass
class AccessKey:
    """An AWS access key: a long-lived credential for API calls."""

    key_id: str
    status: str  # "Active" or "Inactive"
    created: Optional[datetime] = None
    last_used: Optional[datetime] = None

    def age_days(self, now: datetime) -> Optional[int]:
        if self.created is None:
            return None
        return (now - self.created).days


@dataclass
class Account:
    """One account in one system, normalized so every rule works the same way."""

    system: str  # "aws" or "github"
    username: str
    arn: str = ""
    created: Optional[datetime] = None
    is_admin: bool = False
    admin_reason: str = ""
    groups: List[str] = field(default_factory=list)
    policies: List[str] = field(default_factory=list)
    # True when a person can sign in interactively: an AWS console password,
    # or GitHub org membership (every GitHub member signs in as a person).
    interactive: bool = False
    # None means "not known" (for example, GitHub 2FA status needs owner rights).
    mfa_enabled: Optional[bool] = None
    password_last_used: Optional[datetime] = None
    access_keys: List[AccessKey] = field(default_factory=list)
    tags: Dict[str, str] = field(default_factory=dict)

    @property
    def owner_tag(self) -> str:
        """The value of the "owner" tag, matched case-insensitively."""
        for key, value in self.tags.items():
            if key.lower() == "owner":
                return value.strip()
        return ""

    @property
    def last_activity(self) -> Optional[datetime]:
        """Most recent sign-in or access key use, if any was ever recorded."""
        times = [self.password_last_used] + [k.last_used for k in self.access_keys]
        times = [t for t in times if t is not None]
        return max(times) if times else None

    @property
    def access_level(self) -> str:
        if self.is_admin:
            return f"Admin ({self.admin_reason})" if self.admin_reason else "Admin"
        if self.system == "github":
            return "Member"
        if not self.policies:
            return "No policies"
        return "Standard"


@dataclass
class HRRecord:
    """One row of the HR roster."""

    employee_id: str
    name: str
    email: str
    department: str
    title: str
    manager: str
    status: str  # "active" or "terminated"
    termination_date: Optional[date] = None
    aws_username: str = ""
    github_username: str = ""

    @property
    def is_terminated(self) -> bool:
        return self.status.strip().lower() == "terminated"

    def username_for(self, system: str) -> str:
        return {"aws": self.aws_username, "github": self.github_username}.get(
            system, ""
        )


@dataclass
class ReviewException:
    """A finding the reviewer has to act on, with its PCI DSS mapping."""

    system: str
    username: str
    rule_id: str
    title: str
    severity: str  # "High" or "Medium"
    pci_requirements: str
    detail: str
    recommendation: str
    hr_name: str = ""
    hr_status: str = ""
