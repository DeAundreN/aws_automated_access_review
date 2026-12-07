"""Load config/access_policy.yaml and decide whether admin access is justified."""

from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

import yaml

from access_review.models import HRRecord

SYSTEM_LABELS = {"aws": "AWS", "github": "GitHub"}
DEFAULT_POLICY: Dict[str, Any] = {
    "inactivity_days": 90,
    "admin_access": {},
    "aws_admin_policies": ["AdministratorAccess"],
}


class PolicyError(ValueError):
    """The access policy file is not valid."""


def load_policy(path: str) -> Dict[str, Any]:
    with open(path, encoding="utf-8") as handle:
        loaded = yaml.safe_load(handle) or {}
    if not isinstance(loaded, dict):
        raise PolicyError(f"{path} must contain a YAML mapping")
    policy = dict(DEFAULT_POLICY)
    policy.update(loaded)
    try:
        policy["inactivity_days"] = int(policy["inactivity_days"])
    except (TypeError, ValueError):
        raise PolicyError("inactivity_days must be a whole number")
    if policy["inactivity_days"] < 1:
        raise PolicyError("inactivity_days must be at least 1")
    return policy


def admin_justified(
    policy: Dict[str, Any], system: str, person: Optional[HRRecord]
) -> Tuple[bool, str]:
    """Return (justified, reason) for one admin account."""
    if person is None:
        return False, "no HR record, so no job function to justify admin access"
    rules = (policy.get("admin_access") or {}).get(system) or {}
    titles = {t.strip().lower() for t in rules.get("allowed_titles") or []}
    departments = {d.strip().lower() for d in rules.get("allowed_departments") or []}
    if person.title.strip().lower() in titles:
        return True, f"title '{person.title}' is allowed admin access"
    if person.department.strip().lower() in departments:
        return True, f"department '{person.department}' is allowed admin access"
    return (
        False,
        f"'{person.title}' in {person.department or 'no department'} is not "
        f"allowed admin access in {SYSTEM_LABELS.get(system, system)} under "
        "config/access_policy.yaml",
    )
