"""The exception rules: each account is checked against HR data and the policy.

| Rule              | Severity | PCI DSS v4.0.1 |
|-------------------|----------|----------------|
| TERMINATED_ACCESS | High     | 8.2.5, 7.2.4   |
| UNJUSTIFIED_ADMIN | High     | 7.2.1, 7.2.2   |
| NO_MFA            | High     | 8.4.1          |
| NO_OWNER          | Medium   | 8.2.1, 8.2.2   |
| INACTIVE_90       | Medium   | 8.2.6          |
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional

from access_review.hr import find_owner, index_by_username
from access_review.models import Account, HRRecord, ReviewException
from access_review.policy import SYSTEM_LABELS, admin_justified

RULES = {
    "TERMINATED_ACCESS": {
        "title": "Terminated user still has access",
        "severity": "High",
        "pci": "8.2.5, 7.2.4",
        "recommendation": "Remove the account now and confirm the removal "
        "date against the termination date.",
    },
    "UNJUSTIFIED_ADMIN": {
        "title": "Admin access not justified by job function",
        "severity": "High",
        "pci": "7.2.1, 7.2.2",
        "recommendation": "Remove admin access or document the business need "
        "and update config/access_policy.yaml.",
    },
    "NO_MFA": {
        "title": "Console user without MFA",
        "severity": "High",
        "pci": "8.4.1",
        "recommendation": "Enforce MFA for this user, or remove console access "
        "if it is not needed.",
    },
    "NO_OWNER": {
        "title": "Account with no owner",
        "severity": "Medium",
        "pci": "8.2.1, 8.2.2",
        "recommendation": "Assign an owner (HR record or owner tag) or remove "
        "the account.",
    },
    "INACTIVE_90": {
        "title": "Inactive 90+ days",
        "severity": "Medium",
        "pci": "8.2.6",
        "recommendation": "Disable or remove the account, or document why it "
        "must stay.",
    },
}

SEVERITY_ORDER = {"High": 0, "Medium": 1, "Low": 2}


def _exception(
    rule_id: str, account: Account, detail: str, person: Optional[HRRecord]
) -> ReviewException:
    rule = RULES[rule_id]
    return ReviewException(
        system=account.system,
        username=account.username,
        rule_id=rule_id,
        title=rule["title"],
        severity=rule["severity"],
        pci_requirements=rule["pci"],
        detail=detail,
        recommendation=rule["recommendation"],
        hr_name=person.name if person else "",
        hr_status=person.status if person else "",
    )


def inactive_days(account: Account, now: datetime) -> Optional[int]:
    """Days since last use; for a never-used account, days since creation.

    Returns None when neither is known (GitHub does not report last activity).
    """
    reference = account.last_activity or account.created
    if reference is None:
        return None
    return (now - reference).days


def check_account(
    account: Account,
    person: Optional[HRRecord],
    owner: Optional[HRRecord],
    policy: Dict[str, Any],
    now: datetime,
) -> List[ReviewException]:
    found = []

    # 1. Terminated user still has access.
    if person is not None and person.is_terminated:
        when = (
            f" on {person.termination_date.isoformat()}"
            if person.termination_date
            else ""
        )
        found.append(
            _exception(
                "TERMINATED_ACCESS",
                account,
                f"HR shows {person.name} terminated{when}, but the "
                f"{SYSTEM_LABELS.get(account.system, account.system)} account "
                "still exists.",
                person,
            )
        )

    # 2. Admin access the role doesn't justify. Skipped for terminated users:
    # the whole account is already marked for removal above.
    if account.is_admin and not (person is not None and person.is_terminated):
        justified, reason = admin_justified(policy, account.system, person or owner)
        if not justified:
            via = f" via {account.admin_reason}" if account.admin_reason else ""
            found.append(
                _exception(
                    "UNJUSTIFIED_ADMIN",
                    account,
                    f"Has admin access{via}; {reason}.",
                    person,
                )
            )

    # 3. No owner: no HR match and no owner tag.
    if person is None and not account.owner_tag:
        found.append(
            _exception(
                "NO_OWNER",
                account,
                "Not in the HR roster and has no owner tag, so no one is "
                "accountable for it.",
                None,
            )
        )
    elif person is None and owner is not None and owner.is_terminated:
        found.append(
            _exception(
                "NO_OWNER",
                account,
                f"Owner tag points to {owner.name}, who HR shows as terminated.",
                None,
            )
        )

    # 4. Inactive for the configured number of days (90 by default).
    days = inactive_days(account, now)
    threshold = policy["inactivity_days"]
    if days is not None and days >= threshold:
        if account.last_activity is None:
            detail = f"Never used since it was created {days} days ago."
        else:
            detail = f"Last used {days} days ago."
        found.append(_exception("INACTIVE_90", account, detail, person))

    # 5. Console (interactive) user without MFA.
    if account.interactive and account.mfa_enabled is False:
        kind = "console password" if account.system == "aws" else "org membership"
        found.append(
            _exception(
                "NO_MFA",
                account,
                f"Can sign in interactively ({kind}) with no MFA device.",
                person,
            )
        )

    return found


def evaluate(
    accounts: Dict[str, List[Account]],
    roster: List[HRRecord],
    policy: Dict[str, Any],
    now: datetime,
) -> List[ReviewException]:
    """Run every rule on every account in every system."""
    results = []
    for system, system_accounts in accounts.items():
        index = index_by_username(roster, system)
        for account in system_accounts:
            person = index.get(account.username.lower())
            owner = find_owner(roster, account.owner_tag)
            results.extend(check_account(account, person, owner, policy, now))
    results.sort(
        key=lambda e: (e.system, SEVERITY_ORDER.get(e.severity, 9), e.username)
    )
    return results
