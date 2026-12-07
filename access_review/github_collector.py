"""Collect GitHub organization members through the gh CLI.

gh keeps its own login in your system keychain, so no token is read, stored or
written by this tool. Only read-only GET requests are made.
"""

from __future__ import annotations

import subprocess
from typing import Callable, List, Optional, Set

from access_review.models import Account

Runner = Callable[..., subprocess.CompletedProcess]


class GitHubError(RuntimeError):
    """gh is missing, not signed in, or the org could not be read."""


def _logins(org: str, query: str, runner: Runner) -> Set[str]:
    command = [
        "gh",
        "api",
        "--method",
        "GET",
        "--paginate",
        f"orgs/{org}/members?{query}&per_page=100",
        "--jq",
        ".[].login",
    ]
    try:
        result = runner(command, capture_output=True, text=True, check=False)
    except FileNotFoundError:
        raise GitHubError("The gh CLI is not installed. See https://cli.github.com")
    if result.returncode != 0:
        raise GitHubError(
            f"gh api orgs/{org}/members failed: {result.stderr.strip() or 'no output'}"
        )
    return {line.strip() for line in result.stdout.splitlines() if line.strip()}


def collect_github_accounts(org: str, runner: Optional[Runner] = None) -> List[Account]:
    runner = runner or subprocess.run
    everyone = _logins(org, "role=all", runner)
    admins = _logins(org, "role=admin", runner)

    # Listing members without 2FA needs org owner rights. Without them, MFA is
    # recorded as unknown rather than guessed.
    try:
        no_2fa: Optional[Set[str]] = _logins(org, "filter=2fa_disabled", runner)
    except GitHubError:
        no_2fa = None

    accounts = []
    for login in sorted(everyone, key=str.lower):
        accounts.append(
            Account(
                system="github",
                username=login,
                is_admin=login in admins,
                admin_reason="org owner" if login in admins else "",
                interactive=True,
                mfa_enabled=None if no_2fa is None else login not in no_2fa,
            )
        )
    return accounts
