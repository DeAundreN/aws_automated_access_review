"""Collect every IAM user with read-only API calls.

Only List* and Get* IAM operations are used, so this needs nothing beyond
read access (the AWS managed policy IAMReadOnlyAccess covers all of it).
"""

from __future__ import annotations

import json
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import unquote

from botocore.exceptions import ClientError

from access_review.models import AccessKey, Account

AWS_MANAGED_PREFIX = "arn:aws:iam::aws:policy/"


def _pages(client, operation: str, result_key: str, **kwargs) -> Iterable[Any]:
    """Yield every item from a paginated IAM call."""
    if client.can_paginate(operation):
        for page in client.get_paginator(operation).paginate(**kwargs):
            for item in page.get(result_key, []):
                yield item
        return
    marker = None
    while True:
        call_args = dict(kwargs, Marker=marker) if marker else dict(kwargs)
        page = getattr(client, operation)(**call_args)
        for item in page.get(result_key, []):
            yield item
        if not page.get("IsTruncated"):
            return
        marker = page["Marker"]


def _as_document(document: Any) -> Dict[str, Any]:
    """Policy documents arrive as a dict, or as URL-encoded JSON text."""
    if isinstance(document, dict):
        return document
    return json.loads(unquote(document))


def _as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def allows_everything(document: Any) -> bool:
    """True if any Allow statement grants every action ("*") on every resource."""
    statements = _as_list(_as_document(document).get("Statement"))
    for statement in statements:
        if statement.get("Effect") != "Allow":
            continue
        if "*" in _as_list(statement.get("Action")) and "*" in _as_list(
            statement.get("Resource")
        ):
            return True
    return False


class IamCollector:
    def __init__(self, iam_client, admin_policy_names: Iterable[str]):
        self.iam = iam_client
        self.admin_policy_names = set(admin_policy_names)
        self._managed_policy_cache: Dict[str, bool] = {}

    def _managed_policy_is_admin(self, name: str, arn: str) -> bool:
        if name in self.admin_policy_names:
            return True
        # AWS managed policies other than the configured ones are not treated
        # as admin, so their (large) documents don't need fetching.
        if arn.startswith(AWS_MANAGED_PREFIX):
            return False
        if arn not in self._managed_policy_cache:
            policy = self.iam.get_policy(PolicyArn=arn)["Policy"]
            version = self.iam.get_policy_version(
                PolicyArn=arn, VersionId=policy["DefaultVersionId"]
            )
            self._managed_policy_cache[arn] = allows_everything(
                version["PolicyVersion"]["Document"]
            )
        return self._managed_policy_cache[arn]

    def _policies_for(self, kind: str, name: str) -> Tuple[List[str], List[str]]:
        """Return (policy labels, admin reasons) for a user or group."""
        if kind == "user":
            attached = _pages(
                self.iam,
                "list_attached_user_policies",
                "AttachedPolicies",
                UserName=name,
            )
            inline = _pages(
                self.iam, "list_user_policies", "PolicyNames", UserName=name
            )
            get_inline = lambda p: self.iam.get_user_policy(  # noqa: E731
                UserName=name, PolicyName=p
            )
            suffix = ""
        else:
            attached = _pages(
                self.iam,
                "list_attached_group_policies",
                "AttachedPolicies",
                GroupName=name,
            )
            inline = _pages(
                self.iam, "list_group_policies", "PolicyNames", GroupName=name
            )
            get_inline = lambda p: self.iam.get_group_policy(  # noqa: E731
                GroupName=name, PolicyName=p
            )
            suffix = f" (group {name})"

        labels, admin_reasons = [], []
        for policy in attached:
            labels.append(policy["PolicyName"] + suffix)
            if self._managed_policy_is_admin(policy["PolicyName"], policy["PolicyArn"]):
                admin_reasons.append(policy["PolicyName"] + suffix)
        for policy_name in inline:
            labels.append(f"{policy_name} (inline){suffix}")
            document = get_inline(policy_name)["PolicyDocument"]
            if allows_everything(document):
                admin_reasons.append(f"inline {policy_name} allows *:*{suffix}")
        return labels, admin_reasons

    def _has_console_password(self, username: str) -> bool:
        try:
            self.iam.get_login_profile(UserName=username)
            return True
        except ClientError as error:
            if error.response["Error"]["Code"] == "NoSuchEntity":
                return False
            raise

    def _access_keys(self, username: str) -> List[AccessKey]:
        keys = []
        for key in _pages(
            self.iam, "list_access_keys", "AccessKeyMetadata", UserName=username
        ):
            last_used = self.iam.get_access_key_last_used(
                AccessKeyId=key["AccessKeyId"]
            ).get("AccessKeyLastUsed", {})
            keys.append(
                AccessKey(
                    key_id=key["AccessKeyId"],
                    status=key["Status"],
                    created=key.get("CreateDate"),
                    last_used=last_used.get("LastUsedDate"),
                )
            )
        return keys

    def collect_user(self, user: Dict[str, Any]) -> Account:
        username = user["UserName"]
        groups = [
            g["GroupName"]
            for g in _pages(
                self.iam, "list_groups_for_user", "Groups", UserName=username
            )
        ]
        policies, admin_reasons = self._policies_for("user", username)
        for group in groups:
            group_policies, group_admin = self._policies_for("group", group)
            policies.extend(group_policies)
            admin_reasons.extend(group_admin)

        mfa_devices = list(
            _pages(self.iam, "list_mfa_devices", "MFADevices", UserName=username)
        )
        tags = {
            t["Key"]: t["Value"]
            for t in _pages(self.iam, "list_user_tags", "Tags", UserName=username)
        }
        return Account(
            system="aws",
            username=username,
            arn=user.get("Arn", ""),
            created=user.get("CreateDate"),
            is_admin=bool(admin_reasons),
            admin_reason=", ".join(admin_reasons),
            groups=groups,
            policies=policies,
            interactive=self._has_console_password(username),
            mfa_enabled=bool(mfa_devices),
            password_last_used=user.get("PasswordLastUsed"),
            access_keys=self._access_keys(username),
            tags=tags,
        )

    def collect(self) -> List[Account]:
        users = sorted(
            _pages(self.iam, "list_users", "Users"), key=lambda u: u["UserName"].lower()
        )
        return [self.collect_user(user) for user in users]


def collect_iam_accounts(
    session, admin_policy_names: Optional[Iterable[str]] = None
) -> List[Account]:
    """Collect all IAM users using a boto3 session."""
    names = (
        admin_policy_names
        if admin_policy_names is not None
        else ["AdministratorAccess"]
    )
    return IamCollector(session.client("iam"), names).collect()
