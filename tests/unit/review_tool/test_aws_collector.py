"""IAM collection against moto's fake AWS. No request leaves this machine."""

import json

import boto3
import pytest
from moto import mock_aws

from access_review.aws_collector import allows_everything, collect_iam_accounts

ADMIN_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"
READ_ONLY_ARN = "arn:aws:iam::aws:policy/ReadOnlyAccess"
STAR = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
}
NARROW = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}],
}


@pytest.fixture
def iam(fake_aws_credentials):
    with mock_aws():
        yield boto3.client("iam", region_name="us-east-2")


def collect():
    return {
        a.username: a
        for a in collect_iam_accounts(boto3.Session(region_name="us-east-2"))
    }


def test_admin_via_attached_managed_policy(iam):
    iam.create_user(UserName="direct-admin")
    iam.attach_user_policy(UserName="direct-admin", PolicyArn=ADMIN_ARN)
    account = collect()["direct-admin"]
    assert account.is_admin
    assert account.admin_reason == "AdministratorAccess"


def test_admin_via_group(iam):
    iam.create_group(GroupName="admins")
    iam.attach_group_policy(GroupName="admins", PolicyArn=ADMIN_ARN)
    iam.create_user(UserName="group-admin")
    iam.add_user_to_group(GroupName="admins", UserName="group-admin")
    account = collect()["group-admin"]
    assert account.is_admin
    assert account.groups == ["admins"]
    assert "group admins" in account.admin_reason


def test_admin_via_inline_star_policy(iam):
    iam.create_user(UserName="inline-admin")
    iam.put_user_policy(
        UserName="inline-admin",
        PolicyName="everything",
        PolicyDocument=json.dumps(STAR),
    )
    account = collect()["inline-admin"]
    assert account.is_admin
    assert "inline everything allows *:*" in account.admin_reason


def test_admin_via_customer_managed_star_policy(iam):
    arn = iam.create_policy(PolicyName="custom-star", PolicyDocument=json.dumps(STAR))[
        "Policy"
    ]["Arn"]
    iam.create_user(UserName="custom-admin")
    iam.attach_user_policy(UserName="custom-admin", PolicyArn=arn)
    assert collect()["custom-admin"].is_admin


def test_narrow_and_read_only_policies_are_not_admin(iam):
    arn = iam.create_policy(PolicyName="narrow", PolicyDocument=json.dumps(NARROW))[
        "Policy"
    ]["Arn"]
    iam.create_user(UserName="reader")
    iam.attach_user_policy(UserName="reader", PolicyArn=arn)
    iam.attach_user_policy(UserName="reader", PolicyArn=READ_ONLY_ARN)
    account = collect()["reader"]
    assert not account.is_admin
    assert sorted(account.policies) == ["ReadOnlyAccess", "narrow"]


def test_console_password_mfa_keys_and_tags(iam):
    iam.create_user(
        UserName="person", Tags=[{"Key": "owner", "Value": "e1@example.com"}]
    )
    iam.create_login_profile(UserName="person", Password="Correct-Horse-9-Battery!")
    serial = iam.create_virtual_mfa_device(VirtualMFADeviceName="person-mfa")[
        "VirtualMFADevice"
    ]["SerialNumber"]
    iam.enable_mfa_device(
        UserName="person",
        SerialNumber=serial,
        AuthenticationCode1="123456",
        AuthenticationCode2="654321",
    )
    key_id = iam.create_access_key(UserName="person")["AccessKey"]["AccessKeyId"]

    account = collect()["person"]
    assert account.interactive is True
    assert account.mfa_enabled is True
    assert account.owner_tag == "e1@example.com"
    assert [k.key_id for k in account.access_keys] == [key_id]
    assert account.access_keys[0].status == "Active"


def test_user_with_no_password_no_mfa_no_keys(iam):
    iam.create_user(UserName="bare")
    account = collect()["bare"]
    assert account.interactive is False
    assert account.mfa_enabled is False
    assert account.access_keys == []
    assert account.last_activity is None
    assert account.created is not None


def test_configured_admin_policy_names_are_respected(iam):
    iam.create_user(UserName="iam-admin")
    iam.attach_user_policy(
        UserName="iam-admin", PolicyArn="arn:aws:iam::aws:policy/IAMFullAccess"
    )
    session = boto3.Session(region_name="us-east-2")
    default = collect_iam_accounts(session)[0]
    widened = collect_iam_accounts(session, ["AdministratorAccess", "IAMFullAccess"])[0]
    assert not default.is_admin
    assert widened.is_admin


def test_allows_everything_handles_lists_strings_and_deny():
    assert allows_everything(
        {"Statement": [{"Effect": "Allow", "Action": ["*"], "Resource": ["*"]}]}
    )
    assert allows_everything(
        '{"Statement": {"Effect": "Allow", "Action": "*", "Resource": "*"}}'
    )
    assert allows_everything(
        "%7B%22Statement%22%3A%7B%22Effect%22%3A%22Allow%22%2C"
        "%22Action%22%3A%22%2A%22%2C%22Resource%22%3A%22%2A%22%7D%7D"
    )
    assert not allows_everything(
        {"Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]}
    )
    assert not allows_everything(
        {
            "Statement": [
                {"Effect": "Allow", "Action": "*", "Resource": "arn:aws:s3:::bucket"}
            ]
        }
    )
