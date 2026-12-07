"""Every exception rule, tested with hand-built accounts (no AWS calls)."""

from datetime import date

from access_review.models import AccessKey
from access_review.rules import RULES, check_account, evaluate, inactive_days

from .conftest import days_ago, make_account, make_person


def rule_ids(found):
    return sorted(e.rule_id for e in found)


# --- TERMINATED_ACCESS: High, 8.2.5 / 7.2.4 ---------------------------------


def test_terminated_user_with_account_is_flagged(now, policy):
    person = make_person(
        "E1", "jdoe", status="terminated", termination_date=date(2026, 11, 14)
    )
    found = check_account(make_account("jdoe"), person, None, policy, now)
    assert rule_ids(found) == ["TERMINATED_ACCESS"]
    assert found[0].severity == "High"
    assert found[0].pci_requirements == "8.2.5, 7.2.4"
    assert "2026-11-14" in found[0].detail


def test_active_user_is_not_flagged_as_terminated(now, policy):
    found = check_account(
        make_account("jdoe"), make_person("E1", "jdoe"), None, policy, now
    )
    assert found == []


def test_terminated_admin_gets_one_terminated_finding_not_two(now, policy):
    person = make_person("E1", "jdoe", status="terminated", title="Analyst")
    account = make_account("jdoe", is_admin=True, admin_reason="AdministratorAccess")
    assert rule_ids(check_account(account, person, None, policy, now)) == [
        "TERMINATED_ACCESS"
    ]


# --- UNJUSTIFIED_ADMIN: High, 7.2.1 / 7.2.2 ---------------------------------


def test_admin_with_unlisted_title_is_flagged(now, policy):
    person = make_person(
        "E2", "priya", title="Marketing Coordinator", department="Marketing"
    )
    account = make_account("priya", is_admin=True, admin_reason="AdministratorAccess")
    found = check_account(account, person, None, policy, now)
    assert rule_ids(found) == ["UNJUSTIFIED_ADMIN"]
    assert found[0].severity == "High"
    assert found[0].pci_requirements == "7.2.1, 7.2.2"
    assert "Marketing Coordinator" in found[0].detail


def test_admin_with_allowed_title_is_not_flagged(now, policy):
    account = make_account("marcus", is_admin=True, admin_reason="AdministratorAccess")
    assert check_account(account, make_person("E3", "marcus"), None, policy, now) == []


def test_admin_allowed_by_department(now, policy):
    person = make_person("E4", department="Engineering", title="Developer")
    account = make_account("dev", system="github", is_admin=True)
    assert check_account(account, person, None, policy, now) == []


def test_admin_service_account_is_judged_by_its_owner(now, policy):
    owner = make_person("E3", title="Cloud Security Engineer")
    account = make_account("svc", is_admin=True, tags={"owner": "e3@example.com"})
    assert check_account(account, None, owner, policy, now) == []


def test_admin_with_no_hr_record_is_flagged(now, policy):
    account = make_account("ghost", is_admin=True, tags={"owner": "nobody"})
    found = check_account(account, None, None, policy, now)
    assert rule_ids(found) == ["UNJUSTIFIED_ADMIN"]
    assert "no HR record" in found[0].detail


# --- NO_OWNER: Medium, 8.2.1 / 8.2.2 ----------------------------------------


def test_account_with_no_hr_match_and_no_owner_tag_is_flagged(now, policy):
    found = check_account(make_account("test-orphan"), None, None, policy, now)
    assert rule_ids(found) == ["NO_OWNER"]
    assert found[0].severity == "Medium"
    assert found[0].pci_requirements == "8.2.1, 8.2.2"


def test_owner_tag_counts_as_an_owner(now, policy):
    account = make_account("svc", tags={"Owner": "someone@example.com"})
    assert check_account(account, None, None, policy, now) == []


def test_owner_tag_pointing_to_terminated_employee_is_flagged(now, policy):
    owner = make_person("E9", status="terminated")
    account = make_account("svc", tags={"owner": "e9@example.com"})
    found = check_account(account, None, owner, policy, now)
    assert rule_ids(found) == ["NO_OWNER"]
    assert "terminated" in found[0].detail


# --- INACTIVE_90: Medium, 8.2.6 ---------------------------------------------


def test_key_unused_for_90_days_is_flagged(now, policy):
    key = AccessKey("AKIAEXAMPLE000000001", "Active", days_ago(200), days_ago(90))
    account = make_account("old", created=days_ago(300), access_keys=[key])
    found = check_account(account, make_person("E5", "old"), None, policy, now)
    assert rule_ids(found) == ["INACTIVE_90"]
    assert found[0].pci_requirements == "8.2.6"
    assert "90 days" in found[0].detail


def test_activity_89_days_ago_is_not_flagged(now, policy):
    account = make_account(
        "recent", created=days_ago(300), password_last_used=days_ago(89)
    )
    assert check_account(account, make_person("E5", "recent"), None, policy, now) == []


def test_never_used_account_older_than_90_days_is_flagged(now, policy):
    account = make_account("never", created=days_ago(120))
    found = check_account(account, make_person("E5", "never"), None, policy, now)
    assert rule_ids(found) == ["INACTIVE_90"]
    assert "Never used" in found[0].detail


def test_newest_activity_wins(now):
    key = AccessKey("AKIAEXAMPLE000000001", "Active", days_ago(400), days_ago(5))
    account = make_account(
        "x", created=days_ago(400), password_last_used=days_ago(300), access_keys=[key]
    )
    assert inactive_days(account, now) == 5


def test_unknown_activity_is_not_flagged(now, policy):
    account = make_account("gh", system="github", created=None)
    assert inactive_days(account, now) is None


def test_inactivity_threshold_comes_from_policy(now, policy):
    policy["inactivity_days"] = 30
    account = make_account("x", created=days_ago(45))
    assert rule_ids(
        check_account(account, make_person("E5", "x"), None, policy, now)
    ) == ["INACTIVE_90"]


# --- NO_MFA: High, 8.4.1 ----------------------------------------------------


def test_console_user_without_mfa_is_flagged(now, policy):
    account = make_account("john", interactive=True, mfa_enabled=False)
    found = check_account(account, make_person("E6", "john"), None, policy, now)
    assert rule_ids(found) == ["NO_MFA"]
    assert found[0].severity == "High"
    assert found[0].pci_requirements == "8.4.1"


def test_console_user_with_mfa_is_not_flagged(now, policy):
    account = make_account("john", interactive=True, mfa_enabled=True)
    assert check_account(account, make_person("E6", "john"), None, policy, now) == []


def test_api_only_user_without_mfa_is_not_flagged(now, policy):
    account = make_account("ci", interactive=False, mfa_enabled=False)
    assert check_account(account, make_person("E6", "ci"), None, policy, now) == []


def test_unknown_mfa_is_not_flagged(now, policy):
    account = make_account(
        "gh", system="github", interactive=True, mfa_enabled=None, created=None
    )
    assert check_account(account, make_person("E6"), None, policy, now) == []


# --- evaluate(): the seeded test users, end to end --------------------------


def test_seeded_test_users_each_raise_their_expected_exception(now, policy):
    roster = [
        make_person(
            "E1003",
            "test-terminated-user",
            status="terminated",
            title="Accounts Payable Analyst",
            department="Finance",
        ),
        make_person(
            "E1004",
            "test-overprivileged",
            title="Marketing Coordinator",
            department="Marketing",
        ),
    ]
    accounts = {
        "aws": [
            make_account("test-terminated-user", policies=["ViewOnlyAccess"]),
            make_account(
                "test-overprivileged", is_admin=True, admin_reason="AdministratorAccess"
            ),
            make_account("test-orphan", policies=["ViewOnlyAccess"]),
        ]
    }
    found = {(e.username, e.rule_id) for e in evaluate(accounts, roster, policy, now)}
    assert found == {
        ("test-terminated-user", "TERMINATED_ACCESS"),
        ("test-overprivileged", "UNJUSTIFIED_ADMIN"),
        ("test-orphan", "NO_OWNER"),
    }


def test_usernames_match_hr_case_insensitively(now, policy):
    roster = [make_person("E1", "Jdoe", status="terminated")]
    found = evaluate({"aws": [make_account("jdoe")]}, roster, policy, now)
    assert [e.rule_id for e in found] == ["TERMINATED_ACCESS"]


def test_results_are_sorted_high_first(now, policy):
    accounts = {
        "aws": [
            make_account("a-orphan"),
            make_account(
                "b-nomfa", interactive=True, mfa_enabled=False, tags={"owner": "x"}
            ),
        ]
    }
    found = evaluate(accounts, [], policy, now)
    assert [e.severity for e in found] == ["High", "Medium"]


def test_every_rule_has_severity_pci_and_action():
    for rule in RULES.values():
        assert rule["severity"] in ("High", "Medium")
        assert rule["pci"] and rule["recommendation"] and rule["title"]
