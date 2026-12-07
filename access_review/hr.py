"""Load the HR roster and look people up by their username in each system."""

from __future__ import annotations

import csv
from datetime import date
from typing import Dict, List, Optional

from access_review.models import HRRecord

REQUIRED_COLUMNS = [
    "employee_id",
    "name",
    "email",
    "department",
    "title",
    "manager",
    "status",
    "termination_date",
    "aws_username",
    "github_username",
]
VALID_STATUSES = {"active", "terminated"}


class RosterError(ValueError):
    """The roster file is missing columns or has invalid values."""


def _parse_date(value: str, row_number: int) -> Optional[date]:
    value = (value or "").strip()
    if not value:
        return None
    try:
        return date.fromisoformat(value)
    except ValueError:
        raise RosterError(
            f"Row {row_number}: termination_date '{value}' is not YYYY-MM-DD"
        )


def load_roster(path: str) -> List[HRRecord]:
    with open(path, newline="", encoding="utf-8-sig") as handle:
        reader = csv.DictReader(handle)
        missing = [c for c in REQUIRED_COLUMNS if c not in (reader.fieldnames or [])]
        if missing:
            raise RosterError(f"{path} is missing columns: {', '.join(missing)}")

        records = []
        # Row 1 is the header, so data starts on row 2.
        for row_number, row in enumerate(reader, start=2):
            row = {k: (v or "").strip() for k, v in row.items() if k}
            status = row["status"].lower()
            if status not in VALID_STATUSES:
                raise RosterError(
                    f"Row {row_number}: status must be active or terminated, "
                    f"not '{row['status']}'"
                )
            records.append(
                HRRecord(
                    employee_id=row["employee_id"],
                    name=row["name"],
                    email=row["email"],
                    department=row["department"],
                    title=row["title"],
                    manager=row["manager"],
                    status=status,
                    termination_date=_parse_date(row["termination_date"], row_number),
                    aws_username=row["aws_username"],
                    github_username=row["github_username"],
                )
            )
    return records


def index_by_username(records: List[HRRecord], system: str) -> Dict[str, HRRecord]:
    """Map lower-cased usernames in one system to their HR record.

    A username claimed by two people is a data problem the reviewer must fix,
    so it stops the run instead of silently picking one.
    """
    index: Dict[str, HRRecord] = {}
    for record in records:
        username = record.username_for(system).lower()
        if not username:
            continue
        if username in index:
            raise RosterError(
                f"{system} username '{username}' is listed for both "
                f"{index[username].employee_id} and {record.employee_id}"
            )
        index[username] = record
    return index


def find_owner(records: List[HRRecord], owner_tag: str) -> Optional[HRRecord]:
    """Find the person an "owner" tag points to, by email or employee ID."""
    wanted = owner_tag.strip().lower()
    if not wanted:
        return None
    for record in records:
        if wanted in (record.email.lower(), record.employee_id.lower()):
            return record
    return None
