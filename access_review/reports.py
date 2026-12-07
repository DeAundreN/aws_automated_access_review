"""Write exceptions.csv, the sign-off packets (Markdown and PDF) and summary.md.

Every string goes through mask() on its way to disk, so account IDs and access
key IDs never reach a report file.
"""

from __future__ import annotations

import csv
import os
from collections import Counter
from dataclasses import dataclass
from datetime import date, datetime
from typing import Dict, List, Optional
from xml.sax.saxutils import escape

from access_review.hr import find_owner, index_by_username
from access_review.masking import mask
from access_review.models import Account, HRRecord, ReviewException
from access_review.rules import RULES

SYSTEM_NAMES = {"aws": "AWS IAM", "github": "GitHub"}
DECISION_CHOICES = "[ ] Keep  [ ] Remove  [ ] Modify"
ATTESTATION = (
    "I have reviewed the accounts above and confirm access remains appropriate "
    "based on job function, and that exceptions have been addressed."
)
FREQUENCY_NOTE = (
    "PCI DSS v4.0.1 Requirement 7.2.4 requires this review of all user accounts "
    "and related access privileges at least once every six months."
)
CSV_COLUMNS = [
    "system",
    "username",
    "rule_id",
    "exception",
    "severity",
    "pci_dss_requirements",
    "hr_name",
    "hr_status",
    "detail",
    "recommended_action",
]


@dataclass
class RunInfo:
    """Facts about a run that every report shows."""

    generated: datetime
    period_start: date
    period_end: date
    roster_file: str
    policy_file: str
    region: str
    skipped: Dict[str, str]  # system -> reason it was not collected


def system_name(system: str) -> str:
    return SYSTEM_NAMES.get(system, system)


def _date(value: Optional[datetime]) -> str:
    return value.date().isoformat() if value else "Never"


def _write_text(path: str, text: str) -> None:
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(mask(text))


def _md_cell(value: str) -> str:
    return mask(str(value)).replace("|", "\\|").replace("\n", " ")


def _md_table(headers: List[str], rows: List[List[str]]) -> str:
    lines = [
        "| " + " | ".join(headers) + " |",
        "|" + "|".join("---" for _ in headers) + "|",
    ]
    lines += ["| " + " | ".join(_md_cell(c) for c in row) + " |" for row in rows]
    return "\n".join(lines)


# ---------------------------------------------------------------- exceptions.csv


def write_exceptions_csv(path: str, exceptions: List[ReviewException]) -> None:
    with open(path, "w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(CSV_COLUMNS)
        for e in exceptions:
            writer.writerow(
                [
                    mask(str(v))
                    for v in (
                        e.system,
                        e.username,
                        e.rule_id,
                        e.title,
                        e.severity,
                        e.pci_requirements,
                        e.hr_name,
                        e.hr_status,
                        e.detail,
                        e.recommendation,
                    )
                ]
            )


# ------------------------------------------------------------- sign-off packets


@dataclass
class Packet:
    system: str
    info: RunInfo
    account_rows: List[List[str]]
    exception_rows: List[List[str]]
    detail_rows: List[List[str]]
    counts: Counter


def _hr_label(
    account: Account, person: Optional[HRRecord], owner: Optional[HRRecord]
) -> str:
    if person is not None:
        return f"{person.name}, {person.title} ({person.department})"
    if owner is not None:
        return f"Owner tag: {owner.name}, {owner.title}"
    if account.owner_tag:
        return f"Owner tag: {account.owner_tag} (not in roster)"
    return "No match"


def _sign_in_label(account: Account) -> str:
    mfa = {True: "MFA on", False: "no MFA", None: "MFA unknown"}[account.mfa_enabled]
    if account.system == "aws":
        return f"Console, {mfa}" if account.interactive else "No console"
    return mfa


def _key_label(account: Account, now: datetime) -> str:
    if not account.access_keys:
        return "none"
    parts = []
    for key in account.access_keys:
        age = key.age_days(now)
        age_text = f"{age} days old" if age is not None else "age unknown"
        parts.append(
            f"{key.key_id} {key.status.lower()}, {age_text}, last used "
            f"{_date(key.last_used)}"
        )
    return "; ".join(parts)


def build_packet(
    system: str,
    accounts: List[Account],
    exceptions: List[ReviewException],
    roster: List[HRRecord],
    info: RunInfo,
) -> Packet:
    index = index_by_username(roster, system)
    by_account: Dict[str, List[ReviewException]] = {}
    for e in exceptions:
        by_account.setdefault(e.username, []).append(e)

    account_rows, detail_rows = [], []
    for number, account in enumerate(accounts, start=1):
        person = index.get(account.username.lower())
        owner = find_owner(roster, account.owner_tag)
        flagged = by_account.get(account.username, [])
        account_rows.append(
            [
                str(number),
                account.username,
                account.access_level,
                _sign_in_label(account),
                _date(account.last_activity),
                _hr_label(account, person, owner),
                person.status.capitalize() if person else "Not in HR",
                ", ".join(f"{e.title} ({e.severity})" for e in flagged) or "None",
                DECISION_CHOICES,
                "",
            ]
        )
        detail_rows.append(
            [
                account.username,
                ", ".join(account.groups) or "none",
                ", ".join(account.policies) or "none",
                _key_label(account, info.generated),
                _date(account.created),
            ]
        )

    exception_rows = [
        [
            e.username,
            e.title,
            e.severity,
            e.pci_requirements,
            e.detail,
            e.recommendation,
        ]
        for e in exceptions
    ]
    return Packet(
        system=system,
        info=info,
        account_rows=account_rows,
        exception_rows=exception_rows,
        detail_rows=detail_rows,
        counts=Counter(e.severity for e in exceptions),
    )


ACCOUNT_HEADERS = [
    "#",
    "Account",
    "Access level",
    "Sign-in",
    "Last activity",
    "HR match",
    "HR status",
    "Exceptions",
    "Decision (Keep / Remove / Modify)",
    "Justification",
]
EXCEPTION_HEADERS = [
    "Account",
    "Exception",
    "Severity",
    "PCI DSS",
    "Detail",
    "Recommended action",
]
DETAIL_HEADERS = ["Account", "Groups", "Policies", "Access keys", "Created"]


def _overview_rows(packet: Packet) -> List[List[str]]:
    info = packet.info
    return [
        ["System", system_name(packet.system)],
        [
            "Review period",
            f"{info.period_start.isoformat()} to {info.period_end.isoformat()}",
        ],
        ["Generated", info.generated.strftime("%Y-%m-%d %H:%M UTC")],
        ["Accounts reviewed", str(len(packet.account_rows))],
        [
            "Exceptions",
            f"{len(packet.exception_rows)} "
            f"({packet.counts.get('High', 0)} High, "
            f"{packet.counts.get('Medium', 0)} Medium)",
        ],
        ["HR source", os.path.basename(info.roster_file)],
        ["Access policy", info.policy_file],
    ]


REVIEWER_STEPS = [
    "For every account, mark one decision and write a justification. "
    "Flagged accounts need a justification whatever the decision.",
    "For each Remove or Modify decision, record the ticket or change that "
    "makes it, and keep it with this packet.",
    "Do not review your own account; ask another manager to cover it.",
    "Sign and date the attestation, then store the signed packet as evidence.",
]


def render_packet_md(packet: Packet) -> str:
    name = system_name(packet.system)
    parts = [
        f"# User access review sign-off: {name}",
        "",
        _md_table(["Item", "Value"], _overview_rows(packet)),
        "",
        f"> {FREQUENCY_NOTE}",
        "",
        "## 1. Accounts",
        "",
        _md_table(ACCOUNT_HEADERS, packet.account_rows),
        "",
        "## 2. Flagged exceptions",
        "",
    ]
    if packet.exception_rows:
        parts.append(_md_table(EXCEPTION_HEADERS, packet.exception_rows))
    else:
        parts.append("No exceptions were flagged for this system.")
    parts += [
        "",
        "## 3. Access detail",
        "",
        _md_table(DETAIL_HEADERS, packet.detail_rows),
        "",
        "## 4. Reviewer instructions",
        "",
    ]
    parts += [f"{i}. {step}" for i, step in enumerate(REVIEWER_STEPS, start=1)]
    parts += [
        "",
        "## 5. Attestation",
        "",
        ATTESTATION,
        "",
        "| | |",
        "|---|---|",
        "| Reviewer name | |",
        "| Title | |",
        "| Signature | |",
        "| Date | |",
        "",
    ]
    return "\n".join(parts)


def write_packet_pdf(path: str, packet: Packet) -> None:
    # Imported here so the rest of the tool works even without reportlab.
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import landscape, letter
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import inch
    from reportlab.platypus import (
        KeepTogether,
        Paragraph,
        SimpleDocTemplate,
        Spacer,
        Table,
        TableStyle,
    )

    styles = getSampleStyleSheet()
    cell = ParagraphStyle("cell", parent=styles["BodyText"], fontSize=7, leading=8.5)
    head = ParagraphStyle("head", parent=cell, fontName="Helvetica-Bold")
    body = ParagraphStyle("body", parent=styles["BodyText"], fontSize=9, leading=11)
    note = ParagraphStyle(
        "note", parent=body, backColor=colors.HexColor("#f4f6f8"), borderPadding=6
    )

    def p(text: str, style=cell) -> Paragraph:
        return Paragraph(escape(mask(str(text))), style)

    def table(headers, rows, widths, header_row=True) -> Table:
        data = ([[p(h, head) for h in headers]] if header_row else []) + [
            [p(c) for c in row] for row in rows
        ]
        result = Table(data, colWidths=widths, repeatRows=1 if header_row else 0)
        commands = [
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#9aa5b1")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]
        if header_row:
            commands.append(("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e4e8ec")))
        result.setStyle(TableStyle(commands))
        return result

    name = system_name(packet.system)
    width = landscape(letter)[0] - inch
    story = [
        Paragraph(escape(f"User access review sign-off: {name}"), styles["Title"]),
        table(["", ""], _overview_rows(packet), [1.6 * inch, 4.4 * inch], False),
        Spacer(1, 8),
        p(FREQUENCY_NOTE, note),
        Spacer(1, 10),
        Paragraph("1. Accounts", styles["Heading2"]),
        table(
            ACCOUNT_HEADERS,
            packet.account_rows,
            [
                w * width
                for w in (0.03, 0.11, 0.12, 0.08, 0.07, 0.15, 0.07, 0.15, 0.1, 0.12)
            ],
        ),
        Paragraph("2. Flagged exceptions", styles["Heading2"]),
    ]
    if packet.exception_rows:
        story.append(
            table(
                EXCEPTION_HEADERS,
                packet.exception_rows,
                [w * width for w in (0.13, 0.15, 0.07, 0.08, 0.3, 0.27)],
            )
        )
    else:
        story.append(p("No exceptions were flagged for this system.", body))
    story += [
        Paragraph("3. Access detail", styles["Heading2"]),
        table(
            DETAIL_HEADERS,
            packet.detail_rows,
            [w * width for w in (0.14, 0.14, 0.36, 0.26, 0.1)],
        ),
        Paragraph("4. Reviewer instructions", styles["Heading2"]),
    ]
    story += [p(f"{i}. {step}", body) for i, step in enumerate(REVIEWER_STEPS, start=1)]
    signature_rows = [
        [p("Reviewer name", head), ""],
        [p("Title", head), ""],
        [p("Signature", head), ""],
        [p("Date", head), ""],
    ]
    signatures = Table(
        signature_rows, colWidths=[1.6 * inch, 4.4 * inch], rowHeights=0.42 * inch
    )
    signatures.setStyle(
        TableStyle(
            [
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#9aa5b1")),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ]
        )
    )
    story.append(
        KeepTogether(
            [
                Paragraph("5. Attestation", styles["Heading2"]),
                p(ATTESTATION, body),
                Spacer(1, 8),
                signatures,
            ]
        )
    )

    document = SimpleDocTemplate(
        path,
        pagesize=landscape(letter),
        leftMargin=0.5 * inch,
        rightMargin=0.5 * inch,
        topMargin=0.5 * inch,
        bottomMargin=0.5 * inch,
        title=f"User access review sign-off: {name}",
        author="access_review",
    )
    document.build(story)


# ------------------------------------------------------------------- summary.md

REQUIREMENTS_COVERED = [
    (
        "7.2.1, 7.2.2",
        "Admin access compared with each person's job function, using "
        "config/access_policy.yaml",
        ["UNJUSTIFIED_ADMIN"],
    ),
    (
        "7.2.4",
        "Review of every account, a tracked list of exceptions, and a sign-off "
        "packet for management's acknowledgment",
        None,
    ),
    ("8.2.1, 8.2.2", "Every account tied to a person or an owner", ["NO_OWNER"]),
    ("8.2.5", "Access of terminated users", ["TERMINATED_ACCESS"]),
    ("8.2.6", "Accounts inactive 90+ days", ["INACTIVE_90"]),
    ("8.4.1", "MFA for console (interactive) access", ["NO_MFA"]),
]


def render_summary_md(
    accounts: Dict[str, List[Account]],
    exceptions: List[ReviewException],
    info: RunInfo,
    packet_files: List[str],
) -> str:
    systems = list(accounts)
    by_rule_system = Counter((e.rule_id, e.system) for e in exceptions)
    by_rule = Counter(e.rule_id for e in exceptions)

    lines = [
        f"# Access review summary: {info.period_end.isoformat()}",
        "",
        _md_table(
            ["Item", "Value"],
            [
                ["Generated", info.generated.strftime("%Y-%m-%d %H:%M UTC")],
                [
                    "Review period",
                    f"{info.period_start.isoformat()} to {info.period_end.isoformat()}",
                ],
                ["AWS region", info.region],
                [
                    "Systems reviewed",
                    ", ".join(
                        f"{system_name(s)} ({len(accounts[s])} accounts)"
                        for s in systems
                    ),
                ],
                ["HR source", os.path.basename(info.roster_file)],
                ["Access policy", info.policy_file],
            ],
        ),
        "",
    ]
    for system, reason in info.skipped.items():
        lines += [f"*{system_name(system)} not reviewed: {reason}.*", ""]

    lines += ["## Exceptions by type and system", ""]
    rows = []
    for rule_id, rule in RULES.items():
        rows.append(
            [rule["title"], rule["severity"], rule["pci"]]
            + [str(by_rule_system.get((rule_id, s), 0)) for s in systems]
            + [str(by_rule.get(rule_id, 0))]
        )
    rows.append(
        ["**Total**", "", ""]
        + [str(sum(1 for e in exceptions if e.system == s)) for s in systems]
        + [str(len(exceptions))]
    )
    lines += [
        _md_table(
            ["Exception", "Severity", "PCI DSS"]
            + [system_name(s) for s in systems]
            + ["Total"],
            rows,
        ),
        "",
        "## PCI DSS v4.0.1 requirements covered",
        "",
    ]
    req_rows = []
    for requirement, provides, rule_ids in REQUIREMENTS_COVERED:
        if rule_ids is None:
            result = "Review done; sign-off packet awaits reviewer signature"
        else:
            count = sum(by_rule.get(r, 0) for r in rule_ids)
            result = f"{count} exception(s)" if count else "Checked, none found"
        req_rows.append([requirement, provides, result])
    lines += [
        _md_table(["Requirement", "What this run provides", "Result"], req_rows),
        "",
        "## Files",
        "",
        "- `exceptions.csv`: every exception with severity, requirement and action",
    ]
    lines += [f"- `{f}`" for f in packet_files]
    lines += [
        "",
        "## Next step",
        "",
        "The reviewer marks a decision for every account in each sign-off packet, "
        "records the ticket for each removal or change, and signs the attestation. "
        "7.2.4 needs that signed acknowledgment; the tool cannot provide it.",
        "",
    ]
    return "\n".join(lines)


# ------------------------------------------------------------------- write all


def write_reports(
    out_dir: str,
    accounts: Dict[str, List[Account]],
    exceptions: List[ReviewException],
    roster: List[HRRecord],
    info: RunInfo,
    pdf: bool = True,
) -> List[str]:
    """Write every report file and return their paths."""
    os.makedirs(out_dir, exist_ok=True)
    written = []

    path = os.path.join(out_dir, "exceptions.csv")
    write_exceptions_csv(path, exceptions)
    written.append(path)

    packet_files = []
    for system, system_accounts in accounts.items():
        packet = build_packet(
            system,
            system_accounts,
            [e for e in exceptions if e.system == system],
            roster,
            info,
        )
        md_name = f"signoff_packet_{system}.md"
        _write_text(os.path.join(out_dir, md_name), render_packet_md(packet))
        packet_files.append(md_name)
        written.append(os.path.join(out_dir, md_name))
        if pdf:
            pdf_name = f"signoff_packet_{system}.pdf"
            write_packet_pdf(os.path.join(out_dir, pdf_name), packet)
            packet_files.append(pdf_name)
            written.append(os.path.join(out_dir, pdf_name))

    path = os.path.join(out_dir, "summary.md")
    _write_text(path, render_summary_md(accounts, exceptions, info, packet_files))
    written.append(path)
    return written
