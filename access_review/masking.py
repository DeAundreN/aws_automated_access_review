"""Mask AWS account IDs and access key IDs before anything is written to disk.

Every report writer passes its text through mask(), so even a value that slips
into a free-text field (an ARN in a detail column, say) is still masked.
"""

from __future__ import annotations

import re

# A 12-digit AWS account ID, not part of a longer number.
_ACCOUNT_ID = re.compile(r"(?<!\d)\d{12}(?!\d)")
# An access key ID: AKIA (long-term) or ASIA (temporary) plus 16 characters.
# Keep the prefix and last 5 characters so a reviewer can still tell keys apart,
# matching the redaction already used in evidence/.
_ACCESS_KEY = re.compile(r"\b(AKIA|ASIA)[A-Z0-9]{11}([A-Z0-9]{5})\b")

MASKED_ACCOUNT_ID = "************"


def mask(text: str) -> str:
    if not text:
        return text
    text = _ACCESS_KEY.sub(r"\1…\2", text)
    return _ACCOUNT_ID.sub(MASKED_ACCOUNT_ID, text)
