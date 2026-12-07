"""Lets the package run as `python -m access_review ...`."""

import sys

from access_review.cli import main

if __name__ == "__main__":
    sys.exit(main())
