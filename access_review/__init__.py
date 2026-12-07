"""HR-reconciled user access review with reviewer sign-off packets.

Collects accounts from AWS IAM (and optionally GitHub), reconciles them against
an HR roster, flags exceptions mapped to PCI DSS v4.0.1, and writes sign-off
packets that give management a place to record the 7.2.4 acknowledgment.
"""

__version__ = "0.1.0"
