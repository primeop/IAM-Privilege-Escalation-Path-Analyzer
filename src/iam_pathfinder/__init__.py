"""IAM Pathfinder — static analysis of AWS IAM policies for privilege-escalation paths.

This is a *defensive* tool. It ingests IAM identity and trust policies and reports
misconfigurations (wildcards, over-permissive trust, known privilege-escalation
permission combinations) so that security teams can remediate them.
"""

__version__ = "0.1.0"
