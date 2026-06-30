"""Detection checks for IAM Pathfinder."""

from .wildcards import check_wildcards
from .trust import check_trust
from .privesc import check_privesc

__all__ = ["check_wildcards", "check_trust", "check_privesc"]
