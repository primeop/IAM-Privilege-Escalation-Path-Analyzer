"""Action/ARN wildcard matching helpers.

IAM uses ``*`` (any sequence) and ``?`` (single char) wildcards in actions and ARNs,
case-insensitively for action names. These helpers answer the core question the
detection engine repeatedly asks: *does this granted permission set cover action X?*
"""

from __future__ import annotations

import fnmatch
from typing import Iterable, List


def action_matches(granted: str, target: str) -> bool:
    """Return True if a granted action pattern covers a concrete target action.

    Both are compared case-insensitively. ``granted`` may contain wildcards
    (``*``/``?``); ``target`` is treated as a concrete action like ``iam:PassRole``.
    A bare ``"*"`` grants everything.
    """
    g = granted.strip().lower()
    t = target.strip().lower()
    if g == "*":
        return True
    return fnmatch.fnmatchcase(t, g)


def any_action_matches(granted_actions: Iterable[str], target: str) -> bool:
    """True if any pattern in ``granted_actions`` covers ``target``."""
    return any(action_matches(g, target) for g in granted_actions)


def granted_targets(granted_actions: Iterable[str], targets: Iterable[str]) -> List[str]:
    """Return the subset of ``targets`` that are covered by ``granted_actions``."""
    granted = list(granted_actions)
    return [t for t in targets if any_action_matches(granted, t)]


def is_wildcarded(action: str) -> bool:
    """True if an action string itself contains a wildcard character."""
    return "*" in action or "?" in action


def resource_is_wildcard(resource: str) -> bool:
    """True if a resource entry is the catch-all ``*``."""
    return resource.strip() == "*"


def arn_matches(pattern: str, target: str) -> bool:
    """Wildcard-match an ARN pattern against a concrete ARN (case-insensitive)."""
    return fnmatch.fnmatchcase(target.strip().lower(), pattern.strip().lower())
