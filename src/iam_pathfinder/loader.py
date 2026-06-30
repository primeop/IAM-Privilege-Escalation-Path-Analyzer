"""Loading and discovery of IAM policy documents from disk.

Supports two input shapes:

1. A bare policy document (``{"Version": ..., "Statement": [...]}``) — treated as an
   identity policy. If its statements carry a ``Principal``, it is also treated as a
   trust/resource policy.
2. A "principal bundle" describing a role/user/group with an identity policy and an
   optional trust policy::

       {
         "name": "deploy-role",
         "kind": "role",
         "policy": { ... identity policy ... },
         "trust":  { ... assume-role trust policy ... }
       }

This keeps the analyzer usable both on raw policy JSON exported from AWS and on
richer fixtures used for path analysis.
"""

from __future__ import annotations

import json
import os
from typing import List

from .models import Principal, PolicyDocument


def _looks_like_policy(data: dict) -> bool:
    return isinstance(data, dict) and "Statement" in data


def _looks_like_bundle(data: dict) -> bool:
    return isinstance(data, dict) and ("policy" in data or "trust" in data)


def load_principal_from_obj(data: dict, source: str) -> Principal:
    """Build a Principal from a parsed JSON object (bundle or bare policy)."""
    if _looks_like_bundle(data):
        policy = PolicyDocument.from_dict(data["policy"]) if data.get("policy") else None
        trust = PolicyDocument.from_dict(data["trust"]) if data.get("trust") else None
        return Principal(
            name=data.get("name", os.path.basename(source)),
            kind=data.get("kind", "role"),
            policy=policy,
            trust=trust,
            source=source,
        )

    if _looks_like_policy(data):
        doc = PolicyDocument.from_dict(data)
        # Heuristic: a policy whose statements carry principals is a trust/resource
        # policy; otherwise it's an identity policy.
        has_principal = any(s.principals for s in doc.statements)
        if has_principal:
            return Principal(
                name=os.path.basename(source),
                kind="role",
                policy=None,
                trust=doc,
                source=source,
            )
        return Principal(
            name=os.path.basename(source),
            kind="identity",
            policy=doc,
            trust=None,
            source=source,
        )

    raise ValueError(f"{source}: not a recognized IAM policy or principal bundle")


def load_file(path: str) -> List[Principal]:
    """Load one JSON file into one or more Principals (a file may hold a list)."""
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)

    if isinstance(data, list):
        return [load_principal_from_obj(obj, path) for obj in data]
    return [load_principal_from_obj(data, path)]


def load_paths(paths: List[str]) -> List[Principal]:
    """Load a mix of files and directories (``*.json`` discovered recursively)."""
    principals: List[Principal] = []
    for p in paths:
        if os.path.isdir(p):
            for root, _dirs, files in os.walk(p):
                for fn in sorted(files):
                    if fn.endswith(".json"):
                        principals.extend(load_file(os.path.join(root, fn)))
        else:
            principals.extend(load_file(p))
    return principals
