"""Multi-step privilege-escalation path analysis across principals.

Single-principal checks catch self-contained escalations. This module models the
*account* as a directed graph where an edge ``A -> B`` means "principal A can obtain
B's permissions". Edges come from:

* **assume-role**: A has ``sts:AssumeRole`` (resource scoped to B or ``*``) AND B's
  trust policy permits A (or is wildcard/root).
* **policy-write**: A can attach/put a policy onto B (``iam:AttachRolePolicy``,
  ``iam:PutRolePolicy``, ``iam:UpdateAssumeRolePolicy`` + assume, etc.).

Any path from a lower-privileged principal to an ``admin`` principal (one whose policy
grants ``*``) is reported as a chained escalation. The traversal is a simple reachability
search; cycles are handled with a visited set.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional, Set, Tuple

from .findings import Finding, Severity
from .matching import any_action_matches, arn_matches
from .models import Principal


@dataclass
class Edge:
    src: str
    dst: str
    kind: str  # "assume-role" | "policy-write"
    reason: str


def _principal_is_admin(p: Principal) -> bool:
    if p.policy is None:
        return False
    for stmt in p.policy.allow_statements():
        for a in stmt.actions:
            if a.strip() == "*":
                return True
        # iam:* alongside a wildcard resource is effectively admin over IAM.
    return False


def _trust_allows(target: Principal, candidate_arn_fragment: str) -> bool:
    """Does target's trust policy permit a principal identified loosely by name/arn?

    Fixtures rarely carry full ARNs, so we accept a match when the trust lists the
    candidate's name, a wildcard principal, or an account root.
    """
    if target.trust is None:
        return False
    frag = candidate_arn_fragment.lower()
    for stmt in target.trust.allow_statements():
        # Must be an assume-role style statement.
        if stmt.actions and not any(
            a.lower().startswith("sts:assume") or a.strip() == "*" for a in stmt.actions
        ):
            continue
        for _ptype, pvals in stmt.principals.items():
            for pval in pvals:
                pl = pval.lower()
                if pval.strip() == "*":
                    return True
                if pl.endswith(":root"):
                    return True
                if frag and frag in pl:
                    return True
    return False


def _can_assume(src: Principal, dst: Principal) -> Optional[str]:
    """Return a reason string if src can assume dst, else None."""
    if src.policy is None:
        return None
    for stmt in src.policy.allow_statements():
        if not any_action_matches(stmt.actions, "sts:AssumeRole"):
            continue
        # Resource scoping: "*" or an ARN that references dst's name.
        resources = stmt.resources or ["*"]
        scoped_ok = any(
            r.strip() == "*" or arn_matches(r, f"*{dst.name}*") or dst.name.lower() in r.lower()
            for r in resources
        )
        if not scoped_ok:
            continue
        if _trust_allows(dst, src.name):
            return f"{src.name} can sts:AssumeRole {dst.name} (trust permits it)"
    return None


def _can_write_policy(src: Principal, dst: Principal) -> Optional[str]:
    """Return a reason if src can grant dst more permissions via policy writes."""
    if src.policy is None:
        return None
    writers = [
        "iam:AttachRolePolicy",
        "iam:PutRolePolicy",
        "iam:AttachUserPolicy",
        "iam:PutUserPolicy",
        "iam:UpdateAssumeRolePolicy",
    ]
    granted = src.policy.allowed_actions()
    for w in writers:
        if any_action_matches(granted, w):
            # UpdateAssumeRolePolicy only helps if src can then assume dst.
            if w == "iam:UpdateAssumeRolePolicy":
                if any_action_matches(granted, "sts:AssumeRole"):
                    return f"{src.name} can rewrite {dst.name}'s trust policy then assume it"
                continue
            return f"{src.name} can {w} onto {dst.name}"
    return None


def build_edges(principals: List[Principal]) -> List[Edge]:
    edges: List[Edge] = []
    for src in principals:
        for dst in principals:
            if src.name == dst.name:
                continue
            reason = _can_assume(src, dst)
            if reason:
                edges.append(Edge(src.name, dst.name, "assume-role", reason))
            reason = _can_write_policy(src, dst)
            if reason:
                edges.append(Edge(src.name, dst.name, "policy-write", reason))
    return edges


def _adjacency(edges: List[Edge]) -> Dict[str, List[Edge]]:
    adj: Dict[str, List[Edge]] = {}
    for e in edges:
        adj.setdefault(e.src, []).append(e)
    return adj


def _find_paths_to_admin(
    start: str,
    adj: Dict[str, List[Edge]],
    admins: Set[str],
    max_depth: int = 6,
) -> List[List[Edge]]:
    """Return edge-paths from start to any admin principal (DFS, no revisits)."""
    results: List[List[Edge]] = []

    def dfs(node: str, path: List[Edge], visited: Set[str]) -> None:
        if len(path) > max_depth:
            return
        for edge in adj.get(node, []):
            if edge.dst in visited:
                continue
            new_path = path + [edge]
            if edge.dst in admins:
                results.append(new_path)
                # Don't stop — there may be other distinct admin targets, but avoid
                # extending through an admin we just reached.
                continue
            dfs(edge.dst, new_path, visited | {edge.dst})

    dfs(start, [], {start})
    return results


def analyze_paths(principals: List[Principal]) -> List[Finding]:
    """Find chained escalations from non-admin principals to admin principals."""
    findings: List[Finding] = []
    by_name = {p.name: p for p in principals}
    admins = {p.name for p in principals if _principal_is_admin(p)}
    if not admins:
        return findings

    edges = build_edges(principals)
    adj = _adjacency(edges)

    for p in principals:
        if p.name in admins:
            continue
        paths = _find_paths_to_admin(p.name, adj, admins)
        # Report the shortest path per (start, admin-target) pair to avoid noise.
        best: Dict[Tuple[str, str], List[Edge]] = {}
        for path in paths:
            target = path[-1].dst
            key = (p.name, target)
            if key not in best or len(path) < len(best[key]):
                best[key] = path

        for (start, target), path in sorted(best.items()):
            steps = [f"{start}"]
            for e in path:
                steps.append(f"--[{e.kind}]--> {e.dst}")
            chain = " ".join(steps)
            findings.append(
                Finding(
                    rule_id="PRIVESC_CHAINED_PATH",
                    title=f"Chained escalation: {start} -> {target} (admin)",
                    severity=Severity.CRITICAL,
                    principal=start,
                    description=(
                        f"{start} can reach administrator-equivalent principal "
                        f"'{target}' through {len(path)} step(s): {chain}."
                    ),
                    remediation=(
                        "Break the chain: remove cross-principal assume/policy-write "
                        "permissions, scope sts:AssumeRole and iam:*Policy actions to "
                        "specific ARNs, and tighten the target role's trust policy."
                    ),
                    path=[e.reason for e in path],
                    references=[
                        "https://github.com/nccgroup/PMapper",
                    ],
                    source=by_name[start].source,
                    metadata={
                        "target": target,
                        "length": len(path),
                        "edge_kinds": [e.kind for e in path],
                    },
                )
            )

    return findings
