# IAM Pathfinder

[![CI](https://github.com/kamalesh/iam-pathfinder/actions/workflows/ci.yml/badge.svg)](https://github.com/kamalesh/iam-pathfinder/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.9%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

**A static analyzer that ingests AWS IAM policies and flags the misconfigurations behind real-world cloud IAM compromises** — wildcard permissions, over-permissive trust relationships, and known privilege-escalation chains — so security teams can find and fix them before an attacker does.

IAM Pathfinder is a **defensive** tool. It does not call AWS, touch live infrastructure, or exploit anything. It reads policy JSON and produces a prioritized report with remediation guidance, in the same spirit as [Cloudsplaining](https://github.com/salesforce/cloudsplaining), [Parliament](https://github.com/duo-labs/parliament), and [PMapper](https://github.com/nccgroup/PMapper).

---

## What it detects

| Category | Examples | Rule IDs |
|---|---|---|
| **Wildcard permissions** | `"Action": "*"`, `iam:*`, `s3:*`, partial wildcards like `iam:Create*`, `"Resource": "*"` | `WILDCARD_ADMIN_ACTION`, `WILDCARD_SERVICE_ACTION`, `WILDCARD_PARTIAL_ACTION`, `WILDCARD_RESOURCE` |
| **Trust relationships** | `Principal: "*"`, account-`:root` trust, service principals without `aws:SourceArn`/`SourceAccount` confused-deputy guards | `TRUST_WILDCARD_PRINCIPAL`, `TRUST_ACCOUNT_ROOT_PRINCIPAL`, `TRUST_SERVICE_NO_CONDITION` |
| **Privilege-escalation techniques** | ~22 documented single-principal escalations (policy injection, `PassRole`→Lambda/EC2/Glue/CloudFormation/SageMaker, login-profile abuse, policy-version rollback, …) | `PRIVESC_*` |
| **Chained escalation paths** | Multi-step paths across roles/users that reach an admin-equivalent principal via `sts:AssumeRole` and `iam:*Policy` writes | `PRIVESC_CHAINED_PATH` |

The privilege-escalation catalog encodes publicly documented patterns from [Rhino Security Labs' "AWS IAM Privilege Escalation Methods"](https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/) and related defensive research. Each finding ships with a concrete remediation.

## Architecture

Policy JSON flows left-to-right: it is **loaded** into normalized models, fanned out across four independent **detection checks**, merged into a single ranked **findings** stream, and rendered into the format you ask for. The detection layer is the only place that holds security logic; everything else is plumbing.

```mermaid
flowchart LR
    subgraph IN["Input"]
        A["Policy JSON<br/>identity / trust"]
        B["Principal bundles<br/>name + policy + trust"]
        C["Directory of *.json"]
    end

    A --> L
    B --> L
    C --> L

    subgraph CORE["iam_pathfinder"]
        L["loader.py<br/>discover &amp; parse"]
        M["models.py<br/>normalize Statement /<br/>PolicyDocument / Principal"]
        L --> M

        subgraph ENG["engine.py — orchestration"]
            direction TB
            W["checks/wildcards.py"]
            T["checks/trust.py"]
            P["checks/privesc.py"]
            G["graph.py<br/>multi-step path search"]
        end
        M --> W
        M --> T
        M --> P
        M --> G

        CAT["techniques.py<br/>~22 priv-esc patterns"]
        MAT["matching.py<br/>wildcard / ARN matching"]
        CAT -.-> P
        MAT -.-> W
        MAT -.-> P
        MAT -.-> G

        F["findings.py<br/>Finding + Severity<br/>(sort &amp; rank)"]
        W --> F
        T --> F
        P --> F
        G --> F
    end

    subgraph OUT["report/"]
        R1["text.py"]
        R2["json_out.py"]
        R3["sarif.py"]
    end

    F --> R1
    F --> R2
    F --> R3

    R1 --> CLI["cli.py<br/>stdout / file<br/>exit code"]
    R2 --> CLI
    R3 --> CLI
```

**Flow in one line:** `loader → models → engine{wildcards, trust, privesc, graph} → findings → report{text|json|sarif} → cli`.

| Layer | Module(s) | Responsibility |
|---|---|---|
| Ingestion | `loader.py`, `models.py` | Discover files, parse JSON, normalize the permissive AWS shapes into typed `Statement` / `PolicyDocument` / `Principal` objects. |
| Matching | `matching.py` | Case-insensitive `*`/`?` wildcard matching for actions and ARNs — the primitive every check relies on. |
| Detection | `checks/*`, `graph.py` | The four independent analyzers. `privesc.py` is data-driven by `techniques.py`; `graph.py` does cross-principal reachability to admin. |
| Catalog | `techniques.py` | Declarative catalog of documented escalation patterns (AND/OR action groups + remediation + references). |
| Findings | `findings.py` | Unified `Finding` model, `Severity` enum, severity ranking/sorting. |
| Reporting | `report/*` | Render findings to human text, JSON, or SARIF 2.1.0. |
| Interface | `cli.py` | Argument parsing, severity filtering, output routing, CI exit codes. |

## Install

```bash
git clone https://github.com/kamalesh/iam-pathfinder.git
cd iam-pathfinder
pip install -e .
```

No third-party runtime dependencies — standard library only.

## Usage

```bash
# Scan a directory of policy JSON files
iam-pathfinder samples/vulnerable/

# Scan a single exported policy
iam-pathfinder my-role-policy.json

# Machine-readable output
iam-pathfinder samples/vulnerable/ --format json   -o findings.json
iam-pathfinder samples/vulnerable/ --format sarif  -o findings.sarif

# Only show critical issues; never fail the process
iam-pathfinder policies/ --min-severity critical --fail-on never
```

### Options

| Flag | Description |
|---|---|
| `-f, --format {text,json,sarif}` | Output format (default `text`). |
| `-o, --output FILE` | Write report to a file instead of stdout. |
| `--min-severity {critical,high,medium,low,info}` | Hide findings below this level. |
| `--fail-on {critical,high,medium,low,info,never}` | Exit non-zero at/above this severity (default `high`). |
| `--no-paths` | Disable cross-principal path analysis. |
| `--no-color` | Plain text, no ANSI colors. |

The process exits `1` when findings meet the `--fail-on` threshold and `2` on input errors, which makes it drop straight into CI.

## Input formats

IAM Pathfinder accepts either raw policy JSON or a richer **principal bundle** used for path analysis:

```json
{
  "name": "deploy-role",
  "kind": "role",
  "policy": { "Version": "2012-10-17", "Statement": [ ... ] },
  "trust":  { "Version": "2012-10-17", "Statement": [ ... ] }
}
```

- A bare identity policy (`{"Version", "Statement"}`) is analyzed for wildcards and privilege-escalation actions.
- A policy whose statements carry a `Principal` is treated as a **trust/resource policy**.
- A file may contain a single object or a JSON array of bundles (for whole-account graph analysis).

## How chained-path analysis works

The account is modeled as a directed graph where an edge `A → B` means *"A can obtain B's permissions"*:

- **assume-role edge** — A has `sts:AssumeRole` scoped to B (or `*`) **and** B's trust policy permits A.
- **policy-write edge** — A can `iam:AttachRolePolicy` / `PutRolePolicy` / `UpdateAssumeRolePolicy`(+assume) onto B.

Any path from a lower-privileged principal to an **admin-equivalent** principal (one granting `Action: "*"`) is reported as `PRIVESC_CHAINED_PATH` with the full step-by-step chain.

## Output example (text)

```
2. [CRITICAL] Privilege-escalation path: PassRoleToNewLambdaThenInvoke
     rule:        PRIVESC_PASSROLE_LAMBDA_INVOKE
     principal:   ci-deployer
     actions:     iam:PassRole, lambda:CreateFunction, lambda:InvokeFunction
     detail:      Principal can create a Lambda with a privileged execution role ...
     remediation: Constrain iam:PassRole to specific roles with iam:PassedToService=...
```

## CI / code scanning

The SARIF output uploads directly to GitHub code scanning. See [`.github/workflows/ci.yml`](.github/workflows/ci.yml) for a workflow that lints, tests, and scans the sample policies on every push.

## Development

```bash
pip install -e ".[dev]"
pytest -q
```

## Disclaimer

This is a static linter for **defensive** review of your own IAM configurations. Detections are heuristics — combine it with AWS Access Analyzer, least-privilege reviews, and the AWS docs on [IAM best practices](https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html).

## License

MIT — see [LICENSE](LICENSE).
