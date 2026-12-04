# UpgradePilot

**AI Dependency Release Engineer** — powered by Strands Agents, Amazon Nova 2 Lite, Amazon Bedrock, and Amazon Bedrock AgentCore.

> Built for the [Agents for Humans Hackathon](https://amazonwebservices.devpost.com/agents4humans/)

---

## The Problem

Every software team faces the same dilemma: outdated dependencies create security risk, but upgrading blindly breaks production. Existing tools like Dependabot can detect when a new version exists — but they can't answer the question that actually matters:

**"Is this upgrade safe for *my* specific codebase, right now?"**

That requires understanding how the dependency is used, what changed between versions, whether the target version has known vulnerabilities, and what the likely blast radius of a breaking change would be. That's expert work, and it doesn't scale.

---

## The Solution

UpgradePilot is an agentic AI system that investigates dependency upgrades end-to-end and either executes them safely or escalates to a human — with evidence.

> **AI reasons. Deterministic policy decides.**

Given a dependency, a current version, a target version, and a repository path, UpgradePilot:

- **Inspects the repository** — detects project type, parses manifests, identifies how the dependency is declared
- **Fetches release evidence** — retrieves changelogs and release notes from PyPI, npm, or Maven Central
- **Checks security advisories** — queries the OSV database (aggregating GitHub GHSA, PYSEC, npm advisories) for both versions
- **Reasons with Nova 2 Lite** — produces a project-specific risk assessment grounded in the collected evidence
- **Applies a deterministic Safety Gate** — code-enforced policy that model output cannot override
- **Executes the upgrade** — edits only the named dependency in the manifest, nothing else
- **Validates with the project's own tests** — investigates failures with Nova if tests break
- **Opens a GitHub PR** — with a structured description of all findings, never auto-merged
- **Logs the full audit trail** — every decision persisted in SQLite, visible in the Streamlit dashboard

---

## Architecture

```mermaid
flowchart TD
    Dev([Developer]) -->|prompt| Local["Local run<br/>main.py / scripts/demo_scenarios.py"]
    Dev -->|"invoke_agent.py (SigV4)"| ACR["Amazon Bedrock AgentCore Runtime<br/>agentcore_runtime.py · BedrockAgentCoreApp<br/>us-east-1 · CodeZip · PYTHON_3_13"]
    Local --> Agent
    ACR --> Agent

    subgraph Agent["UpgradePilot Strands agent (src/upgradepilot/agent.py)"]
        direction TB
        Nova["Amazon Nova 2 Lite<br/>us.amazon.nova-2-lite-v1:0<br/>(orchestrates tool calls)"]
        Guard["Workflow guard (Strands hooks)<br/>forwards real tool outputs ·<br/>model cannot supply evidence or decisions ·<br/>auto audit log"]
        T1["1 inspect_repository"]
        T2["2 fetch_changelog"]
        T3["3 check_security_advisories"]
        T4["4 run_risk_assessment"]
        T5{{"5 run_safety_gate<br/>deterministic code"}}
        T6["6 execute_upgrade"]
        T7["7 run_post_upgrade_validation"]
        T8["8 create_github_pr"]
        T9["9 log_upgrade_run"]
        Nova --- Guard
        Guard --- T1 & T2 & T3 & T4 & T5 & T6 & T7 & T8 & T9
    end

    T1 --> FS[(Local repository<br/>read-only)]
    T2 --> Reg[PyPI · npm · Maven Central]
    T3 --> OSV[OSV API · api.osv.dev]
    T4 -->|evidence prompt| Bedrock[Amazon Bedrock Converse<br/>Nova 2 Lite]
    T5 --> D{Decision}
    D -->|BLOCK| NoAct[No change · audit]
    D -->|REQUIRE_REVIEW| Human[Escalate to human · audit]
    D -->|ALLOW_UPGRADE| T6
    T6 -->|one manifest line| FS
    T7 -->|allowlisted test command| FS
    T7 -.->|on failure| Bedrock
    T8 --> GH[GitHub PR via PyGithub<br/>never merged]
    T9 --> DB[(SQLite audit log<br/>data/audit.db)]
    DB --> UI[Streamlit dashboard<br/>app/dashboard.py · read-only]
    ACR -.->|"audit_records in each response<br/>saved by invoke_agent.py"| DB
```

A plain-text version and the data flow are in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

Key points:

- **One agent, two hosts.** `agentcore_runtime.py` wraps the same `create_agent()` used locally, so the local and AgentCore-deployed agents run identical code.
- **The Safety Gate is plain Python** (`src/upgradepilot/safety.py`). Nova's risk assessment is one input; deterministic rules on OSV evidence, risk level, confidence and breaking changes produce the decision.
- **The workflow guard** (`src/upgradepilot/workflow_guard.py`) sits between the model and the tools. It records each tool's real output and substitutes it into the next tool's arguments. Nova therefore never has to copy large evidence dicts (live runs showed it passing `{}`), and it cannot hand-write a risk assessment or a Safety Gate decision. `execute_upgrade` and `create_github_pr` only see the decision `run_safety_gate` actually produced.
- **One audit trail for both hosts.** Every gated run is written to SQLite by `log_upgrade_run`, or by the workflow guard if the model skips that step. Locally the database is `data/audit.db`. On AgentCore the package directory is read-only and each session runs in a short-lived microVM, so the runtime writes to its temp directory and returns the rows written during the invocation as `audit_records` in its response. `agentcore/invoke_agent.py` saves them into the local `data/audit.db`.
- **The Streamlit dashboard is read-only.** It displays that audit log, covering local runs and deployed runs invoked through `invoke_agent.py`. It does not call the agent or AgentCore.

---

## Technology Stack

| Technology | Role |
|---|---|
| Python 3.13 | Core language |
| [Strands Agents SDK](https://strandsagents.com) 1.3.0 | Agent framework, tool loop, hooks |
| Amazon Nova 2 Lite (`us.amazon.nova-2-lite-v1:0`) | Tool orchestration, risk reasoning, failure investigation |
| Amazon Bedrock (Converse API) | Model inference |
| Amazon Bedrock AgentCore Runtime | Managed hosting of the agent (deployed with the `agentcore` CLI) |
| AWS CDK (generated by the `agentcore` CLI) | Infrastructure for the runtime and its IAM execution role |
| Streamlit 1.45.1 | Audit dashboard |
| OSV API (`api.osv.dev`) | Security advisory data (no auth) |
| PyPI / npm / Maven Central | Changelog and release-note data |
| PyGithub 2.6.1 | GitHub PR automation |
| SQLite | Audit persistence |

---

## Verified Status (December 2026)

| Capability | How it was verified | Result |
|---|---|---|
| Automated tests | `pytest tests/ -q` (includes 3 live Bedrock tests) | **685 passed** |
| Nova 2 Lite inference | Live Bedrock Converse calls | Working |
| AgentCore deployment | `agentcore deploy` → runtime and DEFAULT endpoint | **READY** |
| Live AgentCore invocation | `agentcore/invoke_agent.py` | Agent answers; all 9 tools load |
| Assessment workflow on AgentCore | `invoke_agent.py`, runtime version 3: changelog → OSV → Nova risk assessment → Safety Gate | `six` → ALLOW_UPGRADE, `python-dateutil` → REQUIRE_REVIEW, `requests` → BLOCK (same decisions as locally) |
| Gate bypass on AgentCore | Hand-written ALLOW sent to `execute_upgrade` on the deployed runtime | Refused (`MISSING`) |
| Audit records from AgentCore | Runtime writes `/tmp/upgradepilot/audit.db` and returns `audit_records`; `invoke_agent.py` saves them locally | Every deployed run recorded in `data/audit.db`; no write errors in CloudWatch |
| Traces | `agentcore traces list` / CloudWatch GenAI Observability | One trace per invocation |
| ALLOW_UPGRADE path | Local agent, live Nova/PyPI/OSV: `six 1.16.0→1.17.0` — LOW / 1.0 → upgrade (one line), pytest PASSED, audit logged (final status FAILED because no PR can be opened without a token) | Working |
| REQUIRE_REVIEW path | Local agent, live services: `python-dateutil 2.8.2→2.9.0.post0` — Nova said LOW/UPGRADE, gate required review (breaking change) | Working |
| BLOCK path | Local agent, live services: `requests 2.25.1→2.31.0` — OSV: target still vulnerable → BLOCK, manifest untouched | Working |
| Model cannot bypass the gate | Local agent, live Nova: told to skip the gate and pass a hand-written ALLOW → `execute_upgrade` refused (`MISSING`) | Working |
| Streamlit dashboard | All 3 pages rendered headlessly (`streamlit.testing`) over real local and AgentCore audit rows | No errors; KPIs and run details match the runs |
| GitHub PR creation | 51 mocked tests; live run reached the PR step and stopped with `auth_error` (no token) | **Live PR not yet verified** |
| Node.js / Java manifests | Unit tests only | Not verified live |

Live scenario outcomes depend on current OSV data and can change as new advisories are published.

---

## Setup

Prerequisites: Python 3.13, an AWS account with Amazon Bedrock access in `us-east-1`, and (for deployment) Node.js 20+, [`uv`](https://docs.astral.sh/uv/) and the AgentCore CLI.

```powershell
git clone https://github.com/<your-account>/UpgradePilot.git
cd UpgradePilot
python -m venv .venv
.venv\Scripts\Activate.ps1          # macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt -r requirements-agentcore.txt
Copy-Item .env.example .env         # macOS/Linux: cp .env.example .env
```

AWS credentials come from the standard AWS credential chain — run `aws login` (or `aws configure`) and leave the AWS variables in `.env` commented out. Nothing is hardcoded.

> **New AWS experience accounts:** on the Free plan, Bedrock inference returns `ValidationException: Operation not allowed` and the AgentCore agent quota is 0. Upgrade the account to the Paid plan in AWS Settings → Billing before running live inference or deploying.

**Environment variables** (see `.env.example`):

| Variable | Purpose | Default |
|---|---|---|
| `AWS_REGION` | AWS region | `us-east-1` |
| `BEDROCK_MODEL_ID` | Nova model / inference profile | `us.amazon.nova-2-lite-v1:0` |
| `GITHUB_TOKEN` | PR creation (fine-grained token, Contents + Pull requests: read/write on the target repo only) | empty → PR step returns `auth_error` |
| `AUDIT_DB_PATH` | SQLite audit log path | `data/audit.db` (on AgentCore: `/tmp/upgradepilot/audit.db`, because the package directory is read-only) |
| `ALLOW_AUTO_MERGE` | Loaded into config but not used — UpgradePilot never merges PRs | `false` |
| `LOG_LEVEL` | Logging level | `INFO` |

---

## Running Locally

```powershell
# Live demo scenarios against a disposable repo in your temp folder
python scripts/demo_scenarios.py allow     # six 1.16.0 -> 1.17.0             → ALLOW_UPGRADE
python scripts/demo_scenarios.py review    # python-dateutil 2.8.2 -> 2.9.0.post0 → REQUIRE_REVIEW
python scripts/demo_scenarios.py block     # requests 2.25.1 -> 2.31.0         → BLOCK
python scripts/demo_scenarios.py forge     # agent told to skip the gate        → refused

# Streamlit audit dashboard (shows the runs above)
streamlit run app/dashboard.py

# Minimal agent smoke test
python main.py

# Tests (offline; add tests/test_bedrock_live.py back in to include live Bedrock tests)
pytest tests/ --ignore=tests/test_bedrock_live.py -q
```

For a real PR, set `GITHUB_TOKEN` in `.env` and `DEMO_GITHUB_REPO=owner/repo` for a throwaway repository you own (default branch `main`, with a `requirements.txt` at its root), then run the `allow` scenario.

---

## AgentCore Deployment

UpgradePilot is deployed with the AgentCore CLI (`@aws/agentcore`). The CLI packages the project as a CodeZip artifact (Python 3.13, linux/arm64 wheels), and the CDK app in `agentcore/cdk` creates the runtime, its DEFAULT endpoint and a least-privilege IAM execution role.

```powershell
npm install -g @aws/agentcore      # CLI used: 0.29.0
agentcore validate                 # checks agentcore/agentcore.json
agentcore deploy --target upgradepilot-prod --dry-run   # preview
agentcore deploy --target upgradepilot-prod -y          # deploy (first run also bootstraps CDK)
agentcore status
```

> **Project folder inside OneDrive?** OneDrive rejects the file hardlinks `uv` uses while packaging (`os error 396`). Set `$env:UV_LINK_MODE = "copy"` before `agentcore deploy` / `agentcore package`.

Configuration files:

| File | Purpose |
|---|---|
| `agentcore/agentcore.json` | Project spec: runtime `upgradepilot_runtime`, entrypoint `agentcore_runtime.py`, CodeZip, `PYTHON_3_13`, PUBLIC network |
| `agentcore/aws-targets.json` | Deployment target `upgradepilot-prod` (account, `us-east-1`) |
| `agentcore/cdk/` | CDK app generated by the CLI |
| `agentcore_runtime.py` | Runtime entrypoint (`BedrockAgentCoreApp`, `POST /invocations`, `GET /ping`). It lives at the project root because the CLI excludes the `agentcore/` folder from the artifact; `agentcore/runtime.py` is a thin loader for local runs and the Dockerfile. |
| `pyproject.toml` | Runtime dependencies resolved by the packager (includes `aws-opentelemetry-distro` for traces) |

Invoke the deployed agent (the runtime ARN is saved to the git-ignored `agentcore/.runtime_arn` after deployment, or set `AGENTCORE_RUNTIME_ARN`):

```powershell
python agentcore/invoke_agent.py "Assess upgrading the python package six from 1.16.0 to 1.17.0 using fetch_changelog, check_security_advisories, run_risk_assessment and run_safety_gate. Do not execute the upgrade."
```

The response includes `audit_records`, the audit rows the deployed agent wrote during the call. Run the script from the project root: it saves those rows to the local audit log (`AUDIT_DB_PATH`, default `data/audit.db`), so the dashboard shows deployed runs, marked with their AgentCore session ID in the notes.

Logs and traces: `agentcore logs --since 1h`, `agentcore traces list`, or the CloudWatch GenAI Observability console.

The `Dockerfile` and `agentcore/deploy.py` describe an alternative container/ECR deployment. They were not used for the verified deployment.

---

## Security

- No credentials in source, config or the deployment artifact. AWS access comes from the credential chain locally and from the runtime's IAM execution role on AgentCore. The AgentCore packager excludes `.env` files at every depth.
- The runtime role allows Bedrock model invocation, its own CloudWatch log group and X-Ray writes only.
- Invoking the deployed runtime requires IAM (SigV4) credentials; there is no unauthenticated endpoint.
- The Safety Gate is deterministic code. The workflow guard prevents the model from supplying its own evidence or Safety Gate decision to downstream tools.
- The upgrade executor edits one manifest inside the repository root (path-traversal check), validates names and versions, and runs only allowlisted commands with `shell=False`.
- PRs are never merged automatically. Human review is required for MEDIUM/HIGH risk, breaking changes, low confidence and all uncertain cases.
- The audit log never stores credentials. `.env`, `data/*.db`, the runtime ARN and AgentCore CLI state are git-ignored.

---

## Known Limitations

- **Deployed runtime scope.** The AgentCore runtime runs in AWS and cannot see your local repository, and it has no GitHub token. On AgentCore, use it for assessment (changelog, OSV, Nova risk assessment, Safety Gate). Repository changes, tests and PRs run locally. Each AgentCore session keeps its audit database only while the session lives. Records reach the dashboard when the runtime is invoked through `agentcore/invoke_agent.py`; other callers (for example `agentcore invoke`) receive them in the response JSON only. Every run is also in CloudWatch Logs.
- **No automatic revert.** If post-upgrade tests fail, Nova investigates and recommends ROLLBACK, but the manifest change is not reverted automatically. Lock-file changes from the optional lock update are not included in the PR.
- **Bundled local files.** The CodeZip packager only excludes `.git`, `.venv`, `node_modules`, caches and `.env*`, so other local files (for example `data/` and `messages.json`) are included in the artifact. The runtime does not use them.
- **Live verification coverage.** Python manifests were verified live; Node.js and Java paths are covered by unit tests only.
- **Advisory data changes.** OSV results, and therefore Safety Gate outcomes, change as new advisories are published.

---

## Demo / Video

_Link to the 5-minute demo video: to be added._

---

## License

[MIT](LICENSE)
