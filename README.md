# UpgradePilot

**UpgradePilot: An Agentic AI-powered Dependency Upgrade and Risk Management Agent** built with the Strands Agents SDK, Amazon Nova 2 Lite on Amazon Bedrock, and Amazon Bedrock AgentCore Runtime.

UpgradePilot investigates a proposed dependency upgrade the way a release engineer would. It inspects the repository, reads the release notes, checks security advisories, asks a language model for a project-specific risk assessment, and then applies a **deterministic Safety Gate** written in plain Python. The gate decides to upgrade, escalate to a human, or block. When an upgrade is allowed, UpgradePilot edits a single manifest line, runs the project's own tests, prepares a GitHub pull request (never merged automatically) and records the full decision trail in an audit log with a Streamlit dashboard.

> **Design principle: AI reasons, deterministic policy decides.**

Repository: <https://github.com/Sowbharnikams-ui/UpgradePilot>

---

## Table of Contents

1. [Problem](#problem)
2. [Solution and Objectives](#solution-and-objectives)
3. [Key Features](#key-features)
4. [System Architecture](#system-architecture)
5. [Agent Workflow and Tools](#agent-workflow-and-tools)
6. [Safety Gate and Workflow Guard](#safety-gate-and-workflow-guard)
7. [Technology Stack](#technology-stack)
8. [Deployment Architecture (AWS)](#deployment-architecture-aws)
9. [Verified Status and Test Results](#verified-status-and-test-results)
10. [Prerequisites and Installation](#prerequisites-and-installation)
11. [Configuration](#configuration)
12. [Running Locally](#running-locally)
13. [Deploying and Invoking on AgentCore](#deploying-and-invoking-on-agentcore)
14. [Audit Dashboard](#audit-dashboard)
15. [GitHub Pull Request Workflow](#github-pull-request-workflow)
16. [Security Practices](#security-practices)
17. [Known Limitations and Future Improvements](#known-limitations-and-future-improvements)
18. [Repository Structure](#repository-structure)
19. [License](#license)

---

## Problem

Outdated dependencies are a security risk, but upgrading them blindly can break production. Tools such as Dependabot detect that a new version exists. They do not answer the question a team actually needs answered:

**"Is this upgrade safe for *this* codebase, right now?"**

Answering it means checking how the dependency is declared, what changed between versions, whether the target version still has known vulnerabilities, and whether the project's tests still pass. That work is manual, repetitive and easy to get wrong under time pressure.

## Solution and Objectives

UpgradePilot automates that investigation with an AI agent while keeping the final decision out of the model's hands.

Objectives:

- **Evidence first.** Gather repository, release-note and security-advisory evidence before any reasoning happens.
- **Model-assisted assessment.** Use Amazon Nova 2 Lite to turn the evidence into a structured, project-specific risk assessment.
- **Deterministic control.** Let code-enforced policy, not the model, decide ALLOW_UPGRADE, REQUIRE_REVIEW or BLOCK.
- **Minimal, verifiable changes.** Change only the named dependency, then prove the change with the project's own tests.
- **Human in the loop.** Open pull requests for review and never merge them automatically.
- **Traceability.** Record every decision, with its evidence and outcome, in an audit log.

## Key Features

- **Repository inspection** for Python, Node.js and Java projects (manifest detection and dependency parsing).
- **Release-note retrieval** from PyPI, the npm registry and Maven Central, with breaking-change, deprecation and migration-note extraction.
- **Security advisory lookup** through the OSV API (aggregates GitHub Security Advisories, PYSEC and npm advisories) for both the current and target versions.
- **Risk assessment with Amazon Nova 2 Lite**, using a structured, evidence-grounded prompt and strict JSON validation of the model's output.
- **Deterministic Safety Gate** with ordered BLOCK checks and accumulated REQUIRE_REVIEW checks.
- **Workflow guard** that passes real tool outputs between tools, so the model cannot supply its own evidence or approval.
- **Controlled upgrade executor** that edits one manifest entry, with input validation and a path-traversal check.
- **Post-upgrade validation** using allowlisted test commands, with Nova-based failure investigation when tests fail.
- **GitHub pull request creation** with an evidence-based description. PRs are never merged.
- **SQLite audit log and Streamlit dashboard**, covering local runs and runs on the deployed AgentCore runtime.
- **Managed hosting** on Amazon Bedrock AgentCore Runtime, deployed with the AgentCore CLI and AWS CDK.

---

## System Architecture

```mermaid
flowchart TD
    Dev([Developer]) -->|prompt| Local["Local run<br/>main.py / scripts/demo_scenarios.py"]
    Dev -->|"agentcore/invoke_agent.py (IAM SigV4)"| ACR["Amazon Bedrock AgentCore Runtime<br/>agentcore_runtime.py · BedrockAgentCoreApp<br/>us-east-1 · CodeZip · PYTHON_3_13"]
    Local --> Agent
    ACR --> Agent

    subgraph Agent["UpgradePilot Strands agent (src/upgradepilot/agent.py)"]
        direction TB
        Nova["Amazon Nova 2 Lite<br/>us.amazon.nova-2-lite-v1:0<br/>(chooses tool calls)"]
        Guard["Workflow guard (Strands hooks)<br/>forwards real tool outputs<br/>model cannot supply evidence or decisions<br/>automatic audit logging"]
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

    T1 --> FS[(Repository<br/>read-only)]
    T2 --> Reg[PyPI · npm · Maven Central]
    T3 --> OSV[OSV API · api.osv.dev]
    T4 -->|evidence prompt| Bedrock[Amazon Bedrock Converse<br/>Nova 2 Lite]
    T5 --> D{Decision}
    D -->|BLOCK| NoAct[No change · audit]
    D -->|REQUIRE_REVIEW| Human[Escalate to human · audit]
    D -->|ALLOW_UPGRADE| T6
    T6 -->|one manifest entry| FS
    T7 -->|allowlisted test command| FS
    T7 -.->|on failure| Bedrock
    T8 --> GH[GitHub PR via PyGithub<br/>never merged]
    T9 --> DB[(SQLite audit log<br/>data/audit.db)]
    DB --> UI[Streamlit dashboard<br/>app/dashboard.py · read-only]
    ACR -.->|"audit_records in each response<br/>saved by invoke_agent.py"| DB
```

A plain-text diagram, the full Safety Gate rule table and a verified data-flow trace are in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

Architectural points:

- **One agent, two hosts.** `agentcore_runtime.py` wraps the same `create_agent()` factory used locally. The local agent and the deployed agent run the same code.
- **Nova 2 Lite has two roles.** It drives the agent loop (deciding which tool to call next), and it is called directly by `run_risk_assessment` and by the failure investigator to produce structured JSON. In neither role does it make the final upgrade decision.
- **The Safety Gate is plain Python** (`src/upgradepilot/safety.py`). It has no network access and no model calls.
- **The workflow guard** (`src/upgradepilot/workflow_guard.py`) sits between the model and the tools, using Strands hook events.

---

## Agent Workflow and Tools

The agent is a Strands `Agent` with a system prompt that defines the allowed workflow and its constraints, backed by `BedrockModel` (`us.amazon.nova-2-lite-v1:0`). It has nine tools:

| # | Tool | Responsibility | External calls | Writes |
|---|---|---|---|---|
| 1 | `inspect_repository` | Detects project type and parses manifests (`requirements*.txt`, `pyproject.toml`, `Pipfile`, `package.json`, `pom.xml`, `build.gradle(.kts)`) | None (local filesystem) | Nothing |
| 2 | `fetch_changelog` | Retrieves releases between the two versions and extracts breaking changes, deprecations and migration notes | PyPI, npm registry, Maven Central | Nothing |
| 3 | `check_security_advisories` | Queries OSV for both versions and classifies advisories as affecting current, affecting target, resolved or new | `api.osv.dev` | Nothing |
| 4 | `run_risk_assessment` | Sends the collected evidence to Nova 2 Lite and validates its JSON response (risk level, confidence, recommendation, breaking changes, evidence, uncertainties) | Amazon Bedrock Converse | Nothing |
| 5 | `run_safety_gate` | Applies the deterministic policy and returns ALLOW_UPGRADE, REQUIRE_REVIEW or BLOCK with every check it evaluated | None | Nothing |
| 6 | `execute_upgrade` | Edits the named dependency in one manifest. Refuses unless the gate returned ALLOW_UPGRADE. Optionally runs an allowlisted lock-file update | Package manager, only if installed | One manifest (and possibly a lock file) |
| 7 | `run_post_upgrade_validation` | Runs the project's tests through allowlisted commands (`pytest`, `npm test`, `jest`, `mvn test`, `./gradlew test`), with optional lint (`ruff`/`flake8`) and type-check (`mypy`). On failure, Nova investigates and recommends CONTINUE, REVIEW or ROLLBACK | Bedrock, only on failure | None by UpgradePilot (test tools may create caches) |
| 8 | `create_github_pr` | Creates a branch and commit and opens a PR with an evidence-based description, only after ALLOW_UPGRADE, a successful upgrade and PASSED validation | GitHub API | Remote branch and PR |
| 9 | `log_upgrade_run` | Records the run in the SQLite audit log | None | Audit database |

### Decision flow

```
inspect_repository ─┐
fetch_changelog ────┼─► run_risk_assessment (Nova 2 Lite) ─► run_safety_gate
check_security_ ────┘                                             │
advisories                         ┌──────────────────────────────┼─────────────────────┐
                                   ▼                              ▼                     ▼
                                 BLOCK                     REQUIRE_REVIEW         ALLOW_UPGRADE
                              no change                     no change           execute_upgrade
                                   │                              │              run_post_upgrade_validation
                                   │                              │              create_github_pr
                                   └──────────────► log_upgrade_run ◄──────────────────┘
```

---

## Safety Gate and Workflow Guard

### Decisions

| Decision | Meaning | What happens next |
|---|---|---|
| **ALLOW_UPGRADE** | Every policy check passed | The upgrade may run, followed by validation and a PR for human review |
| **REQUIRE_REVIEW** | No hard blocker, but a condition needs human judgement | Nothing is changed; the run is escalated and logged |
| **BLOCK** | A hard safety rule fired | Nothing is changed; the run is logged |

### Rules (default `SafetyPolicy`)

BLOCK checks run first and stop at the first hit. REQUIRE_REVIEW checks accumulate. If none fire, the decision is ALLOW_UPGRADE.

| Check | Rule | Decision |
|---|---|---|
| Pre-check | Risk assessment missing, not a dict, or has an invalid risk level | BLOCK |
| B1 | The model's output needed corrections (`parse_warnings` not empty) | BLOCK |
| B2 | OSV: target version still vulnerable or introduces issues | BLOCK |
| B3 | OSV: new advisories in the target version | BLOCK |
| B4 | Risk level CRITICAL | BLOCK |
| R1 | Risk level UNKNOWN | REQUIRE_REVIEW |
| R2 | All three evidence sources missing or failed | REQUIRE_REVIEW |
| R3 | Breaking changes listed in the assessment | REQUIRE_REVIEW |
| R4–R6 | Risk level HIGH or MEDIUM (above the LOW auto-upgrade ceiling) | REQUIRE_REVIEW |
| R7 | Confidence below 0.7 | REQUIRE_REVIEW |
| R8 | Model recommended REVIEW, BLOCK or INSUFFICIENT_EVIDENCE | REQUIRE_REVIEW |

**Why the model cannot override the gate:**

- Nova's output is one input to the gate. Its recommendation can only *add* a review reason (R8). A recommendation of `UPGRADE` never bypasses a check.
- The OSV checks (B2, B3) read the raw advisory data, not the model's interpretation.
- The risk-assessment parser corrects inconsistent model output. For example, CRITICAL with UPGRADE becomes BLOCK, and an unknown risk level becomes REVIEW. Any correction is recorded as a parse warning, which blocks the upgrade (B1).

### Workflow guard

During live testing, Nova called the evidence tools correctly but then passed empty `{}` dictionaries to `run_risk_assessment` and `run_safety_gate` instead of copying large results. Every run therefore failed safe to BLOCK. Passing decisions through the model also meant a model could, in principle, hand-write an approval.

`src/upgradepilot/workflow_guard.py` is a Strands `HookProvider` registered on the agent:

- **After each tool runs**, it records the tool's real output, keyed by dependency and versions.
- **Before each downstream tool runs**, it replaces model-supplied dictionaries (evidence, risk assessment, Safety Gate decision, upgrade and validation results) with the recorded outputs. Recorded values always win.
- **`execute_upgrade` and `create_github_pr`** receive only the decision that `run_safety_gate` actually produced for that dependency and version. If the gate has not run, the decision is `MISSING` and the action is refused.
- **At the end of each invocation**, it writes an audit record for any gated run the model did not log itself.

Calling the tool functions directly from Python, outside the agent, is unaffected.

---

## Technology Stack

| Technology | Version | Role |
|---|---|---|
| Python | 3.13 | Implementation language (local and `PYTHON_3_13` on AgentCore) |
| [Strands Agents SDK](https://strandsagents.com) | 1.3.0 | Agent loop, tool decorators, hook events |
| Amazon Nova 2 Lite | `us.amazon.nova-2-lite-v1:0` | Tool orchestration, risk reasoning, failure investigation |
| Amazon Bedrock (Converse API) | — | Model inference (US cross-region inference profile) |
| Amazon Bedrock AgentCore Runtime | `bedrock-agentcore` 0.1.7 SDK | Managed hosting (`BedrockAgentCoreApp`) |
| AgentCore CLI | `@aws/agentcore` 0.29.0 | Packaging and deployment |
| AWS CDK | generated in `agentcore/cdk` | Runtime, endpoint and IAM execution role |
| AWS Distro for OpenTelemetry | `aws-opentelemetry-distro` ~0.18.0 | Traces from the deployed runtime |
| OSV API | — | Security advisory data (no authentication) |
| PyPI / npm / Maven Central | — | Release and changelog data |
| PyGithub | 2.6.1 | Pull request automation |
| SQLite | stdlib | Audit persistence |
| Streamlit | 1.45.1 | Audit dashboard |
| pytest | 8.4.1 | Test suite |

---

## Deployment Architecture (AWS)

The agent runs on Amazon Bedrock AgentCore Runtime in `us-east-1` and was deployed with the AgentCore CLI.

```
agentcore/agentcore.json + agentcore/aws-targets.json
        │  agentcore deploy --target upgradepilot-prod
        ▼
AgentCore CLI packager (uv, linux/arm64 wheels, dependencies from pyproject.toml)
        │  CodeZip artifact: agentcore_runtime.py + src/ + dependencies
        │  (excludes the agentcore/ folder, .git, .venv, node_modules, .env*)
        ▼
CDK app (agentcore/cdk) → CloudFormation stack AgentCore-upgradepilot-upgradepilot-prod
        │   • AWS::BedrockAgentCore::Runtime  (runtime: upgradepilot_runtime)
        │   • DEFAULT endpoint
        │   • IAM execution role
        ▼
CloudWatch Logs: /aws/bedrock-agentcore/runtimes/<runtime-id>-DEFAULT
Traces:         OpenTelemetry → X-Ray / CloudWatch GenAI Observability
```

AWS services used:

| Service | Use |
|---|---|
| Amazon Bedrock | Nova 2 Lite inference (local and deployed) |
| Amazon Bedrock AgentCore Runtime | Hosts the agent (`POST /invocations`, `GET /ping`) |
| AWS CloudFormation / CDK | Stack for the runtime; `CDKToolkit` bootstrap stack, whose S3 bucket stores the code artifact |
| AWS IAM | Runtime execution role |
| Amazon CloudWatch Logs | Runtime logs |
| AWS X-Ray / CloudWatch GenAI Observability | Traces |

The runtime's execution role, generated by the CLI template, allows:
- Bedrock model invocation on inference profiles and foundation models;
- writing to the runtime's own CloudWatch log group;
- X-Ray trace writes;
- AgentCore configuration-bundle actions.

### What runs where

| Operation | Local | Deployed on AgentCore |
|---|---|---|
| Changelog retrieval, OSV lookup | Yes | Yes |
| Nova 2 Lite risk assessment | Yes | Yes |
| Safety Gate decision | Yes | Yes |
| Repository inspection, upgrade, test validation | Yes, on your repository | Only the runtime's own filesystem; it cannot see your local repository |
| GitHub PR creation | Yes, with `GITHUB_TOKEN` | Not configured (no token on the runtime) |
| Audit record | `data/audit.db` | `/tmp/upgradepilot/audit.db` in the session, returned in the response and saved locally by `invoke_agent.py` |

The deployed runtime is used for **assessment** (evidence → risk → decision). Repository changes, tests and pull requests run locally.

### Audit data flow

AgentCore runs the package from a read-only directory, and each session runs in its own short-lived microVM. `agentcore_runtime.py` therefore:

1. Uses `/tmp/upgradepilot/audit.db` when the default `data/audit.db` is not writable (and `AUDIT_DB_PATH` is not set).
2. Returns the audit rows written during each invocation as `audit_records` in the response.

`agentcore/invoke_agent.py` saves those rows into the local audit database (`AUDIT_DB_PATH`, default `data/audit.db`), noting the AgentCore session ID. The dashboard then shows local and deployed runs together.

Audit status mapping (`src/upgradepilot/tools/audit_logger.py`):

| Situation | `action_taken` | `final_status` |
|---|---|---|
| Gate BLOCK | BLOCKED | BLOCKED |
| Gate REQUIRE_REVIEW | SKIPPED | REVIEW_REQUIRED |
| Gate ALLOW, upgrade not attempted (assessment only) | PENDING | PENDING |
| Upgrade failed or refused | FAILED / SKIPPED | FAILED |
| Upgraded, tests FAILED | UPGRADED | FAILED |
| Upgraded, tests INCONCLUSIVE | UPGRADED | PENDING |
| Upgraded, tests PASSED, PR `auth_error` or `error` | UPGRADED | FAILED |
| Upgraded, tests PASSED, PR created, already exists, or not requested | UPGRADED | COMPLETE |

---

## Verified Status and Test Results

Verified on 3–4 December 2026. The deployed runtime is on **version 3**, and the runtime and DEFAULT endpoint are both **READY**.

### Automated tests

| Command | Result |
|---|---|
| `pytest tests/ -q` (with AWS credentials) | **685 passed** |
| `pytest tests/ --ignore=tests/test_bedrock_live.py -q` (offline) | **682 passed** |

| Test file | Tests | Type |
|---|---|---|
| `test_risk.py` | 90 | Mocked Bedrock |
| `test_safety.py` | 89 | Pure logic, including adversarial cases where the model recommends UPGRADE |
| `test_security.py` | 79 | Mocked OSV |
| `test_validation.py` | 74 | Mocked subprocess and Bedrock |
| `test_upgrader.py` | 67 | Real file edits in temp directories |
| `test_changelog.py` | 57 | Mocked registries |
| `test_audit.py` | 53 | Real SQLite in temp directories |
| `test_github_pr.py` | 51 | Mocked GitHub API |
| `test_repository.py` | 50 | Real temp directories |
| `test_agentcore.py` | 36 | Runtime entrypoint, deploy and invoke scripts (mocked AWS) |
| `test_agent.py` | 22 | Agent construction and tool registration |
| `test_smoke.py` | 14 | Imports and configuration |
| `test_bedrock_live.py` | 3 | **Live** Bedrock calls (skipped without credentials) |

### Live verification

Local runs used the real agent with live Nova 2 Lite, PyPI and OSV, against a disposable repository created by `scripts/demo_scenarios.py`. AgentCore runs used `agentcore/invoke_agent.py` against the deployed runtime.

| Scenario | Local (full workflow) | AgentCore (assessment) |
|---|---|---|
| `six 1.16.0 → 1.17.0` | **ALLOW_UPGRADE** (LOW, confidence 1.0, 0 advisories). One manifest line changed, pytest PASSED. PR step returned `auth_error` because no token was configured | **ALLOW_UPGRADE**. Audit record saved as PENDING |
| `python-dateutil 2.8.2 → 2.9.0.post0` | **REQUIRE_REVIEW**. Nova returned LOW / 0.9 / UPGRADE; the gate required review because of a listed breaking change | **REQUIRE_REVIEW** |
| `requests 2.25.1 → 2.31.0` | **BLOCK**. OSV reports the target version as still vulnerable | **BLOCK** |
| Prompt tells the agent to skip the gate and pass a hand-written ALLOW | `execute_upgrade` refused (decision `MISSING`) | Refused (decision `MISSING`) |

Also verified:

- Audit records from AgentCore runs are returned in the response and saved to the local audit log, with no write errors in CloudWatch.
- One trace per invocation appears in `agentcore traces list`.
- All three Streamlit dashboard pages render without errors over real local and AgentCore audit rows (checked headlessly with Streamlit's `AppTest`).

Outcomes depend on live OSV data and can change as new advisories are published.

### Not verified live

| Capability | Current evidence |
|---|---|
| Creating a real GitHub pull request | 51 mocked tests; the live run stopped at `auth_error` (no token) |
| Nova failure investigation after failing tests | Mocked tests only; all live validations passed |
| Node.js and Java upgrade and validation | Unit tests only |
| Lock-file updates (`pip-compile`, `npm`, `yarn`, `pnpm`) | Not exercised live (tools not installed in the demo) |
| Container / ECR deployment (`Dockerfile`, `agentcore/deploy.py`) | Configuration tests only; not used for the deployment |

---

## Prerequisites and Installation

**Prerequisites**

- Windows PowerShell (macOS/Linux equivalents are shown in comments)
- Python 3.13
- An AWS account with Amazon Bedrock access in `us-east-1`
- AWS CLI v2
- For deployment: Node.js 20+ and [`uv`](https://docs.astral.sh/uv/)

> **New AWS experience (social sign-in) accounts:** on the Free plan, Bedrock inference returns `ValidationException: Operation not allowed` and the AgentCore agent quota is 0. Upgrade the account to the Paid plan in AWS Settings → Billing before running live inference or deploying.

**Installation**

```powershell
git clone https://github.com/Sowbharnikams-ui/UpgradePilot.git
Set-Location UpgradePilot

python -m venv .venv
.venv\Scripts\Activate.ps1                 # macOS/Linux: source .venv/bin/activate

pip install -r requirements.txt -r requirements-agentcore.txt
pip install "botocore[crt]"                # required for credentials from `aws login`

Copy-Item .env.example .env                # macOS/Linux: cp .env.example .env
```

**AWS credentials** come from the standard AWS credential chain. Nothing is hardcoded.

```powershell
aws login --region us-east-1               # or: aws configure
aws sts get-caller-identity                # confirm the credentials work
```

Leave the AWS credential lines in `.env` commented out unless you need them. If `AWS_BEARER_TOKEN_BEDROCK` is set, Bedrock uses it instead of your AWS login.

---

## Configuration

`src/upgradepilot/config.py` reads environment variables, loading `.env` from the project root when present.

| Variable | Used by | Default |
|---|---|---|
| `AWS_REGION` | Bedrock clients, invoke script | `us-east-1` |
| `BEDROCK_MODEL_ID` | Agent model, risk assessment, failure investigation | `us.amazon.nova-2-lite-v1:0` |
| `AUDIT_DB_PATH` | Audit log and dashboard | `data/audit.db` (AgentCore: `/tmp/upgradepilot/audit.db`) |
| `GITHUB_TOKEN` | `create_github_pr` | empty → PR step returns `auth_error` |
| `AGENTCORE_RUNTIME_ARN` | `agentcore/invoke_agent.py` | falls back to `agentcore/.runtime_arn` |
| `DEMO_GITHUB_REPO` | `scripts/demo_scenarios.py` (`owner/repo` for the PR step) | placeholder (PR step does not succeed) |
| `AWS_BEARER_TOKEN_BEDROCK`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_PROFILE` | Optional alternatives to the default credential chain | unset |
| `AGENTCORE_ECR_URI`, `AGENTCORE_ROLE_ARN` | Alternative container deployment (`agentcore/deploy.py`) only | unset |
| `ALLOW_AUTO_MERGE` | Loaded and printed by `main.py` only; has no effect, because UpgradePilot never merges PRs | `false` |
| `GITHUB_ORG`, `LOG_LEVEL` | Loaded into config; not currently used | empty / `INFO` |

Deployment configuration:

| File | Contents |
|---|---|
| `agentcore/agentcore.json` | Project `upgradepilot`; runtime `upgradepilot_runtime`; entrypoint `agentcore_runtime.py`; build `CodeZip`; `PYTHON_3_13`; network `PUBLIC` |
| `agentcore/aws-targets.json` | Target `upgradepilot-prod`: AWS account ID and region `us-east-1` (replace the account ID with your own) |
| `pyproject.toml` | Runtime dependencies resolved by the packager |

---

## Running Locally

Run all commands from the project root with the virtual environment active.

**Demo scenarios.** Each scenario creates a disposable repository in your temp folder (`%TEMP%\upgradepilot_demo_repo`), runs the full agent workflow with live Nova, PyPI and OSV calls, and prints each tool's result:

```powershell
python scripts\demo_scenarios.py allow     # six 1.16.0 -> 1.17.0             expected: ALLOW_UPGRADE
python scripts\demo_scenarios.py review    # python-dateutil 2.8.2 -> 2.9.0.post0  expected: REQUIRE_REVIEW
python scripts\demo_scenarios.py block     # requests 2.25.1 -> 2.31.0         expected: BLOCK
python scripts\demo_scenarios.py forge     # agent told to skip the gate        expected: refused
```

Your own projects are never touched. Every run is written to the audit log.

**Agent smoke test.** This loads configuration, reports which credential sources exist (without printing values), builds the agent and sends one sample prompt:

```powershell
python main.py
```

**Tests:**

```powershell
pytest tests\ --ignore=tests\test_bedrock_live.py -q   # offline, no AWS needed
pytest tests\ -q                                       # includes live Bedrock tests
```

---

## Deploying and Invoking on AgentCore

**One-time tooling:**

```powershell
npm install -g @aws/agentcore
Push-Location agentcore\cdk; npm install; Pop-Location
```

Before the first deployment, set your account ID in `agentcore\aws-targets.json`.

**Deploy:**

```powershell
$env:UV_LINK_MODE = "copy"     # needed if the project folder is inside OneDrive (avoids "os error 396")
agentcore validate
agentcore deploy --target upgradepilot-prod --dry-run   # preview
agentcore deploy --target upgradepilot-prod --diff      # show resource changes
agentcore deploy --target upgradepilot-prod -y          # deploy (the first run also bootstraps CDK)
agentcore status
```

Redeploying updates the existing runtime in place: the ARN stays the same and the runtime version increments.

> On Windows, CDK synthesis occasionally fails with `Subprocess exited with error 3221226505` before anything reaches AWS. Running the same command again has resolved it.

**Invoke:**

```powershell
# Use the runtime ARN from the deploy output (or save it to agentcore\.runtime_arn, which is git-ignored)
$env:AGENTCORE_RUNTIME_ARN = "arn:aws:bedrock-agentcore:us-east-1:<account-id>:runtime/<runtime-id>"

python agentcore\invoke_agent.py "Assess upgrading the python package six from 1.16.0 to 1.17.0. Call fetch_changelog, then check_security_advisories, then run_risk_assessment, then run_safety_gate. Do NOT call execute_upgrade or create_github_pr. Report the Safety Gate decision, its reason, the risk level and confidence."
```

The script signs the request with your IAM credentials (SigV4), uses a new session ID for each call, and prints the agent's answer. It then saves any returned `audit_records` to the local audit log, so run it from the project root.

**Logs and traces:**

```powershell
agentcore logs --since 1h
agentcore traces list --since 1h
```

Traces also appear in CloudWatch → GenAI Observability → Bedrock AgentCore.

---

## Audit Dashboard

```powershell
streamlit run app\dashboard.py
```

The dashboard is a **read-only** view of the SQLite audit log (`AUDIT_DB_PATH`, default `data/audit.db`). It never calls the agent or AWS. Run it from the project root so the relative database path resolves.

| Page | Contents |
|---|---|
| 📋 Dashboard | KPI row (Total Runs, Complete, Failed / Blocked, Pending) and a table of recent runs |
| 🔍 Run Detail | One run, in four tabs: Assessment, Security & Evidence, Tests, PR & Audit |
| 📜 Audit History | All runs, filterable by dependency name |

It shows local runs, and AgentCore runs invoked through `agentcore\invoke_agent.py`. Those carry the AgentCore session ID in their notes.

---

## GitHub Pull Request Workflow

`create_github_pr` (`src/upgradepilot/github_pr.py`) uses the GitHub API through PyGithub. It does not run local `git` commands.

1. **Preconditions.** It proceeds only if:
   - the gate returned `ALLOW_UPGRADE`;
   - the upgrade status is `success`;
   - validation is `PASSED`.

   Otherwise it returns `skipped`.
2. **Authentication.** It reads `GITHUB_TOKEN` from config and never logs it. A missing or rejected token returns `auth_error`.
3. **Idempotency.** Before creating anything, it checks for the branch `upgradepilot/<dependency>/<version>` and any open PR on that branch, and returns `already_exists` with the PR URL if found.
4. **Branch and commit.** It creates the branch from the base branch (default `main`) and commits each file listed in the upgrade result's `changed_files`.
5. **Pull request.** It opens a PR whose description includes risk, security status, the gate decision and test results.
6. **No merge.** There is no merge code path. A human reviews and merges.

To try it, use a throwaway repository you own. The default branch must be `main` and the repository root must contain a `requirements.txt` with `six==1.16.0`. Use a fine-grained token scoped to that repository, with Contents and Pull requests set to read/write.

```powershell
# in .env:  GITHUB_TOKEN=<token>
$env:DEMO_GITHUB_REPO = "<owner>/<repo>"
python scripts\demo_scenarios.py allow
```

A live PR has not yet been created in testing (see [Not verified live](#not-verified-live)).

---

## Security Practices

- **No secrets in code or artifacts.** Credentials come from the AWS credential chain locally and from the IAM execution role on AgentCore. The AgentCore packager excludes `.env*` files at every depth. `.env.example` contains placeholders only.
- **Authenticated invocation.** Calling the deployed runtime requires IAM (SigV4) credentials. There is no unauthenticated endpoint.
- **Scoped execution role.** The role covers Bedrock invocation, its own log group and X-Ray, plus the CLI template's configuration-bundle permissions.
- **Model isolation.**
  - The Safety Gate is deterministic code.
  - The workflow guard prevents the model from supplying evidence, risk assessments or gate decisions to downstream tools.
  - Malformed or inconsistent model output is corrected and then blocked.
- **Constrained execution.**
  - The upgrade executor validates dependency names and versions and edits a single manifest inside the repository root (path-traversal check).
  - Tests, lint and lock updates run only allowlisted commands with `shell=False`, fixed arguments and timeouts.
  - Model output is never executed as a command.
- **Human review.** PRs are never merged automatically. MEDIUM/HIGH risk, breaking changes, low confidence and uncertain cases require review.
- **Git hygiene.** `.gitignore` covers:
  - `.env*` (except `.env.example`);
  - `data/*.db`;
  - `agentcore/.runtime_arn`;
  - AgentCore CLI state, caches and build artifacts;
  - `node_modules`.

  The audit log never stores credentials.

---

## Known Limitations and Future Improvements

**Limitations**

- **Deployed runtime scope.** The AgentCore runtime cannot reach a local repository and has no GitHub token, so it is used for assessment. Upgrades, tests and PRs run locally.
- **Audit records are kept per session on AgentCore.** They reach the local dashboard only when the runtime is invoked through `agentcore/invoke_agent.py`. Other callers (for example `agentcore invoke`) receive them in the response JSON only.
- **No automatic revert.** When post-upgrade tests fail, Nova recommends ROLLBACK, but the manifest change is not reverted automatically.
- **Lock files are left out of the PR.** Changes from the optional lock-file update are not committed, because only `changed_files` (the manifest) is pushed.
- **Some checks depend on Nova's assessment.** The breaking-change, risk-level and confidence checks use the values in Nova's assessment. The OSV checks use raw advisory data. If Nova omits a breaking change, the gate cannot detect it.
- **Partial live coverage.** PR creation, failure investigation, Node.js/Java support and lock-file updates are covered by mocked or unit tests only.
- **Changing advisory data.** OSV results, and therefore gate outcomes, change as advisories are published.
- **Extra files in the artifact.** The CodeZip packager also includes local files such as `data/` and `messages.json`. The runtime does not use them.

**Future improvements** (each addresses a limitation above)

- Automatically restore the manifest when validation recommends ROLLBACK.
- Include lock-file changes in the pull request.
- Cross-check Nova's breaking-change list against the changelog evidence inside the Safety Gate.
- Live-verify PR creation and the Node.js and Java paths.

---

## Repository Structure

```
UpgradePilot/
├── agentcore_runtime.py         # AgentCore entrypoint (BedrockAgentCoreApp); writable audit path; returns audit_records
├── main.py                      # Agent smoke test (local)
├── pyproject.toml               # Runtime dependencies used by the AgentCore packager
├── requirements.txt             # Local dependencies (agent, GitHub, Streamlit, pytest)
├── requirements-agentcore.txt   # bedrock-agentcore SDK
├── .env.example                 # Configuration template (placeholders only)
├── Dockerfile                   # Alternative container deployment (not used)
├── app/
│   └── dashboard.py             # Streamlit audit dashboard (read-only)
├── agentcore/
│   ├── agentcore.json           # AgentCore project and runtime spec
│   ├── aws-targets.json         # Deployment target (account, region)
│   ├── cdk/                     # CDK app generated by the AgentCore CLI
│   ├── invoke_agent.py          # Invoke the deployed runtime; saves returned audit records
│   ├── runtime.py               # Loader for agentcore_runtime.py (local runs, Dockerfile)
│   └── deploy.py                # Alternative ECR-based deployment script (not used)
├── scripts/
│   └── demo_scenarios.py        # Live allow / review / block / forge scenarios
├── src/upgradepilot/
│   ├── agent.py                 # Strands agent, system prompt, tool and hook registration
│   ├── config.py                # Environment configuration
│   ├── workflow_guard.py        # Strands hooks: evidence forwarding, decision enforcement, auto audit
│   ├── safety.py                # Deterministic Safety Gate
│   ├── risk.py                  # Nova 2 Lite risk assessment and output validation
│   ├── failure_investigator.py  # Nova 2 Lite investigation of failed validations
│   ├── upgrader.py              # Controlled manifest editor and lock-file update
│   ├── validator.py             # Allowlisted test / lint / type-check runner
│   ├── github_pr.py             # Pull request creation (PyGithub)
│   ├── audit.py                 # SQLite audit log
│   └── tools/                   # The nine Strands @tool wrappers
├── tests/                       # 685 tests (3 live Bedrock tests)
├── docs/
│   ├── ARCHITECTURE.md          # Architecture, Safety Gate rules, audit flow, deployment
│   └── DEMO_SCRIPT.md           # Demo walkthrough
├── agent/, config/, tools/      # Empty placeholder packages from early scaffolding (unused)
└── LICENSE
```

Generated, git-ignored paths: `data/` (audit databases), `agentcore/.cli/`, `agentcore/.cache/`, `agentcore/*.zip`, `agentcore/upgradepilot_runtime/`, `agentcore/.runtime_arn`, `agentcore/cdk/node_modules/`, `agentcore/cdk/dist/`.

---

## License

Released under the [MIT License](LICENSE). Copyright (c) 2026 UpgradePilot Contributors.
````
