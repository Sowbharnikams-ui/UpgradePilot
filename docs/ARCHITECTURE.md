# UpgradePilot — Architecture

## System Architecture

```
┌──────────────────────────────────────────────────────────────────────────────┐
│ Developer                                                                     │
└───────┬───────────────────────────────┬──────────────────────────────────────┘
        │ local run                     │ agentcore/invoke_agent.py (IAM / SigV4)
        │ main.py,                      ▼
        │ scripts/demo_scenarios.py   ┌────────────────────────────────────────┐
        │                             │ Amazon Bedrock AgentCore Runtime        │
        │                             │ upgradepilot_runtime · us-east-1        │
        │                             │ CodeZip · PYTHON_3_13 · linux/arm64     │
        │                             │ agentcore_runtime.py (BedrockAgentCoreApp│
        │                             │   POST /invocations, GET /ping)         │
        │                             │ IAM execution role: Bedrock invoke,      │
        │                             │   own log group, X-Ray                   │
        │                             │ audit: /tmp DB, rows returned in         │
        │                             │   each response (audit_records)          │
        │                             └───────────────────┬────────────────────┘
        ▼                                                 ▼
┌──────────────────────────────────────────────────────────────────────────────┐
│ UpgradePilot Strands agent — src/upgradepilot/agent.py (same code both hosts) │
│                                                                               │
│   Amazon Nova 2 Lite (us.amazon.nova-2-lite-v1:0) — chooses tool calls        │
│                         │                                                     │
│   ┌─────────────────────▼──────────────────────────────────────────────────┐ │
│   │ Workflow guard — src/upgradepilot/workflow_guard.py (Strands hooks)     │ │
│   │  • after each tool: record its real output by (dependency, versions)    │ │
│   │  • before each tool: replace model-supplied evidence / decisions with   │ │
│   │    the recorded outputs (recorded values always win)                    │ │
│   │  • end of invocation: audit-log any gated run the model did not log     │ │
│   └─────────────────────┬──────────────────────────────────────────────────┘ │
│                         ▼                                                     │
│   1 inspect_repository ──────────► local repository (read-only)               │
│   2 fetch_changelog ─────────────► PyPI JSON · npm registry · Maven Central   │
│   3 check_security_advisories ───► OSV API (GHSA, PYSEC, npm advisories)      │
│   4 run_risk_assessment ─────────► Bedrock Converse · Nova 2 Lite (advisory)  │
│   5 run_safety_gate ─────────────► src/upgradepilot/safety.py (deterministic) │
│   6 execute_upgrade ─────────────► one manifest edit (only if ALLOW_UPGRADE)  │
│   7 run_post_upgrade_validation ─► allowlisted test command; Nova on failure  │
│   8 create_github_pr ────────────► GitHub API via PyGithub (never merges)     │
│   9 log_upgrade_run ─────────────► SQLite audit log (data/audit.db)           │
└──────────────────────────────────────────────────────────────────────────────┘
                                                        │
                                   ┌────────────────────▼─────────────────────┐
                                   │ Streamlit dashboard — app/dashboard.py    │
                                   │ read-only view of data/audit.db:          │
                                   │ local runs + AgentCore runs saved         │
                                   │ by agentcore/invoke_agent.py              │
                                   └───────────────────────────────────────────┘
```

## Safety Gate (src/upgradepilot/safety.py)

BLOCK checks run first and stop at the first hit. REQUIRE_REVIEW checks accumulate. If nothing fires, the decision is ALLOW_UPGRADE.

| Check | Rule | Decision |
|---|---|---|
| pre | risk assessment missing, not a dict, or invalid risk level | BLOCK |
| B1 | model output had parse warnings | BLOCK |
| B2 | OSV: target version still vulnerable / introduces issues | BLOCK |
| B3 | OSV: new advisories in target | BLOCK |
| B4 | risk level CRITICAL | BLOCK |
| R1 | risk level UNKNOWN | REQUIRE_REVIEW |
| R2 | all three evidence sources missing | REQUIRE_REVIEW |
| R3 | breaking changes listed | REQUIRE_REVIEW |
| R4–R6 | risk level HIGH or MEDIUM (above the LOW auto-upgrade ceiling) | REQUIRE_REVIEW |
| R7 | confidence below 0.7 | REQUIRE_REVIEW |
| R8 | model recommended REVIEW, BLOCK or INSUFFICIENT_EVIDENCE | REQUIRE_REVIEW |

Nova's recommendation can only add a review reason (R8). A recommendation of UPGRADE never bypasses any check.

## How the model is kept out of the decision path

| Risk | Control |
|---|---|
| Model passes empty or partial evidence to later tools | Guard substitutes the recorded output of the evidence tools |
| Model hand-writes a risk assessment or OSV evidence for the gate | Guard replaces the gate's inputs with the recorded tool outputs |
| Model calls `execute_upgrade` / `create_github_pr` with a forged `ALLOW_UPGRADE` | Guard replaces the decision with the one `run_safety_gate` produced for that dependency and versions, or `MISSING` → refused |
| Model forgets to write the audit log | Guard writes it at the end of the invocation |
| Upgrade touches other files | Executor edits only the named dependency in one manifest inside the repo root |
| PR merged without review | No merge code path exists |

## Audit Trail

| Host | Where rows are written | How they reach the dashboard |
|---|---|---|
| Local (`main.py`, `scripts/demo_scenarios.py`) | `data/audit.db` (or `AUDIT_DB_PATH`) | Directly |
| AgentCore Runtime | `/tmp/upgradepilot/audit.db` inside the session's microVM. The package directory is read-only, so `agentcore_runtime.py` falls back to the temp directory when the default path is not writable. | Returned as `audit_records` in each invocation response; `agentcore/invoke_agent.py` saves them to the local `data/audit.db` with a note naming the AgentCore session |

Rows are written by `log_upgrade_run`, or by the workflow guard at the end of an invocation if the model did not call it. Status mapping (`src/upgradepilot/tools/audit_logger.py`):

| Situation | action_taken | final_status |
|---|---|---|
| Gate BLOCK | BLOCKED | BLOCKED |
| Gate REQUIRE_REVIEW | SKIPPED | REVIEW_REQUIRED |
| Gate ALLOW, upgrade not attempted (assessment only, e.g. on AgentCore) | PENDING | PENDING |
| Upgrade failed / refused | FAILED / SKIPPED | FAILED |
| Upgraded, tests FAILED | UPGRADED | FAILED |
| Upgraded, tests INCONCLUSIVE | UPGRADED | PENDING |
| Upgraded, tests PASSED, PR `auth_error` / `error` | UPGRADED | FAILED |
| Upgraded, tests PASSED, PR created / already exists / not requested | UPGRADED | COMPLETE |

## Deployment Architecture (as deployed)

```
agentcore/agentcore.json + agentcore/aws-targets.json
        │  agentcore deploy --target upgradepilot-prod
        ▼
AgentCore CLI packager (uv, linux/arm64 wheels, pyproject.toml)
        │  CodeZip artifact: agentcore_runtime.py + src/ + dependencies
        │  (excludes agentcore/, .venv, .git, node_modules, .env*)
        ▼
CDK app (agentcore/cdk) → CloudFormation stack AgentCore-upgradepilot-upgradepilot-prod
        │   • AWS::BedrockAgentCore::Runtime  upgradepilot_upgradepilot_runtime
        │   • DEFAULT endpoint
        │   • IAM execution role (Bedrock invoke, logs, X-Ray)
        ▼
CloudWatch Logs: /aws/bedrock-agentcore/runtimes/<runtime-id>-DEFAULT
Traces: OpenTelemetry via aws-opentelemetry-distro → X-Ray / CloudWatch GenAI Observability (agentcore traces list)
Audit: /tmp/upgradepilot/audit.db per session → audit_records in each invocation response
```

The `Dockerfile` and `agentcore/deploy.py` describe an alternative container + ECR path that was not used.

## Data Flow — Verified ALLOW_UPGRADE Run (six 1.16.0 → 1.17.0)

```
inspect_repository(demo repo)             → python project, requirements.txt (3 deps)
fetch_changelog(six, 1.16.0, 1.17.0)      → 1 release, no breaking-change signals
check_security_advisories(...)            → 0 advisories, both versions not_affected
run_risk_assessment(...)                  → Nova: LOW, confidence 1.0, UPGRADE
run_safety_gate(...)                      → ALLOW_UPGRADE (all checks pass)
execute_upgrade(...)                      → success, changed_files [requirements.txt]
run_post_upgrade_validation(...)          → PASSED (pytest), recommendation CONTINUE
create_github_pr(...)                     → auth_error (no GITHUB_TOKEN configured)
log_upgrade_run(...)                      → recorded (final_status FAILED: no PR without a token)
```

In the verified REQUIRE_REVIEW run (python-dateutil 2.8.2 → 2.9.0.post0), Nova returned LOW / 0.9 / UPGRADE, and the gate still required review because a breaking change was listed (R3). In the BLOCK run (requests 2.25.1 → 2.31.0), Nova recommended REVIEW, and the gate blocked because OSV reported the target as still vulnerable (B2).

On AgentCore (runtime version 3), the same three assessments without the upgrade step returned ALLOW_UPGRADE for six, REQUIRE_REVIEW for python-dateutil and BLOCK for requests. Each run's audit row came back in the response and was saved to the local audit log, where the six assessment shows as PENDING (approved, upgrade not yet run).
