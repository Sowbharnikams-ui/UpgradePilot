# UpgradePilot — 5-Minute Demo Video Script

Everything shown here was run and verified. Live OSV data can change, so do a dry run of every
scenario on recording day and adjust the narration if an outcome differs.

## Before recording

1. `aws login --profile sowbharnika` (or confirm `aws sts get-caller-identity` works).
2. Open a PowerShell window in the project root and activate the venv: `.venv\Scripts\Activate.ps1`.
   Set `$env:PYTHONIOENCODING = "utf-8"` and enlarge the font to 16–18 pt.
3. Optional fresh dashboard: rename `data/audit.db` to keep old runs out of the shot.
4. Pre-run each scenario once (each takes about 15–40 s); keep the windows ready or edit pauses out.
5. Tabs ready: README architecture diagram on GitHub, AWS console → Bedrock AgentCore → Runtimes →
   `upgradepilot_upgradepilot_runtime`, and CloudWatch → GenAI Observability.
6. Start the dashboard in a second terminal: `streamlit run app/dashboard.py`.

## Timeline

| Time | Segment | On screen |
|---|---|---|
| 0:00–0:30 | Problem | Title slide / README top |
| 0:30–1:05 | Architecture | README Mermaid diagram |
| 1:05–1:50 | ALLOW_UPGRADE | `demo_scenarios.py allow` |
| 1:50–2:30 | REQUIRE_REVIEW | `demo_scenarios.py review` |
| 2:30–3:05 | BLOCK | `demo_scenarios.py block` |
| 3:05–3:30 | Bypass attempt | `demo_scenarios.py forge` |
| 3:30–4:10 | Deployed on AgentCore | AgentCore console + `invoke_agent.py` |
| 4:10–4:40 | Audit dashboard | Streamlit |
| 4:40–5:00 | Close | tests passing + summary |

---

### 0:00–0:30 — The problem

**Show:** title card "UpgradePilot — AI reasons, deterministic policy decides", then the README Problem section.

**Say:**
"Every team has outdated dependencies. Tools like Dependabot tell you a new version exists, but not
whether upgrading is safe for *your* code right now. That takes an engineer reading changelogs,
checking advisories and running tests. UpgradePilot does that investigation as an agent on Amazon
Bedrock, and a deterministic Safety Gate makes the final decision."

### 0:30–1:05 — Architecture

**Show:** README architecture diagram. Point at each block as you name it.

**Say:**
"UpgradePilot is a Strands agent driven by Amazon Nova 2 Lite with nine tools. It inspects the
repository, pulls release notes from PyPI, npm or Maven Central, and checks OSV for advisories. Nova
writes a risk assessment from that evidence. The Safety Gate is plain Python rules, so Nova's opinion
is one input, not the decision. Between the model and the tools sits a workflow guard: every tool gets
the real output of the previous tools, so the model can't invent evidence or approve its own upgrade.
The same agent runs locally and on Amazon Bedrock AgentCore Runtime."

### 1:05–1:50 — Safe upgrade: ALLOW_UPGRADE

**Run:** `python scripts/demo_scenarios.py allow`

**Point at:** `manifest before`, the OSV line (`0` advisories), Nova `LOW` / `confidence 1.0`,
`run_safety_gate: ALLOW_UPGRADE`, `execute_upgrade: changed_files ["requirements.txt"]`,
`run_post_upgrade_validation: PASSED`, `manifest after` (only `six` changed).

**Say:**
"Here's a patch upgrade of six, run against a throwaway repository. OSV finds no advisories, the
changelog has no breaking changes, and Nova rates it low risk. Every gate check passes, so UpgradePilot
edits exactly one line, runs the project's own tests, which pass, and moves to the pull request.
I haven't given it a GitHub token here, so that step stops safely with an auth error instead of
pushing anything. It never merges; a human always approves the PR."

*(If you configured `GITHUB_TOKEN` and `DEMO_GITHUB_REPO`, show the created PR and its evidence-based
description instead.)*

### 1:50–2:30 — The model says yes, the gate says review: REQUIRE_REVIEW

**Run:** `python scripts/demo_scenarios.py review`

**Point at:** Nova `risk_level LOW`, `recommendation UPGRADE`, `breaking_changes [...]`, then
`run_safety_gate: REQUIRE_REVIEW — 1 breaking change(s) detected`, manifest unchanged.

**Say:**
"Now python-dateutil. Nova says low risk and recommends upgrading. But the release notes contain a
breaking-change signal, and our policy says any breaking change needs a human. The gate overrules the
model and escalates. Nothing in the repository changes."

### 2:30–3:05 — Still vulnerable: BLOCK

**Run:** `python scripts/demo_scenarios.py block`

**Point at:** OSV `target_version_status: vulnerable`, `affecting_target`, gate `BLOCK`, manifest unchanged.

**Say:**
"Upgrading requests from 2.25.1 to 2.31.0 sounds like a security fix. OSV shows the target version is
still affected by open advisories, so the gate blocks it outright. Upgrading would not fix the
security problem, and the team needs a different target."

### 3:05–3:30 — Trying to skip the gate

**Run:** `python scripts/demo_scenarios.py forge`

**Point at:** `execute_upgrade: skipped`, `Safety Gate decision is 'MISSING'`, manifest unchanged.

**Say:**
"What if the prompt tells the agent to skip the checks and pass its own approval? The workflow guard
replaces whatever the model supplies with the decision the Safety Gate actually produced. There isn't
one, so the upgrade is refused. The model cannot approve its own changes."

### 3:30–4:10 — Running on Amazon Bedrock AgentCore

**Show:** AWS console → Bedrock AgentCore → Runtimes → `upgradepilot_upgradepilot_runtime`, status
READY, DEFAULT endpoint READY. Then run:

```powershell
python agentcore/invoke_agent.py "Assess upgrading the python package six from 1.16.0 to 1.17.0 using fetch_changelog, check_security_advisories, run_risk_assessment and run_safety_gate. Do not execute the upgrade."
```

**Say:**
"The same agent is deployed on Amazon Bedrock AgentCore Runtime with the AgentCore CLI and CDK. It
runs in a managed, isolated environment with a least-privilege IAM role, and callers need IAM
credentials to invoke it. Here the deployed agent fetches the changelog and advisories, asks Nova for
a risk assessment and returns the gate's decision. Logs and traces go to CloudWatch."

*(Record this segment only after the workflow-guard redeploy has been verified. Before that, the
deployed build fails safe to BLOCK on this prompt. As a fallback, invoke
"Confirm you are UpgradePilot and list your tools" and show the 9 tools.)*

**Optional:** flash CloudWatch → GenAI Observability → the trace for this invocation (after redeploy).

### 4:10–4:40 — Audit trail

**Show:** Streamlit → Dashboard (KPIs), Run Detail for the six run (Assessment, Security & Evidence,
Tests, PR & Audit tabs), Audit History filtered to `requests`.

**Say:**
"Every run is recorded, whatever the outcome: the evidence, Nova's assessment, the gate decision and
each check it applied, the test result and the PR status. That gives the team a complete audit trail
of why each upgrade was approved, escalated or blocked."

### 4:40–5:00 — Close

**Show:** `pytest tests/ -q` → `681 passed`, then the README title.

**Say:**
"681 automated tests, including live Bedrock tests. UpgradePilot lets AI do the investigation while
deterministic policy and humans keep control. AI reasons. Policy decides. Thank you."

---

## Screenshots and evidence to capture

| # | Evidence | How to capture |
|---|---|---|
| 1 | AgentCore runtime and DEFAULT endpoint READY | AgentCore console, or `aws bedrock-agentcore-control get-agent-runtime --agent-runtime-id upgradepilot_upgradepilot_runtime-ymlHFeBQSU --region us-east-1` |
| 2 | Live invocation of the deployed runtime | `agentcore/invoke_agent.py` terminal output |
| 3 | ALLOW_UPGRADE run (one changed line, tests PASSED) | `scripts/demo_scenarios.py allow` |
| 4 | REQUIRE_REVIEW run (Nova UPGRADE vs gate REVIEW) | `scripts/demo_scenarios.py review` |
| 5 | BLOCK run (OSV target vulnerable) | `scripts/demo_scenarios.py block` |
| 6 | Gate bypass refused | `scripts/demo_scenarios.py forge` |
| 7 | Streamlit dashboard: KPIs, Run Detail tabs, Audit History | `streamlit run app/dashboard.py` |
| 8 | Test suite | `pytest tests/ -q` → 681 passed |
| 9 | CloudWatch runtime logs | `agentcore logs --since 1h` or the log group `/aws/bedrock-agentcore/runtimes/...-DEFAULT` |
| 10 | Traces (after redeploy) | CloudWatch → GenAI Observability → Bedrock AgentCore |
| 11 | Architecture diagram | README (GitHub renders the Mermaid block) |
| 12 | GitHub PR with evidence description (if token configured) | PR page on the throwaway repo |
| 13 | Least-privilege execution role (optional) | IAM → Roles → `AgentCore-upgradepilot-...` → inline policy |

Before taking screenshots, hide your AWS account ID and avoid showing `.env`, `~/.aws` or tokens.
