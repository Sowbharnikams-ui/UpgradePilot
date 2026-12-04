# UpgradePilot — Final Hackathon Submission Checklist

**Hackathon:** Agents for Humans (Amazon Web Services)
**Project:** UpgradePilot — AI Dependency Release Engineer
**Version:** 0.13.0
**Test status:** 681 passed (`pytest tests/ -q`, including live Bedrock tests); 678 offline

---

## Repository & Code

- [ ] Public GitHub repository created and URL added here: _[to be set]_
- [x] MIT License present (`LICENSE`)
- [x] No AWS credentials, API keys or tokens in source (pattern scan: placeholders only)
- [x] No `.env` file present; `.env.example` contains placeholders only (Bedrock key line commented out)
- [x] `.gitignore` covers `.env*`, `data/*.db`, `agentcore/.runtime_arn`, `agentcore/.cli/`, `agentcore/.cache/`, `agentcore/*.zip`, packager staging, `node_modules`
- [x] `.gitignore` keeps the CDK stack source (`agentcore/cdk/lib/`)
- [ ] Remove scratch file `messages.json` before publishing (no secrets; it is bundled into the deployment zip)

---

## Documentation

- [x] README: problem, solution, architecture (Mermaid), stack, verified status, setup, env vars, local run, tests, AgentCore deployment, security, known limitations, license
- [x] README describes the deployment actually used (`agentcore deploy`, CodeZip, CDK)
- [x] README makes no claims beyond what was verified (live PR and Node/Java marked unverified)
- [x] `docs/ARCHITECTURE.md`: system diagram, Safety Gate rules, model-isolation controls, deployment, verified data flow
- [ ] Demo video link added to README

---

## Product & Demo

- [x] 9-tool Strands agent working locally against live Nova 2 Lite, PyPI and OSV
- [x] ALLOW_UPGRADE verified live (six 1.16.0 → 1.17.0: upgrade, pytest PASSED, audit logged)
- [x] REQUIRE_REVIEW verified live (python-dateutil 2.8.2 → 2.9.0.post0: Nova said UPGRADE, gate required review)
- [x] BLOCK verified live (requests 2.25.1 → 2.31.0: target still vulnerable per OSV)
- [x] Gate bypass attempt refused live (forged ALLOW → `execute_upgrade` skipped, decision MISSING)
- [x] Streamlit dashboard renders all pages over real audit rows
- [x] `scripts/demo_scenarios.py` reproduces every scenario
- [ ] Live GitHub PR created on a throwaway repository (needs `GITHUB_TOKEN` + `DEMO_GITHUB_REPO`)
- [ ] **5-minute demo video recorded**
- [ ] Video uploaded and linked

---

## AWS / Bedrock / AgentCore

- [x] Account on the Paid plan (required for Bedrock inference and AgentCore quotas)
- [x] Nova 2 Lite inference verified (`us.amazon.nova-2-lite-v1:0`)
- [x] Deployed with `agentcore deploy` → stack `AgentCore-upgradepilot-upgradepilot-prod`
- [x] Runtime `upgradepilot_upgradepilot_runtime` and DEFAULT endpoint: READY
- [x] Live invocation via `agentcore/invoke_agent.py`
- [x] Runtime logs visible (`agentcore logs`, CloudWatch)
- [ ] Redeploy with the workflow guard + `aws-opentelemetry-distro`, then re-verify the assessment workflow on AgentCore
- [ ] Traces visible in CloudWatch GenAI Observability (expected after the redeploy above)

---

## Testing

- [x] `pytest tests/ --ignore=tests/test_bedrock_live.py -q` → 678 passed
- [x] `pytest tests/ -q` with AWS credentials → 681 passed
- [x] Tests no longer call the deployed runtime by accident (`test_missing_runtime_arn_exits` isolated)

---

## Submission Tasks

- [ ] Publish the GitHub repository
- [ ] Record and upload the 5-minute demo video
- [ ] Add the video link to README
- [ ] Complete the DevPost submission form and verify all fields
- [ ] Submit before the deadline
- [ ] After judging: decide whether to keep or remove the AgentCore runtime (it bills per use)
