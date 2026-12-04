"""
Phase 13 - AgentCore deployment configuration tests.
No live AWS credentials or AgentCore Runtime required.
All tests validate the deployment configuration locally.
"""
from __future__ import annotations
import importlib
import json
import os
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

_ROOT = Path(__file__).resolve().parent.parent
_SRC  = _ROOT / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))


# ══════════════════════════════════════════════════════════════════════════════
# A. bedrock-agentcore SDK import
# ══════════════════════════════════════════════════════════════════════════════

class TestSDKImport:
    def test_bedrock_agentcore_importable(self):
        from bedrock_agentcore.runtime import BedrockAgentCoreApp  # noqa: F401

    def test_bedrock_agentcore_app_instantiable(self):
        from bedrock_agentcore.runtime import BedrockAgentCoreApp
        app = BedrockAgentCoreApp()
        assert app is not None


# ══════════════════════════════════════════════════════════════════════════════
# B. Runtime module structure
# ══════════════════════════════════════════════════════════════════════════════

class TestRuntimeModule:
    def test_runtime_file_exists(self):
        assert (_ROOT / "agentcore" / "runtime.py").is_file()

    def test_runtime_importable(self):
        # Import with BedrockModel mocked to avoid AWS calls at import time
        with patch("upgradepilot.agent.BedrockModel", return_value=MagicMock()):
            spec = importlib.util.spec_from_file_location(
                "agentcore.runtime",
                _ROOT / "agentcore" / "runtime.py",
            )
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            assert hasattr(module, "app")
            assert hasattr(module, "invoke")

    def test_runtime_has_agentcore_app(self):
        with patch("upgradepilot.agent.BedrockModel", return_value=MagicMock()):
            spec = importlib.util.spec_from_file_location(
                "agentcore.runtime2",
                _ROOT / "agentcore" / "runtime.py",
            )
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            from bedrock_agentcore.runtime import BedrockAgentCoreApp
            assert isinstance(module.app, BedrockAgentCoreApp)

    def test_invoke_function_is_callable(self):
        with patch("upgradepilot.agent.BedrockModel", return_value=MagicMock()):
            spec = importlib.util.spec_from_file_location(
                "agentcore.runtime3",
                _ROOT / "agentcore" / "runtime.py",
            )
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            # The raw function (before @app.entrypoint wraps it) may have been
            # replaced, but the module must expose invoke
            assert callable(module.invoke)


# ══════════════════════════════════════════════════════════════════════════════
# C. Runtime invoke handler logic
# ══════════════════════════════════════════════════════════════════════════════

class TestInvokeHandler:
    """
    Test the invoke() logic by calling it directly with a mocked agent.
    The handler accesses module-level `agent`, so we patch that.
    """

    def _load_runtime(self):
        with patch("upgradepilot.agent.BedrockModel", return_value=MagicMock()):
            spec = importlib.util.spec_from_file_location(
                f"agentcore.runtime_{id(self)}",
                _ROOT / "agentcore" / "runtime.py",
            )
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            return module

    def test_empty_prompt_returns_error_key(self):
        module = self._load_runtime()
        result = module.invoke({})
        assert "error" in result
        assert result["error"] == "empty_prompt"

    def test_empty_string_prompt_returns_error(self):
        module = self._load_runtime()
        result = module.invoke({"prompt": "   "})
        assert "error" in result

    def test_valid_prompt_invokes_agent(self):
        module = self._load_runtime()
        mock_agent_result = MagicMock()
        mock_agent_result.message = {"content": [{"text": "Hello from UpgradePilot!"}]}
        mock_agent_result.stop_reason = "end_turn"
        module.agent = MagicMock(return_value=mock_agent_result)

        result = module.invoke({"prompt": "Hello"})
        assert "result" in result
        assert "UpgradePilot" in result["result"]

    def test_valid_prompt_returns_stop_reason(self):
        module = self._load_runtime()
        mock_result = MagicMock()
        mock_result.message = {"content": [{"text": "response"}]}
        mock_result.stop_reason = "end_turn"
        module.agent = MagicMock(return_value=mock_result)

        result = module.invoke({"prompt": "test"})
        assert result.get("stop_reason") == "end_turn"

    def test_agent_exception_returns_error(self):
        module = self._load_runtime()
        module.agent = MagicMock(side_effect=Exception("Simulated Bedrock error"))
        result = module.invoke({"prompt": "test"})
        assert "error" in result
        assert "Exception" in result["error"] or "Simulated" in result["result"]

    def test_result_is_dict(self):
        module = self._load_runtime()
        mock_result = MagicMock()
        mock_result.message = {"content": [{"text": "ok"}]}
        mock_result.stop_reason = "end_turn"
        module.agent = MagicMock(return_value=mock_result)
        result = module.invoke({"prompt": "hi"})
        assert isinstance(result, dict)

    def test_returns_audit_records_written_during_invocation(self, tmp_path):
        module = self._load_runtime()
        from upgradepilot.audit import AuditEntry, AuditLog
        db = tmp_path / "audit.db"
        AuditLog(str(db)).record(AuditEntry(dependency="earlier-run"))
        module.config.audit_db_path = str(db)

        def run(prompt):
            AuditLog(str(db)).record(AuditEntry(dependency="six", safety_decision="ALLOW_UPGRADE"))
            res = MagicMock()
            res.message = {"content": [{"text": "done"}]}
            res.stop_reason = "end_turn"
            return res

        module.agent = MagicMock(side_effect=run)
        result = module.invoke({"prompt": "assess six"})
        assert [r["dependency"] for r in result["audit_records"]] == ["six"]


# ══════════════════════════════════════════════════════════════════════════════
# D. Deployment configuration files
# ══════════════════════════════════════════════════════════════════════════════

class TestDeploymentConfig:
    def test_dockerfile_exists(self):
        assert (_ROOT / "Dockerfile").is_file()

    def test_dockerfile_has_arm64_platform(self):
        content = (_ROOT / "Dockerfile").read_text()
        assert "linux/arm64" in content

    def test_dockerfile_exposes_8080(self):
        content = (_ROOT / "Dockerfile").read_text()
        assert "8080" in content

    def test_dockerfile_no_hardcoded_credentials(self):
        content = (_ROOT / "Dockerfile").read_text()
        # Must not contain actual AWS access key values (real keys start with AKIA)
        assert "AKIA" not in content
        # Must not set credential env vars as literal values — only via shell vars
        # (comments and documentation mentioning the var name are fine)
        import re
        # Match ENV VAR=literal_value (not ENV VAR="$env:VAR" or "# -e VAR=")
        hardcoded = re.search(r'\bENV\s+AWS_SECRET_ACCESS_KEY\s*=\s*\S', content)
        assert hardcoded is None, "Dockerfile must not hardcode AWS_SECRET_ACCESS_KEY"

    def test_agentcore_json_exists(self):
        assert (_ROOT / "agentcore" / "agentcore.json").is_file()

    def test_agentcore_json_parseable(self):
        content = (_ROOT / "agentcore" / "agentcore.json").read_text()
        data = json.loads(content)
        # The agentcore CLI manages this file using its project schema:
        #   { "name": "<project>", "runtimes": [ { "name": ..., "entrypoint": ... } ] }
        # (The legacy single-runtime schema with a top-level "agentRuntimeName"
        #  is preserved in agentcore.backup.json for reference.)
        assert data["name"] == "upgradepilot"
        assert isinstance(data.get("runtimes"), list) and data["runtimes"]
        runtime = data["runtimes"][0]
        # Entrypoint sits at the project root because the CLI excludes the
        # agentcore/ config directory from the CodeZip artifact.
        assert runtime["entrypoint"] == "agentcore_runtime.py"
        assert (_ROOT / runtime["entrypoint"]).is_file()

    def test_agentcore_json_no_hardcoded_arns(self):
        content = (_ROOT / "agentcore" / "agentcore.json").read_text()
        assert "arn:aws:iam::" not in content
        assert "123456789012" not in content

    def test_requirements_agentcore_exists(self):
        assert (_ROOT / "requirements-agentcore.txt").is_file()

    def test_requirements_agentcore_has_sdk(self):
        content = (_ROOT / "requirements-agentcore.txt").read_text()
        assert "bedrock-agentcore" in content

    def test_deploy_script_exists(self):
        assert (_ROOT / "agentcore" / "deploy.py").is_file()

    def test_invoke_script_exists(self):
        assert (_ROOT / "agentcore" / "invoke_agent.py").is_file()

    def test_deploy_script_no_hardcoded_credentials(self):
        content = (_ROOT / "agentcore" / "deploy.py").read_text()
        assert "AKIA" not in content
        assert "aws_secret_access_key" not in content.lower().replace("os.getenv", "")


# ══════════════════════════════════════════════════════════════════════════════
# E. Deploy script logic (mocked boto3)
# ══════════════════════════════════════════════════════════════════════════════

class TestDeployScript:
    def test_missing_env_vars_exit_1(self):
        """deploy() exits with sys.exit(1) if required env vars are missing."""
        # Clear required vars
        env_backup = {k: os.environ.pop(k, None)
                      for k in ("AWS_REGION", "AGENTCORE_ECR_URI", "AGENTCORE_ROLE_ARN")}
        try:
            spec = importlib.util.spec_from_file_location(
                "agentcore.deploy_test",
                _ROOT / "agentcore" / "deploy.py",
            )
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            with pytest.raises(SystemExit) as exc_info:
                module.deploy()
            assert exc_info.value.code == 1
        finally:
            for k, v in env_backup.items():
                if v is not None:
                    os.environ[k] = v

    def test_deploy_calls_create_agent_runtime(self, tmp_path, monkeypatch):
        """deploy() calls boto3 create_agent_runtime with correct params."""
        monkeypatch.setenv("AWS_REGION", "us-east-1")
        monkeypatch.setenv("AGENTCORE_ECR_URI", "123.dkr.ecr.us-east-1.amazonaws.com/up:latest")
        monkeypatch.setenv("AGENTCORE_ROLE_ARN", "arn:aws:iam::123:role/Role")

        # Patch open to avoid writing .runtime_arn in project dir
        mock_response = {
            "agentRuntimeArn": "arn:aws:bedrock-agentcore:us-east-1:123:runtime/upgradepilot-abc",
            "status": "CREATING",
        }
        mock_client = MagicMock()
        mock_client.create_agent_runtime.return_value = mock_response

        spec = importlib.util.spec_from_file_location(
            "agentcore.deploy_test2",
            _ROOT / "agentcore" / "deploy.py",
        )
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)

        with patch("boto3.client", return_value=mock_client), \
             patch("builtins.open", MagicMock()):
            result = module.deploy()

        mock_client.create_agent_runtime.assert_called_once()
        call_kwargs = mock_client.create_agent_runtime.call_args[1]
        assert call_kwargs["agentRuntimeName"] == "upgradepilot"
        assert "containerUri" in str(call_kwargs)
        assert result["agentRuntimeArn"].startswith("arn:aws:bedrock-agentcore")


# ══════════════════════════════════════════════════════════════════════════════
# F. Invoke script logic (mocked boto3)
# ══════════════════════════════════════════════════════════════════════════════

class TestInvokeScript:
    def test_missing_runtime_arn_exits(self, monkeypatch, tmp_path):
        env_backup = os.environ.pop("AGENTCORE_RUNTIME_ARN", None)
        # invoke_agent.py falls back to a relative agentcore/.runtime_arn file,
        # which exists after a real deployment. Run from an empty directory so
        # this test checks the "no ARN anywhere" path regardless of deploy state.
        monkeypatch.chdir(tmp_path)
        try:
            spec = importlib.util.spec_from_file_location(
                "agentcore.invoke_test",
                _ROOT / "agentcore" / "invoke_agent.py",
            )
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            with pytest.raises(SystemExit):
                module.invoke("hello")
        finally:
            if env_backup is not None:
                os.environ["AGENTCORE_RUNTIME_ARN"] = env_backup

    def test_invoke_calls_invoke_agent_runtime(self, monkeypatch, tmp_path):
        monkeypatch.setenv("AWS_REGION", "us-east-1")
        monkeypatch.setenv("AGENTCORE_RUNTIME_ARN",
                           "arn:aws:bedrock-agentcore:us-east-1:123:runtime/upgradepilot-abc")

        fake_body = MagicMock()
        fake_body.read.return_value = json.dumps(
            {"result": "I am UpgradePilot!"}
        ).encode()
        mock_client = MagicMock()
        mock_client.invoke_agent_runtime.return_value = {"response": fake_body}

        spec = importlib.util.spec_from_file_location(
            "agentcore.invoke_test2",
            _ROOT / "agentcore" / "invoke_agent.py",
        )
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)

        with patch("boto3.client", return_value=mock_client):
            result = module.invoke("Hello")

        mock_client.invoke_agent_runtime.assert_called_once()
        assert "result" in result

    def test_audit_records_saved_to_local_log(self, monkeypatch, tmp_path):
        monkeypatch.setenv("AWS_REGION", "us-east-1")
        monkeypatch.setenv("AGENTCORE_RUNTIME_ARN",
                           "arn:aws:bedrock-agentcore:us-east-1:123:runtime/upgradepilot-abc")
        db = tmp_path / "audit.db"
        monkeypatch.setenv("AUDIT_DB_PATH", str(db))
        record = {"id": 1, "timestamp": "2026-01-01T00:00:00+00:00", "dependency": "six",
                  "ecosystem": "python", "old_version": "1.16.0", "target_version": "1.17.0",
                  "risk_level": "LOW", "confidence": 1.0, "safety_decision": "ALLOW_UPGRADE",
                  "action_taken": "PENDING", "final_status": "PENDING", "notes": "auto"}
        fake_body = MagicMock()
        fake_body.read.return_value = json.dumps(
            {"result": "ok", "audit_records": [record]}).encode()
        mock_client = MagicMock()
        mock_client.invoke_agent_runtime.return_value = {"response": fake_body}

        spec = importlib.util.spec_from_file_location(
            "agentcore.invoke_test3", _ROOT / "agentcore" / "invoke_agent.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with patch("boto3.client", return_value=mock_client):
            module.invoke("Hello")

        from upgradepilot.audit import AuditLog
        rows = AuditLog(str(db)).recent()
        assert len(rows) == 1
        assert rows[0].dependency == "six" and rows[0].final_status == "PENDING"
        assert "AgentCore" in rows[0].notes


# ══════════════════════════════════════════════════════════════════════════════
# G. Environment / secret safety
# ══════════════════════════════════════════════════════════════════════════════

class TestSecretSafety:
    def test_runtime_py_no_hardcoded_credentials(self):
        content = (_ROOT / "agentcore" / "runtime.py").read_text()
        # Must not contain actual AWS access key values
        assert "AKIA" not in content
        # Must not assign credential values — docs/comments mentioning env var
        # names are fine; actual assignments are not
        import re
        # Look for patterns like:  aws_secret_access_key = "some_value"
        assignment = re.search(
            r'aws_secret_access_key\s*=\s*["\'][^"\']+["\']',
            content, re.IGNORECASE
        )
        assert assignment is None, "runtime.py must not hardcode AWS credentials"

    def test_env_example_has_agentcore_keys(self):
        content = (_ROOT / ".env.example").read_text()
        assert "AGENTCORE_ECR_URI" in content
        assert "AGENTCORE_ROLE_ARN" in content
        assert "AGENTCORE_RUNTIME_ARN" in content

    def test_env_example_only_has_placeholders(self):
        content = (_ROOT / ".env.example").read_text()
        assert "AKIA" not in content
        # Role ARN placeholders must use <account-id>, not real numbers
        import re
        real_account = re.compile(r'arn:aws:iam::\d{12}:role/')
        assert not real_account.search(content)

    def test_gitignore_covers_runtime_arn(self):
        content = (_ROOT / ".gitignore").read_text()
        assert ".runtime_arn" in content


# ══════════════════════════════════════════════════════════════════════════════
# H. Agent registration (Phase 13 version check)
# ══════════════════════════════════════════════════════════════════════════════

class TestAgentVersion:
    def test_version_is_0_13_0(self):
        import upgradepilot
        assert upgradepilot.__version__ == "0.13.0"

    def test_agent_still_has_all_nine_tools(self):
        with patch("upgradepilot.agent.BedrockModel", return_value=MagicMock()):
            from upgradepilot.agent import create_agent
            from upgradepilot.config import UpgradePilotConfig
            names = create_agent(UpgradePilotConfig()).tool_names
            for t in ("inspect_repository","fetch_changelog","check_security_advisories",
                      "run_risk_assessment","run_safety_gate","execute_upgrade",
                      "run_post_upgrade_validation","create_github_pr","log_upgrade_run"):
                assert t in names
