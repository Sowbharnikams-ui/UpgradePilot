"""
Phase 2 & 3 structural tests.

These tests verify that all components can be imported and
initialised correctly. They do NOT require live AWS credentials or
any network access — the Bedrock model is mocked out.
"""

import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

# Allow tests to find the src package without installing it.
_SRC = Path(__file__).resolve().parent.parent / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))


# ── Import tests ──────────────────────────────────────────────────────────────

def test_strands_importable():
    """strands package must be importable."""
    import strands  # noqa: F401


def test_strands_agent_and_tool_importable():
    """Agent and tool must be importable from strands."""
    from strands import Agent, tool  # noqa: F401


def test_upgradepilot_package_importable():
    """upgradepilot top-level package must be importable."""
    import upgradepilot  # noqa: F401


def test_upgradepilot_version():
    """upgradepilot must expose a __version__ string."""
    import upgradepilot
    assert isinstance(upgradepilot.__version__, str)
    assert len(upgradepilot.__version__) > 0


def test_config_module_importable():
    """upgradepilot.config must be importable."""
    from upgradepilot.config import UpgradePilotConfig, load_config  # noqa: F401


def test_tools_package_importable():
    """upgradepilot.tools package must be importable."""
    from upgradepilot.tools import inspect_repository  # noqa: F401


def test_repository_tool_importable():
    """inspect_repository tool must be importable from its module."""
    from upgradepilot.tools.repository import inspect_repository  # noqa: F401


def test_agent_module_importable():
    """upgradepilot.agent must be importable."""
    from upgradepilot.agent import create_agent  # noqa: F401


# ── Config tests ──────────────────────────────────────────────────────────────

def test_config_defaults():
    """UpgradePilotConfig must have sensible defaults."""
    from upgradepilot.config import UpgradePilotConfig
    config = UpgradePilotConfig()
    assert config.aws_region == "us-east-1"
    # Phase 3: default must be Nova 2 Lite (us cross-region inference profile)
    assert config.bedrock_model_id == "us.amazon.nova-2-lite-v1:0"
    assert config.allow_auto_merge is False
    assert config.log_level == "INFO"


def test_load_config_returns_config_object():
    """load_config() must return an UpgradePilotConfig instance."""
    from upgradepilot.config import load_config, UpgradePilotConfig
    config = load_config()
    assert isinstance(config, UpgradePilotConfig)


def test_config_env_override(monkeypatch):
    """Environment variables must override config defaults."""
    monkeypatch.setenv("AWS_REGION", "eu-west-1")
    monkeypatch.setenv("BEDROCK_MODEL_ID", "us.amazon.nova-2-lite-v1:0")
    monkeypatch.setenv("ALLOW_AUTO_MERGE", "true")

    from upgradepilot.config import UpgradePilotConfig
    config = UpgradePilotConfig()
    assert config.aws_region == "eu-west-1"
    assert config.allow_auto_merge is True


# ── Repository tool tests ─────────────────────────────────────────────────────

def test_inspect_repository_tool_is_decorated():
    """inspect_repository must be a Strands tool (DecoratedFunctionTool)."""
    from strands.tools.decorator import DecoratedFunctionTool
    from upgradepilot.tools.repository import inspect_repository
    assert isinstance(inspect_repository, DecoratedFunctionTool)


def test_inspect_repository_has_tool_spec():
    """inspect_repository must expose a valid tool_spec."""
    from upgradepilot.tools.repository import inspect_repository
    spec = inspect_repository.tool_spec
    assert spec["name"] == "inspect_repository"
    assert "description" in spec
    assert "inputSchema" in spec


def test_inspect_repository_returns_success(tmp_path):
    """Calling inspect_repository on a real directory must return a success dict."""
    from upgradepilot.tools.repository import inspect_repository
    result = inspect_repository(repository_path=str(tmp_path))
    assert result["status"] == "success"
    assert isinstance(result["content"], list)
    assert len(result["content"]) > 0
    assert "text" in result["content"][0]


def test_inspect_repository_empty_path_returns_error():
    """inspect_repository must return an error dict for an empty path."""
    from upgradepilot.tools.repository import inspect_repository
    result = inspect_repository(repository_path="")
    assert result["status"] == "error"


def test_inspect_repository_does_not_modify_files(tmp_path):
    """inspect_repository must not create or modify any files."""
    from upgradepilot.tools.repository import inspect_repository
    before = list(tmp_path.iterdir())
    inspect_repository(repository_path=str(tmp_path))
    after = list(tmp_path.iterdir())
    assert before == after


def test_inspect_repository_result_flags():
    """Result dict must confirm no files were modified or commits created."""
    from upgradepilot.tools.repository import inspect_repository
    result = inspect_repository(repository_path="test/repo")
    repo = result["repository"]
    assert repo["files_modified"] is False
    assert repo["commits_created"] is False
    assert repo["prs_created"] is False


# ── Agent creation tests (mocked model) ──────────────────────────────────────

@patch("upgradepilot.agent.BedrockModel")
def test_create_agent_returns_agent(mock_bedrock):
    """create_agent() must return a Strands Agent when the model is mocked."""
    from strands import Agent
    from upgradepilot.agent import create_agent
    from upgradepilot.config import UpgradePilotConfig

    mock_bedrock.return_value = MagicMock()

    config = UpgradePilotConfig()
    agent = create_agent(config)

    assert isinstance(agent, Agent)


@patch("upgradepilot.agent.BedrockModel")
def test_agent_has_inspect_repository_tool(mock_bedrock):
    """The created agent must have inspect_repository in its tool list."""
    from upgradepilot.agent import create_agent
    from upgradepilot.config import UpgradePilotConfig

    mock_bedrock.return_value = MagicMock()

    config = UpgradePilotConfig()
    agent = create_agent(config)

    assert "inspect_repository" in agent.tool_names


@patch("upgradepilot.agent.BedrockModel")
def test_agent_name(mock_bedrock):
    """The created agent must be named 'UpgradePilot'."""
    from upgradepilot.agent import create_agent
    from upgradepilot.config import UpgradePilotConfig

    mock_bedrock.return_value = MagicMock()

    config = UpgradePilotConfig()
    agent = create_agent(config)

    assert agent.name == "UpgradePilot"


@patch("upgradepilot.agent.BedrockModel")
def test_agent_system_prompt_contains_key_constraints(mock_bedrock):
    """The agent system prompt must contain the key constraint keywords."""
    from upgradepilot.agent import create_agent
    from upgradepilot.config import UpgradePilotConfig

    mock_bedrock.return_value = MagicMock()

    config = UpgradePilotConfig()
    agent = create_agent(config)

    prompt = agent.system_prompt or ""
    assert "UpgradePilot" in prompt
    assert "NEVER" in prompt
    # Must explicitly forbid modifications, commits, and auto-approvals
    assert "Modify" in prompt or "modify" in prompt
    assert "commits" in prompt or "commit" in prompt
    assert "approve" in prompt or "Approve" in prompt


@patch("upgradepilot.agent.BedrockModel")
def test_bedrock_model_created_with_config_values(mock_bedrock):
    """BedrockModel must be initialised with the values from config."""
    from upgradepilot.agent import create_agent
    from upgradepilot.config import UpgradePilotConfig

    mock_bedrock.return_value = MagicMock()

    config = UpgradePilotConfig(
        aws_region="ap-southeast-1",
        bedrock_model_id="us.amazon.nova-2-lite-v1:0",
    )
    create_agent(config)

    mock_bedrock.assert_called_once_with(
        model_id="us.amazon.nova-2-lite-v1:0",
        region_name="ap-southeast-1",
    )
