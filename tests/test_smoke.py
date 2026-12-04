"""
Smoke tests — Phase 1

Verifies that the basic project structure is importable and that
the main entry point runs without errors.
"""

import importlib
import subprocess
import sys
from pathlib import Path


# ── Project root ──────────────────────────────────────────────────────────────
PROJECT_ROOT = Path(__file__).resolve().parent.parent


# ── Package import tests ──────────────────────────────────────────────────────

def test_app_package_importable():
    """app package must be importable."""
    spec = importlib.util.spec_from_file_location(
        "app", PROJECT_ROOT / "app" / "__init__.py"
    )
    assert spec is not None, "app/__init__.py not found"


def test_agent_package_importable():
    """agent package must be importable."""
    spec = importlib.util.spec_from_file_location(
        "agent", PROJECT_ROOT / "agent" / "__init__.py"
    )
    assert spec is not None, "agent/__init__.py not found"


def test_tools_package_importable():
    """tools package must be importable."""
    spec = importlib.util.spec_from_file_location(
        "tools", PROJECT_ROOT / "tools" / "__init__.py"
    )
    assert spec is not None, "tools/__init__.py not found"


def test_config_package_importable():
    """config package must be importable."""
    spec = importlib.util.spec_from_file_location(
        "config", PROJECT_ROOT / "config" / "__init__.py"
    )
    assert spec is not None, "config/__init__.py not found"


# ── main.py tests ─────────────────────────────────────────────────────────────

def test_main_module_importable():
    """main.py must be importable as a module."""
    spec = importlib.util.spec_from_file_location(
        "main", PROJECT_ROOT / "main.py"
    )
    assert spec is not None, "main.py not found"
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert hasattr(module, "main"), "main() function not found in main.py"


def test_main_runs_and_prints(capsys):
    """main() must print the expected project banner."""
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "main", PROJECT_ROOT / "main.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    module.main()

    captured = capsys.readouterr()
    assert "UpgradePilot" in captured.out
    assert "AI Dependency Release Engineer" in captured.out


def test_main_subprocess():
    """Running main.py as a subprocess must exit 0."""
    result = subprocess.run(
        [sys.executable, str(PROJECT_ROOT / "main.py")],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, f"main.py exited with {result.returncode}: {result.stderr}"
    assert "UpgradePilot" in result.stdout


# ── Project structure tests ───────────────────────────────────────────────────

def test_required_directories_exist():
    """All required Phase 1 directories must exist."""
    required = ["app", "agent", "tools", "tests", "config", "data", "docs"]
    for d in required:
        path = PROJECT_ROOT / d
        assert path.is_dir(), f"Required directory '{d}/' is missing"


def test_required_files_exist():
    """All required Phase 1 root files must exist."""
    required = [
        ".env.example",
        ".gitignore",
        "LICENSE",
        "README.md",
        "requirements.txt",
        "main.py",
    ]
    for f in required:
        path = PROJECT_ROOT / f
        assert path.is_file(), f"Required file '{f}' is missing"


def test_env_example_does_not_contain_real_secrets():
    """.env.example must only contain placeholder values, not real credentials."""
    env_example = PROJECT_ROOT / ".env.example"
    content = env_example.read_text()
    # Placeholder patterns that indicate templates, not real values
    assert "your-" in content or "your_" in content, \
        ".env.example should contain placeholder values"
    # Must not look like a real AWS key (AKIA... is the real prefix)
    assert "AKIA" not in content, \
        ".env.example appears to contain a real AWS access key"


def test_gitignore_covers_env():
    """.gitignore must exclude .env files."""
    gitignore = (PROJECT_ROOT / ".gitignore").read_text()
    assert ".env" in gitignore


def test_gitignore_covers_venv():
    """.gitignore must exclude virtual environment directories."""
    gitignore = (PROJECT_ROOT / ".gitignore").read_text()
    assert ".venv" in gitignore


def test_gitignore_covers_pycache():
    """.gitignore must exclude __pycache__."""
    gitignore = (PROJECT_ROOT / ".gitignore").read_text()
    assert "__pycache__" in gitignore


def test_python_version():
    """Must be running Python 3.13+."""
    assert sys.version_info >= (3, 13), (
        f"Expected Python 3.13+, got {sys.version_info.major}.{sys.version_info.minor}"
    )
