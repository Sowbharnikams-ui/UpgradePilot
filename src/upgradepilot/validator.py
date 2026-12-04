"""
Post-upgrade validation module â€” Phase 10.

Runs the project's own test suite (and optionally lint / type-check) after
a dependency upgrade, using a strict command allowlist.  Captures exit code,
stdout, stderr, duration, and a parsed test summary.

HARD CONSTRAINTS:
  - Only allowlisted commands may be executed.
  - No arbitrary commands from model output are ever run.
  - No files are modified.
  - Subprocess timeout enforced: _COMMAND_TIMEOUT_SECONDS.
  - Output bounded: _MAX_OUTPUT_CHARS per command.

Supported project types and their default validation suites:
  python  â†’ pytest (required), mypy / ruff (optional, if available)
  nodejs  â†’ npm test / yarn test / jest (first one found)
  java    â†’ mvn test / gradle test (first one found)
"""

from __future__ import annotations

import re
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# â”€â”€ Safety limits â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
_COMMAND_TIMEOUT_SECONDS: int = 300    # 5 min max per command
_MAX_OUTPUT_CHARS: int        = 8_192  # per-command output cap

# â”€â”€ Allowlisted commands by ecosystem â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
# Format: (executable, base_args).  Additional args (like --tb=short) are
# hard-coded here â€” never taken from external input.
_PYTHON_TEST_COMMANDS: list[tuple[str, list[str]]] = [
    ("pytest",  ["pytest", "--tb=short", "-q"]),
    ("python",  ["python", "-m", "pytest", "--tb=short", "-q"]),
]
_PYTHON_LINT_COMMANDS: list[tuple[str, list[str]]] = [
    ("ruff",    ["ruff", "check", "."]),
    ("flake8",  ["flake8", "."]),
]
_PYTHON_TYPE_COMMANDS: list[tuple[str, list[str]]] = [
    ("mypy",    ["mypy", "."]),
]
_NODE_TEST_COMMANDS: list[tuple[str, list[str]]] = [
    ("jest",    ["npx", "jest", "--ci"]),
    ("npm",     ["npm", "test", "--", "--ci"]),
    ("yarn",    ["yarn", "test"]),
]
_JAVA_TEST_COMMANDS: list[tuple[str, list[str]]] = [
    ("mvn",     ["mvn", "test", "-B"]),
    ("gradle",  ["./gradlew", "test"]),
]

_VALID_ECOSYSTEMS = frozenset({"python", "nodejs", "java"})


# â”€â”€ Data classes â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

@dataclass
class CommandResult:
    """Result of a single allowlisted command execution."""
    command:     str
    exit_code:   int
    stdout:      str
    stderr:      str
    duration_s:  float
    timed_out:   bool = False
    error:       str | None = None

    @property
    def passed(self) -> bool:
        return self.exit_code == 0 and not self.timed_out and self.error is None


@dataclass
class ValidationSummary:
    """Parsed test counts extracted from command output."""
    total:    int | None = None
    passed:   int | None = None
    failed:   int | None = None
    errors:   int | None = None
    skipped:  int | None = None
    raw_line: str = ""          # the line from which counts were parsed


@dataclass
class ValidationResult:
    """
    Structured result of the post-upgrade validation run.

    status values:
      PASSED       â€” all required commands exited 0
      FAILED       â€” at least one required command failed
      INCONCLUSIVE â€” could not run any validation command (e.g. tool not found)
    """
    status:            str              # PASSED | FAILED | INCONCLUSIVE
    ecosystem:         str
    repository_path:   str
    commands_run:      list[CommandResult]  = field(default_factory=list)
    test_summary:      ValidationSummary          = field(default_factory=ValidationSummary)
    lint_passed:       bool | None          = None   # None = not run
    type_check_passed: bool | None          = None   # None = not run
    failure_evidence:  list[str]            = field(default_factory=list)
    warnings:          list[str]            = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return self.status == "PASSED"

    def to_dict(self) -> dict[str, Any]:
        return {
            "status":            self.status,
            "ecosystem":         self.ecosystem,
            "repository_path":   self.repository_path,
            "commands_run": [
                {
                    "command":    c.command,
                    "exit_code":  c.exit_code,
                    "stdout":     c.stdout,
                    "stderr":     c.stderr,
                    "duration_s": round(c.duration_s, 2),
                    "timed_out":  c.timed_out,
                    "passed":     c.passed,
                    "error":      c.error,
                }
                for c in self.commands_run
            ],
            "test_summary": {
                "total":    self.test_summary.total,
                "passed":   self.test_summary.passed,
                "failed":   self.test_summary.failed,
                "errors":   self.test_summary.errors,
                "skipped":  self.test_summary.skipped,
                "raw_line": self.test_summary.raw_line,
            },
            "lint_passed":       self.lint_passed,
            "type_check_passed": self.type_check_passed,
            "failure_evidence":  self.failure_evidence,
            "warnings":          self.warnings,
        }


# â”€â”€ Subprocess runner â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

def _run_command(
    args: list[str],
    cwd: Path,
    timeout: int = _COMMAND_TIMEOUT_SECONDS,
) -> CommandResult:
    """Run an allowlisted command, capture output, enforce timeout."""
    cmd_str = " ".join(args)
    start = time.monotonic()
    try:
        proc = subprocess.run(
            args,
            cwd=str(cwd),
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False,
        )
        duration = time.monotonic() - start
        stdout = proc.stdout[:_MAX_OUTPUT_CHARS]
        stderr = proc.stderr[:_MAX_OUTPUT_CHARS]
        return CommandResult(
            command=cmd_str,
            exit_code=proc.returncode,
            stdout=stdout,
            stderr=stderr,
            duration_s=duration,
        )
    except subprocess.TimeoutExpired:
        duration = time.monotonic() - start
        return CommandResult(
            command=cmd_str,
            exit_code=-1,
            stdout="",
            stderr=f"Command timed out after {timeout}s.",
            duration_s=duration,
            timed_out=True,
        )
    except FileNotFoundError:
        return CommandResult(
            command=cmd_str,
            exit_code=-1,
            stdout="",
            stderr="",
            duration_s=0.0,
            error=f"Executable not found: {args[0]}",
        )
    except Exception as exc:  # noqa: BLE001
        return CommandResult(
            command=cmd_str,
            exit_code=-1,
            stdout="",
            stderr="",
            duration_s=time.monotonic() - start,
            error=f"{type(exc).__name__}: {exc}",
        )


def _pick_command(
    candidates: list[tuple[str, list[str]]],
) -> list[str] | None:
    """Return the first candidate whose executable is on PATH."""
    for exe, args in candidates:
        if shutil.which(exe) or shutil.which(args[0]):
            return args
    return None


# â”€â”€ Test-output parsers â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

def _parse_pytest_summary(output: str) -> ValidationSummary:
    """
    Extract counts from pytest's summary line.
    Examples:
      '5 passed in 0.12s'
      '3 failed, 10 passed, 2 warnings in 1.23s'
      '1 error in 0.05s'
      '== 12 passed, 1 skipped in 0.34s =='
    """
    combined = output[-2000:]   # look at tail only for efficiency
    for line in reversed(combined.splitlines()):
        m = re.search(
            r'(\d+)\s+passed|(\d+)\s+failed|(\d+)\s+error|(\d+)\s+skipped',
            line, re.IGNORECASE
        )
        if m:
            passed  = int(re.search(r'(\d+)\s+passed',  line, re.I).group(1)) \
                      if re.search(r'\d+\s+passed',  line, re.I) else 0
            failed  = int(re.search(r'(\d+)\s+failed',  line, re.I).group(1)) \
                      if re.search(r'\d+\s+failed',  line, re.I) else 0
            errors  = int(re.search(r'(\d+)\s+error',   line, re.I).group(1)) \
                      if re.search(r'\d+\s+error',   line, re.I) else 0
            skipped = int(re.search(r'(\d+)\s+skipped', line, re.I).group(1)) \
                      if re.search(r'\d+\s+skipped', line, re.I) else 0
            return ValidationSummary(
                total=passed + failed + errors + skipped,
                passed=passed, failed=failed,
                errors=errors, skipped=skipped,
                raw_line=line.strip(),
            )
    return ValidationSummary()


def _parse_jest_summary(output: str) -> ValidationSummary:
    """Parse Jest's 'Tests: N failed, M passed' line."""
    combined = output[-2000:]
    m = re.search(
        r'Tests:\s*(?:(\d+)\s+failed,\s*)?(?:(\d+)\s+passed)?',
        combined, re.IGNORECASE
    )
    if m:
        failed = int(m.group(1)) if m.group(1) else 0
        passed = int(m.group(2)) if m.group(2) else 0
        return ValidationSummary(
            total=failed + passed, passed=passed, failed=failed,
            raw_line=m.group(0),
        )
    return ValidationSummary()


def _parse_maven_summary(output: str) -> ValidationSummary:
    """Parse Maven Surefire 'Tests run: N, Failures: F, Errors: E, Skipped: S' line."""
    combined = output[-2000:]
    m = re.search(
        r'Tests run:\s*(\d+),\s*Failures:\s*(\d+),\s*Errors:\s*(\d+),\s*Skipped:\s*(\d+)',
        combined, re.IGNORECASE
    )
    if m:
        total   = int(m.group(1))
        failed  = int(m.group(2))
        errors  = int(m.group(3))
        skipped = int(m.group(4))
        passed  = total - failed - errors - skipped
        return ValidationSummary(
            total=total, passed=max(passed, 0),
            failed=failed, errors=errors, skipped=skipped,
            raw_line=m.group(0),
        )
    return ValidationSummary()


# â”€â”€ Failure evidence extractor â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

def _extract_failure_evidence(results: list[CommandResult]) -> list[str]:
    """
    Pull the most useful failure lines from command outputs.
    Returns at most 30 lines to keep evidence bounded.
    """
    evidence: list[str] = []
    for cr in results:
        if cr.passed:
            continue
        text = (cr.stdout + "\n" + cr.stderr)[-3000:]
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            lower = stripped.lower()
            if any(kw in lower for kw in (
                "error", "fail", "assert", "exception", "traceback",
                "import", "not found", "no module", "timeout",
            )):
                evidence.append(f"[{cr.command}] {stripped}")
                if len(evidence) >= 30:
                    return evidence
    return evidence


# â”€â”€ Main entry point â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

def run_validation(
    repository_path: str,
    ecosystem: str,
    run_lint: bool = True,
    run_type_check: bool = False,
    timeout_seconds: int = _COMMAND_TIMEOUT_SECONDS,
) -> ValidationResult:
    """
    Run post-upgrade validation against the project's test suite.

    Discovers and runs the first available test runner for the given ecosystem
    using a strict allowlist.  Optionally runs lint and type-checking.

    This function is read-only with respect to the repository:
    it executes test commands but never modifies files.

    Args:
        repository_path: Absolute path to the repository to validate.
        ecosystem:       'python' | 'nodejs' | 'java'.
        run_lint:        If True, run lint where available (Python only).
        run_type_check:  If True, run type-check where available (Python only).
        timeout_seconds: Per-command timeout (capped at _COMMAND_TIMEOUT_SECONDS).

    Returns:
        ValidationResult with status PASSED | FAILED | INCONCLUSIVE.
    """
    eco = (ecosystem or "").strip().lower()
    repo_str = (repository_path or "").strip()

    # â”€â”€ Validate inputs â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
    if eco not in _VALID_ECOSYSTEMS:
        return ValidationResult(
            status="INCONCLUSIVE", ecosystem=eco, repository_path=repo_str,
            warnings=[f"Unsupported ecosystem '{ecosystem}'."],
        )

    repo = Path(repo_str)
    if not repo.exists() or not repo.is_dir():
        return ValidationResult(
            status="INCONCLUSIVE", ecosystem=eco, repository_path=repo_str,
            warnings=[f"Repository path does not exist or is not a directory: {repo_str}"],
        )

    eff_timeout = min(max(timeout_seconds, 10), _COMMAND_TIMEOUT_SECONDS)
    commands_run: list[CommandResult] = []
    warnings:     list[str]           = []
    lint_passed:       bool | None    = None
    type_check_passed: bool | None    = None

    # â”€â”€ Select and run test command â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
    if eco == "python":
        test_candidates = _PYTHON_TEST_COMMANDS
    elif eco == "nodejs":
        test_candidates = _NODE_TEST_COMMANDS
    else:
        test_candidates = _JAVA_TEST_COMMANDS

    test_args = _pick_command(test_candidates)
    if test_args is None:
        return ValidationResult(
            status="INCONCLUSIVE", ecosystem=eco,
            repository_path=str(repo),
            warnings=["No supported test runner found in PATH."],
        )

    test_result = _run_command(test_args, repo, eff_timeout)
    commands_run.append(test_result)

    # Parse test summary
    combined_out = test_result.stdout + test_result.stderr
    if eco == "python":
        summary = _parse_pytest_summary(combined_out)
    elif eco == "nodejs":
        summary = _parse_jest_summary(combined_out)
    else:
        summary = _parse_maven_summary(combined_out)

    # â”€â”€ Optional: lint â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
    if run_lint and eco == "python":
        lint_args = _pick_command(_PYTHON_LINT_COMMANDS)
        if lint_args:
            lr = _run_command(lint_args, repo, min(60, eff_timeout))
            commands_run.append(lr)
            lint_passed = lr.passed
        else:
            warnings.append("No lint tool found in PATH; skipping lint.")

    # â”€â”€ Optional: type check â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
    if run_type_check and eco == "python":
        type_args = _pick_command(_PYTHON_TYPE_COMMANDS)
        if type_args:
            tr = _run_command(type_args, repo, min(120, eff_timeout))
            commands_run.append(tr)
            type_check_passed = tr.passed
        else:
            warnings.append("No type checker found in PATH; skipping type check.")

    # â”€â”€ Determine overall status â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
    if test_result.timed_out:
        status = "FAILED"
        warnings.append(f"Test command timed out after {eff_timeout}s.")
    elif test_result.error:
        status = "INCONCLUSIVE"
        warnings.append(f"Test command error: {test_result.error}")
    elif test_result.passed:
        status = "PASSED"
    else:
        status = "FAILED"

    failure_evidence = _extract_failure_evidence(commands_run) if status == "FAILED" else []

    return ValidationResult(
        status=status,
        ecosystem=eco,
        repository_path=str(repo),
        commands_run=commands_run,
        test_summary=summary,
        lint_passed=lint_passed,
        type_check_passed=type_check_passed,
        failure_evidence=failure_evidence,
        warnings=warnings,
    )

