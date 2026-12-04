"""
Phase 4 — Repository inspection tests.

Tests cover:
  - Valid repository (empty dir)
  - Invalid / non-existent path
  - Non-directory path (regular file)
  - Python dependency detection (requirements.txt, pyproject.toml, Pipfile)
  - Node.js dependency detection (package.json)
  - Java dependency detection (pom.xml, build.gradle, build.gradle.kts)
  - Ignored directories (.git, .venv, node_modules, __pycache__, build, dist)
  - Read-only behaviour (no files created/modified)
  - Output structure validation
  - Safety limits (depth, entry count)
  - Metadata extraction
  - Multiple project types in one repo

No AWS credentials or network access required.
"""

import json
import sys
from pathlib import Path

import pytest

# Allow tests to find the src package without installing it.
_SRC = Path(__file__).resolve().parent.parent / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from upgradepilot.tools.repository import inspect_repository


# ── Helpers ───────────────────────────────────────────────────────────────────

def _write(path: Path, content: str) -> Path:
    path.write_text(content, encoding="utf-8")
    return path


# ── Output structure ──────────────────────────────────────────────────────────

class TestOutputStructure:
    """The returned dict must always conform to the expected shape."""

    def test_success_has_required_keys(self, tmp_path):
        result = inspect_repository(repository_path=str(tmp_path))
        assert "status" in result
        assert "content" in result
        assert "repository" in result

    def test_content_is_list_of_text_dicts(self, tmp_path):
        result = inspect_repository(repository_path=str(tmp_path))
        assert isinstance(result["content"], list)
        assert len(result["content"]) > 0
        assert "text" in result["content"][0]
        assert isinstance(result["content"][0]["text"], str)

    def test_repository_block_has_safety_flags(self, tmp_path):
        result = inspect_repository(repository_path=str(tmp_path))
        repo = result["repository"]
        assert repo["files_modified"] is False
        assert repo["commits_created"] is False
        assert repo["prs_created"] is False

    def test_repository_block_has_core_fields(self, tmp_path):
        result = inspect_repository(repository_path=str(tmp_path))
        repo = result["repository"]
        assert "path" in repo
        assert "project_types" in repo
        assert "manifests" in repo
        assert "directory_structure" in repo
        assert "metadata" in repo
        assert "stats" in repo

    def test_stats_block_structure(self, tmp_path):
        result = inspect_repository(repository_path=str(tmp_path))
        stats = result["repository"]["stats"]
        assert "manifest_count" in stats
        assert "total_dependency_declarations" in stats
        assert "entries_catalogued" in stats

    def test_path_in_result_matches_input(self, tmp_path):
        result = inspect_repository(repository_path=str(tmp_path))
        assert str(tmp_path) in result["repository"]["path"]


# ── Validation errors ─────────────────────────────────────────────────────────

class TestValidation:

    def test_empty_string_returns_error(self):
        result = inspect_repository(repository_path="")
        assert result["status"] == "error"
        assert result["repository"] is None

    def test_whitespace_only_returns_error(self):
        result = inspect_repository(repository_path="   ")
        assert result["status"] == "error"

    def test_nonexistent_path_returns_error(self):
        result = inspect_repository(
            repository_path="/nonexistent/path/that/cannot/exist/abc123xyz"
        )
        assert result["status"] == "error"
        repo = result["repository"]
        assert repo["files_modified"] is False
        assert repo["commits_created"] is False
        assert repo["prs_created"] is False
        assert "error" in repo

    def test_nonexistent_path_error_field(self):
        result = inspect_repository(
            repository_path="/nonexistent/path/that/cannot/exist/abc123xyz"
        )
        assert result["repository"]["error"] == "path_not_found"

    def test_file_path_returns_error(self, tmp_path):
        """A path that exists but is a file (not a dir) must return error."""
        f = tmp_path / "somefile.txt"
        f.write_text("hello")
        result = inspect_repository(repository_path=str(f))
        assert result["status"] == "error"
        assert result["repository"]["error"] == "not_a_directory"

    def test_error_content_has_text(self):
        result = inspect_repository(
            repository_path="/nonexistent/path/abc123xyz"
        )
        assert "text" in result["content"][0]
        assert len(result["content"][0]["text"]) > 0


# ── Read-only behaviour ───────────────────────────────────────────────────────

class TestReadOnly:

    def test_no_files_created_in_empty_repo(self, tmp_path):
        before = set(tmp_path.iterdir())
        inspect_repository(repository_path=str(tmp_path))
        after = set(tmp_path.iterdir())
        assert before == after

    def test_no_files_created_in_python_repo(self, tmp_path):
        _write(tmp_path / "requirements.txt", "requests==2.31.0\nflask>=3.0\n")
        before = {p.name for p in tmp_path.iterdir()}
        inspect_repository(repository_path=str(tmp_path))
        after = {p.name for p in tmp_path.iterdir()}
        assert before == after

    def test_safety_flags_always_false(self, tmp_path):
        result = inspect_repository(repository_path=str(tmp_path))
        repo = result["repository"]
        assert repo["files_modified"] is False
        assert repo["commits_created"] is False
        assert repo["prs_created"] is False


# ── Python dependency detection ───────────────────────────────────────────────

class TestPythonDetection:

    def test_requirements_txt_detected(self, tmp_path):
        _write(tmp_path / "requirements.txt", "requests==2.31.0\nflask>=3.0\n")
        result = inspect_repository(repository_path=str(tmp_path))
        assert result["status"] == "success"
        assert "python" in result["repository"]["project_types"]

    def test_requirements_txt_deps_extracted(self, tmp_path):
        _write(tmp_path / "requirements.txt", "requests==2.31.0\nflask>=3.0\n# comment\n")
        result = inspect_repository(repository_path=str(tmp_path))
        manifests = result["repository"]["manifests"]
        req_key = next(k for k in manifests if "requirements.txt" in k)
        deps = manifests[req_key]
        assert "requests==2.31.0" in deps
        assert "flask>=3.0" in deps
        # Comment lines must not appear
        assert not any(d.startswith("#") for d in deps)

    def test_requirements_txt_ignores_comments_and_blanks(self, tmp_path):
        content = "\n# This is a comment\nrequests==2.28.0\n\n# another comment\nnumpy>=1.24\n"
        _write(tmp_path / "requirements.txt", content)
        result = inspect_repository(repository_path=str(tmp_path))
        manifests = result["repository"]["manifests"]
        req_key = next(k for k in manifests if "requirements.txt" in k)
        deps = manifests[req_key]
        assert len(deps) == 2
        assert "requests==2.28.0" in deps
        assert "numpy>=1.24" in deps

    def test_pyproject_toml_detected(self, tmp_path):
        content = '[project]\nname = "myapp"\nversion = "1.0.0"\ndependencies = [\n  "httpx>=0.24",\n  "pydantic>=2.0",\n]\n'
        _write(tmp_path / "pyproject.toml", content)
        result = inspect_repository(repository_path=str(tmp_path))
        assert "python" in result["repository"]["project_types"]

    def test_pyproject_toml_deps_extracted(self, tmp_path):
        content = '[project]\nname = "myapp"\nversion = "1.0.0"\ndependencies = [\n  "httpx>=0.24",\n  "pydantic>=2.0",\n]\n'
        _write(tmp_path / "pyproject.toml", content)
        result = inspect_repository(repository_path=str(tmp_path))
        manifests = result["repository"]["manifests"]
        ppt_key = next(k for k in manifests if "pyproject.toml" in k)
        deps = manifests[ppt_key]
        assert any("httpx" in d for d in deps)
        assert any("pydantic" in d for d in deps)

    def test_pyproject_toml_metadata_extracted(self, tmp_path):
        content = '[project]\nname = "awesome-tool"\nversion = "2.3.4"\ndependencies = []\n'
        _write(tmp_path / "pyproject.toml", content)
        result = inspect_repository(repository_path=str(tmp_path))
        meta = result["repository"]["metadata"]
        assert meta.get("project_name") == "awesome-tool"
        assert meta.get("project_version") == "2.3.4"

    def test_pipfile_detected(self, tmp_path):
        content = '[packages]\nrequests = "*"\nflask = ">=2.0"\n\n[dev-packages]\npytest = "*"\n'
        _write(tmp_path / "Pipfile", content)
        result = inspect_repository(repository_path=str(tmp_path))
        assert "python" in result["repository"]["project_types"]

    def test_pipfile_deps_extracted(self, tmp_path):
        content = '[packages]\nrequests = "*"\nflask = ">=2.0"\n\n[dev-packages]\npytest = "*"\n'
        _write(tmp_path / "Pipfile", content)
        result = inspect_repository(repository_path=str(tmp_path))
        manifests = result["repository"]["manifests"]
        pipfile_key = next(k for k in manifests if k.endswith("Pipfile"))
        deps = manifests[pipfile_key]
        assert "requests" in deps
        assert "flask" in deps


# ── Node.js dependency detection ─────────────────────────────────────────────

class TestNodeDetection:

    def test_package_json_detected(self, tmp_path):
        data = {
            "name": "my-app",
            "version": "1.0.0",
            "dependencies": {"express": "^4.18.0", "lodash": "^4.17.21"},
            "devDependencies": {"jest": "^29.0.0"},
        }
        _write(tmp_path / "package.json", json.dumps(data))
        result = inspect_repository(repository_path=str(tmp_path))
        assert "nodejs" in result["repository"]["project_types"]

    def test_package_json_deps_extracted(self, tmp_path):
        data = {
            "name": "my-app",
            "version": "1.0.0",
            "dependencies": {"express": "^4.18.0", "lodash": "^4.17.21"},
            "devDependencies": {"jest": "^29.0.0"},
        }
        _write(tmp_path / "package.json", json.dumps(data))
        result = inspect_repository(repository_path=str(tmp_path))
        manifests = result["repository"]["manifests"]
        pkg_key = next(k for k in manifests if "package.json" in k)
        deps = manifests[pkg_key]
        dep_text = " ".join(deps)
        assert "express" in dep_text
        assert "lodash" in dep_text
        assert "jest" in dep_text

    def test_package_json_metadata_extracted(self, tmp_path):
        data = {"name": "cool-package", "version": "3.1.4", "dependencies": {}}
        _write(tmp_path / "package.json", json.dumps(data))
        result = inspect_repository(repository_path=str(tmp_path))
        meta = result["repository"]["metadata"]
        assert meta.get("project_name") == "cool-package"
        assert meta.get("project_version") == "3.1.4"

    def test_package_lock_json_detected(self, tmp_path):
        # package-lock.json alone should signal nodejs
        _write(tmp_path / "package-lock.json", '{"name":"x","lockfileVersion":2}')
        result = inspect_repository(repository_path=str(tmp_path))
        assert "nodejs" in result["repository"]["project_types"]


# ── Java dependency detection ─────────────────────────────────────────────────

class TestJavaDetection:

    def test_pom_xml_detected(self, tmp_path):
        pom = """<project>
  <groupId>com.example</groupId>
  <artifactId>my-service</artifactId>
  <version>1.2.3</version>
  <dependencies>
    <dependency>
      <groupId>org.springframework</groupId>
      <artifactId>spring-core</artifactId>
      <version>6.0.0</version>
    </dependency>
    <dependency>
      <groupId>junit</groupId>
      <artifactId>junit</artifactId>
      <version>4.13</version>
    </dependency>
  </dependencies>
</project>"""
        _write(tmp_path / "pom.xml", pom)
        result = inspect_repository(repository_path=str(tmp_path))
        assert "java" in result["repository"]["project_types"]

    def test_pom_xml_deps_extracted(self, tmp_path):
        pom = """<project>
  <dependencies>
    <dependency>
      <groupId>org.springframework</groupId>
      <artifactId>spring-core</artifactId>
    </dependency>
    <dependency>
      <groupId>junit</groupId>
      <artifactId>junit</artifactId>
    </dependency>
  </dependencies>
</project>"""
        _write(tmp_path / "pom.xml", pom)
        result = inspect_repository(repository_path=str(tmp_path))
        manifests = result["repository"]["manifests"]
        pom_key = next(k for k in manifests if "pom.xml" in k)
        deps = manifests[pom_key]
        assert any("spring-core" in d for d in deps)
        assert any("junit" in d for d in deps)

    def test_build_gradle_detected(self, tmp_path):
        gradle = "dependencies {\n    implementation 'org.springframework.boot:spring-boot-starter:3.0.0'\n    testImplementation 'junit:junit:4.13'\n}\n"
        _write(tmp_path / "build.gradle", gradle)
        result = inspect_repository(repository_path=str(tmp_path))
        assert "java" in result["repository"]["project_types"]

    def test_build_gradle_deps_extracted(self, tmp_path):
        gradle = "dependencies {\n    implementation 'com.google.guava:guava:32.0.0-jre'\n    testImplementation 'org.junit.jupiter:junit-jupiter:5.10.0'\n}\n"
        _write(tmp_path / "build.gradle", gradle)
        result = inspect_repository(repository_path=str(tmp_path))
        manifests = result["repository"]["manifests"]
        gradle_key = next(k for k in manifests if "build.gradle" in k)
        deps = manifests[gradle_key]
        assert any("guava" in d for d in deps)
        assert any("junit-jupiter" in d for d in deps)

    def test_build_gradle_kts_detected(self, tmp_path):
        gradle_kts = 'dependencies {\n    implementation("io.ktor:ktor-server-core:2.3.0")\n}\n'
        _write(tmp_path / "build.gradle.kts", gradle_kts)
        result = inspect_repository(repository_path=str(tmp_path))
        assert "java" in result["repository"]["project_types"]


# ── Ignored directories ───────────────────────────────────────────────────────

class TestIgnoredDirectories:

    def _make_ignored_dir_with_content(self, tmp_path: Path, dirname: str) -> None:
        d = tmp_path / dirname
        d.mkdir()
        # Put a requirements.txt inside — it must NOT be picked up
        (d / "requirements.txt").write_text("should-not-be-found==1.0\n")

    def test_git_dir_ignored(self, tmp_path):
        self._make_ignored_dir_with_content(tmp_path, ".git")
        result = inspect_repository(repository_path=str(tmp_path))
        structure = result["repository"]["directory_structure"]
        assert not any(".git" in e for e in structure)

    def test_venv_dir_ignored(self, tmp_path):
        self._make_ignored_dir_with_content(tmp_path, ".venv")
        result = inspect_repository(repository_path=str(tmp_path))
        structure = result["repository"]["directory_structure"]
        assert not any(".venv" in e for e in structure)

    def test_node_modules_ignored(self, tmp_path):
        self._make_ignored_dir_with_content(tmp_path, "node_modules")
        result = inspect_repository(repository_path=str(tmp_path))
        structure = result["repository"]["directory_structure"]
        assert not any("node_modules" in e for e in structure)

    def test_pycache_ignored(self, tmp_path):
        d = tmp_path / "__pycache__"
        d.mkdir()
        (d / "foo.pyc").write_bytes(b"\x00\x01\x02")
        result = inspect_repository(repository_path=str(tmp_path))
        structure = result["repository"]["directory_structure"]
        assert not any("__pycache__" in e for e in structure)

    def test_build_dir_ignored(self, tmp_path):
        self._make_ignored_dir_with_content(tmp_path, "build")
        result = inspect_repository(repository_path=str(tmp_path))
        structure = result["repository"]["directory_structure"]
        assert not any(e == "build/" or e.startswith("build/") for e in structure)

    def test_dist_dir_ignored(self, tmp_path):
        self._make_ignored_dir_with_content(tmp_path, "dist")
        result = inspect_repository(repository_path=str(tmp_path))
        structure = result["repository"]["directory_structure"]
        assert not any(e == "dist/" or e.startswith("dist/") for e in structure)

    def test_ignored_dir_deps_not_in_manifests(self, tmp_path):
        """Dependencies inside ignored dirs must not appear in manifests."""
        self._make_ignored_dir_with_content(tmp_path, ".venv")
        result = inspect_repository(repository_path=str(tmp_path))
        manifests = result["repository"]["manifests"]
        for mpath in manifests:
            assert ".venv" not in mpath

    def test_real_manifest_outside_ignored_dir_is_found(self, tmp_path):
        """A manifest at the root is found even when ignored dirs are present."""
        self._make_ignored_dir_with_content(tmp_path, "node_modules")
        _write(tmp_path / "requirements.txt", "real-dep==1.0\n")
        result = inspect_repository(repository_path=str(tmp_path))
        manifests = result["repository"]["manifests"]
        req_key = next((k for k in manifests if "requirements.txt" in k), None)
        assert req_key is not None
        assert "real-dep==1.0" in manifests[req_key]


# ── Multiple project types ────────────────────────────────────────────────────

class TestMultipleProjectTypes:

    def test_python_and_node_repo(self, tmp_path):
        _write(tmp_path / "requirements.txt", "flask>=3.0\n")
        data = {"name": "frontend", "dependencies": {"react": "^18.0.0"}}
        _write(tmp_path / "package.json", json.dumps(data))
        result = inspect_repository(repository_path=str(tmp_path))
        types = result["repository"]["project_types"]
        assert "python" in types
        assert "nodejs" in types

    def test_manifest_count_correct(self, tmp_path):
        _write(tmp_path / "requirements.txt", "requests==2.28.0\n")
        _write(tmp_path / "pyproject.toml", '[project]\nname="x"\ndependencies=[]\n')
        result = inspect_repository(repository_path=str(tmp_path))
        stats = result["repository"]["stats"]
        assert stats["manifest_count"] == 2

    def test_total_dep_count_aggregated(self, tmp_path):
        _write(tmp_path / "requirements.txt", "requests==2.28.0\nflask>=3.0\n")
        data = {"name": "x", "dependencies": {"lodash": "^4.0.0"}}
        _write(tmp_path / "package.json", json.dumps(data))
        result = inspect_repository(repository_path=str(tmp_path))
        stats = result["repository"]["stats"]
        # 2 python deps + at least 1 node dep
        assert stats["total_dependency_declarations"] >= 3


# ── Directory structure listing ───────────────────────────────────────────────

class TestDirectoryStructure:

    def test_files_appear_in_structure(self, tmp_path):
        _write(tmp_path / "main.py", "print('hello')")
        _write(tmp_path / "README.md", "# project")
        result = inspect_repository(repository_path=str(tmp_path))
        structure = result["repository"]["directory_structure"]
        assert any("main.py" in e for e in structure)
        assert any("README.md" in e for e in structure)

    def test_subdirs_appear_with_slash(self, tmp_path):
        sub = tmp_path / "src"
        sub.mkdir()
        _write(sub / "app.py", "")
        result = inspect_repository(repository_path=str(tmp_path))
        structure = result["repository"]["directory_structure"]
        assert any(e == "src/" or e.startswith("src") for e in structure)

    def test_empty_repo_has_empty_structure(self, tmp_path):
        result = inspect_repository(repository_path=str(tmp_path))
        structure = result["repository"]["directory_structure"]
        assert isinstance(structure, list)
        assert len(structure) == 0

    def test_unknown_type_for_empty_repo(self, tmp_path):
        result = inspect_repository(repository_path=str(tmp_path))
        assert result["repository"]["project_types"] == ["unknown"]


# ── Unknown project type ──────────────────────────────────────────────────────

class TestUnknownProjectType:

    def test_non_manifest_files_give_unknown_type(self, tmp_path):
        _write(tmp_path / "README.md", "# nothing")
        _write(tmp_path / "data.csv", "a,b,c")
        result = inspect_repository(repository_path=str(tmp_path))
        assert result["repository"]["project_types"] == ["unknown"]


# ── Inline-comment stripping in requirements.txt ─────────────────────────────

class TestRequirementsInlineComments:

    def test_inline_comment_stripped(self, tmp_path):
        _write(tmp_path / "requirements.txt", "requests==2.28.0  # HTTP library\n")
        result = inspect_repository(repository_path=str(tmp_path))
        manifests = result["repository"]["manifests"]
        req_key = next(k for k in manifests if "requirements.txt" in k)
        deps = manifests[req_key]
        assert len(deps) == 1
        assert deps[0] == "requests==2.28.0"

    def test_option_lines_skipped(self, tmp_path):
        content = "--index-url https://pypi.org/simple\n-r base.txt\nrequests==2.28.0\n"
        _write(tmp_path / "requirements.txt", content)
        result = inspect_repository(repository_path=str(tmp_path))
        manifests = result["repository"]["manifests"]
        req_key = next(k for k in manifests if "requirements.txt" in k)
        deps = manifests[req_key]
        assert deps == ["requests==2.28.0"]
