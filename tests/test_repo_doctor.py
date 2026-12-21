"""Comprehensive unit and integration test suite for RepoDoctor."""

from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

# Ensure repository root is importable
REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import repo_doctor as rd


def _git(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env.setdefault("GIT_AUTHOR_NAME", "Alice Tester")
    env.setdefault("GIT_AUTHOR_EMAIL", "alice@example.test")
    env.setdefault("GIT_COMMITTER_NAME", "Alice Tester")
    env.setdefault("GIT_COMMITTER_EMAIL", "alice@example.test")
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )


def _run_cli(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = rd.main(argv)
    return rc, out.getvalue(), err.getvalue()


class TestUtilitiesAndMetrics(unittest.TestCase):
    """Test core helpers: entropy, masking, language detection, line classification."""

    def test_format_bytes(self) -> None:
        self.assertEqual(rd.format_bytes(512), "512 B")
        self.assertEqual(rd.format_bytes(2048), "2.0 KB")
        self.assertEqual(rd.format_bytes(5 * 1024 * 1024), "5.0 MB")

    def test_mask_secret_never_exposes_middle(self) -> None:
        raw = "ghp_" + "9xKmPqRsTuVwXyZ1234567890abcdefghij"
        masked = rd.mask_secret(raw)
        self.assertTrue(masked.startswith("ghp_"))
        self.assertTrue(masked.endswith("ghij"))
        self.assertIn("****", masked)
        self.assertNotIn("PqRsTuVw", masked)
        self.assertEqual(rd.mask_secret("short"), "*****")

    def test_shannon_entropy(self) -> None:
        self.assertEqual(rd.shannon_entropy(""), 0.0)
        self.assertLess(rd.shannon_entropy("aaaaaaaaaaaa"), 0.1)
        self.assertGreater(rd.shannon_entropy("aB3$kL9!pQ2@zX7#mN5%"), 4.0)

    def test_detect_language_and_classify_lines(self) -> None:
        py_spec = rd.detect_language("src/app.py")
        self.assertEqual(py_spec[0], "Python")
        py_lines = [
            '"""Module docstring',
            'spanning two lines."""',
            "",
            "# single line comment",
            "x = 42",
        ]
        code, comments, blanks = rd.classify_lines(py_lines, py_spec)
        self.assertEqual((code, comments, blanks), (1, 3, 1))

        js_spec = rd.detect_language("web/index.ts")
        self.assertEqual(js_spec[0], "TypeScript")
        js_lines = [
            "/* block",
            " * comment */",
            "// line comment",
            "const a = 1;",
            "",
        ]
        self.assertEqual(rd.classify_lines(js_lines, js_spec), (1, 3, 1))
        self.assertEqual(rd.detect_language("Dockerfile.prod")[0], "Dockerfile")


class TestSecretScanner(unittest.TestCase):
    """Test high-signal secret detection, masking, placeholders, and suppressions."""

    def test_detects_real_looking_secrets_and_masks_them(self) -> None:
        # Build synthetic tokens dynamically so this test file itself stays clean
        fake_aws = "AKIA" + "9K7M2P4Q8R6T3V5W"
        fake_gh = "ghp_" + "k9M2pQ7xR4tV8wZ1bN6cD3fG5hJ0lS2qW8yU"
        fake_priv = "-----BEGIN " + "RSA PRIVATE KEY-----"
        fake_db = "postgresql://admin:" + "S3cur3!P@ss99#2026" + "@db.internal:5432/prod"
        lines = [
            f'AWS_ID = "{fake_aws}"',
            f'GH_TOK = "{fake_gh}"',
            fake_priv,
            f'DATABASE_URL = "{fake_db}"',
        ]
        findings = rd.scan_text_for_secrets("config.py", lines, rd.Config(), set())
        rule_ids = {f.rule_id for f in findings}
        self.assertEqual(rule_ids, {"SEC001", "SEC002", "SEC003", "SEC008"})
        for f in findings:
            self.assertNotIn(fake_aws, f.message)
            self.assertNotIn(fake_gh, f.message)
            self.assertNotIn("S3cur3!P@ss99#2026", f.message)

    def test_ignores_placeholders_and_inline_directive(self) -> None:
        fake_aws = "AKIA" + "9K7M2P4Q8R6T3V5W"
        lines = [
            'api_key = "your_example_placeholder_key_123456"',
            'access_token = "${ACCESS_TOKEN}"',
            f'test_fixture = "{fake_aws}"  # repo-doctor: ignore',
        ]
        findings = rd.scan_text_for_secrets("sample.py", lines, rd.Config(), set())
        self.assertEqual(findings, [])

    def test_sensitive_filenames(self) -> None:
        self.assertIsNotNone(rd.scan_sensitive_filename(".env", set()))
        self.assertIsNotNone(rd.scan_sensitive_filename(".env.production", set()))
        self.assertIsNotNone(rd.scan_sensitive_filename("keys/id_rsa", set()))
        self.assertIsNotNone(rd.scan_sensitive_filename("certs/server.pem", set()))
        self.assertIsNone(rd.scan_sensitive_filename(".env.example", set()))
        self.assertIsNone(rd.scan_sensitive_filename(".env.template", set()))


class TestQualityAndPythonAST(unittest.TestCase):
    """Test Python AST static checks and cross-language quality rules."""

    def test_python_ast_detects_anti_patterns(self) -> None:
        source = (
            "import os, pickle, subprocess\n"
            "def bad(a, b, c, d, e, f, g, h, items=[]):\n"
            "    try:\n"
            "        x = eval(a)\n"
            "        pickle.loads(b)\n"
            "        subprocess.run('ls', shell=True)\n"
            "    except:\n"
            "        pass\n"
            "    return x\n"
        )
        findings = rd.analyze_python_ast("bad.py", source, source.splitlines(), rd.Config(), set())
        rules = {f.rule_id for f in findings}
        self.assertIn("PY003", rules)  # too many params
        self.assertIn("PY004", rules)  # mutable default
        self.assertIn("PY005", rules)  # bare except
        self.assertIn("SEC020", rules)  # eval / pickle / shell=True

    def test_python_cyclomatic_complexity(self) -> None:
        branches = "\n".join(f"    if x == {i}: return {i}" for i in range(18))
        source = f"def branchy(x):\n{branches}\n    return -1\n"
        findings = rd.analyze_python_ast("branchy.py", source, source.splitlines(), rd.Config(), set())
        self.assertTrue(any(f.rule_id == "PY002" for f in findings))

    def test_common_quality_conflicts_mixed_eol_and_debt(self) -> None:
        marker_start = "<" * 7 + " HEAD"
        marker_end = ">" * 7 + " feature"
        todo_comment = "# " + "TODO" + ": refactor parser"
        raw = f"{marker_start}\r\n{todo_comment}\n{marker_end}\n".encode("utf-8")
        lines = raw.decode("utf-8").splitlines()
        findings, debt = rd.scan_common_quality("merge.py", raw, lines, rd.Config(), set())
        rules = {f.rule_id for f in findings}
        self.assertIn("QUAL002", rules)  # mixed CRLF/LF
        self.assertIn("QUAL003", rules)  # merge conflict marker
        self.assertEqual(len(debt), 1)
        self.assertEqual(debt[0].tag, "TODO")


class TestIntegrationAndCLI(unittest.TestCase):
    """End-to-end tests on temporary Git repositories and CLI flags."""

    def _create_temp_repo(self, tmpdir: Path) -> Path:
        repo = tmpdir / "sample_repo"
        repo.mkdir()
        _git(repo, "init", "-b", "main")
        (repo / "README.md").write_text("# Sample Repo\n\nA complete README with details for testing RepoDoctor.\n", encoding="utf-8")
        (repo / "LICENSE").write_text("MIT License\n", encoding="utf-8")
        (repo / ".gitignore").write_text("__pycache__/\n*.pyc\n.env\n", encoding="utf-8")
        (repo / ".github" / "workflows").mkdir(parents=True)
        (repo / ".github" / "workflows" / "ci.yml").write_text("name: CI\non: push\n", encoding="utf-8")
        (repo / "app.py").write_text('"""Sample module."""\n\ndef add(a: int, b: int) -> int:\n    return a + b\n', encoding="utf-8")
        (repo / "tests").mkdir()
        (repo / "tests" / "test_app.py").write_text("def test_add():\n    assert 1 + 1 == 2\n", encoding="utf-8")
        _git(repo, "add", ".")
        _git(repo, "commit", "-m", "Initial commit")
        return repo

    def test_healthy_repo_full_audit_and_all_exports(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo = self._create_temp_repo(tmp)
            # Add duplicate file to exercise deduplication
            dup_content = "duplicate payload content\n" * 10
            (repo / "dup1.txt").write_text(dup_content, encoding="utf-8")
            (repo / "dup2.txt").write_text(dup_content, encoding="utf-8")
            _git(repo, "add", "dup1.txt", "dup2.txt")
            _git(repo, "commit", "-m", "Add duplicate files")

            json_out = tmp / "out" / "report.json"
            md_out = tmp / "out" / "report.md"
            html_out = tmp / "out" / "report.html"
            sarif_out = tmp / "out" / "report.sarif"

            rc, stdout, _ = _run_cli([
                str(repo),
                "--no-color",
                "--json", str(json_out),
                "--markdown", str(md_out),
                "--html", str(html_out),
                "--sarif", str(sarif_out),
                "--fail-on-secrets",
                "--min-score", "85",
            ])
            self.assertEqual(rc, 0)
            self.assertIn("RepoDoctor", stdout)

            parsed_json = json.loads(json_out.read_text(encoding="utf-8"))
            self.assertEqual(parsed_json["repo_name"], "sample_repo")
            self.assertGreaterEqual(parsed_json["scores"]["overall"], 90)
            self.assertEqual(len(parsed_json["duplicates"]), 1)
            self.assertEqual(parsed_json["git"]["total_commits"], 2)

            parsed_sarif = json.loads(sarif_out.read_text(encoding="utf-8"))
            self.assertEqual(parsed_sarif["version"], "2.1.0")
            self.assertEqual(parsed_sarif["runs"][0]["tool"]["driver"]["name"], "RepoDoctor")

            self.assertIn("# RepoDoctor Audit Report", md_out.read_text(encoding="utf-8"))
            html_text = html_out.read_text(encoding="utf-8")
            self.assertIn("<!DOCTYPE html>", html_text)
            self.assertIn("filterFindings()", html_text)

    def test_staged_mode_reads_index_blob_and_scores_clean_staged_100(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = self._create_temp_repo(Path(td))
            clean_file = repo / "clean.py"
            clean_file.write_text("def ok() -> int:\n    return 1\n", encoding="utf-8")
            _git(repo, "add", "clean.py")
            rc_clean, out_clean, _ = _run_cli([str(repo), "--staged", "--format", "json"])
            self.assertEqual(rc_clean, 0)
            self.assertEqual(json.loads(out_clean)["scores"]["overall"], 100)

            secret_file = repo / "leak.py"
            fake_tok = "ghp_" + "A9b8C7d6E5f4G3h2J1k0L9m8N7p6Q5r4S3t2"
            secret_file.write_text(f'TOKEN = "{fake_tok}"\n', encoding="utf-8")
            _git(repo, "add", "leak.py")
            # Clean working copy WITHOUT re-staging — staged index STILL holds the secret!
            secret_file.write_text('TOKEN = ""\n', encoding="utf-8")

            rc_leak, out_leak, _ = _run_cli([str(repo), "--staged", "--fail-on-secrets", "--format", "json"])
            self.assertEqual(rc_leak, 2)
            self.assertNotIn(fake_tok, out_leak)

    def test_diff_mode_and_exit_gates(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = self._create_temp_repo(Path(td))
            (repo / "new_bad.py").write_text("x = eval('1+1')\n", encoding="utf-8")
            _git(repo, "add", "new_bad.py")
            _git(repo, "commit", "-m", "Introduce unsafe eval")

            rc_sev, _, _ = _run_cli([str(repo), "--diff", "HEAD~1", "--fail-on-severity", "high", "--format", "json"])
            self.assertEqual(rc_sev, 3)

            rc_score, _, _ = _run_cli([str(repo), "--min-score", "100", "--format", "json"])
            self.assertEqual(rc_score, 4)

    def test_hook_install_uninstall_and_config_init(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = self._create_temp_repo(Path(td))
            self.assertEqual(_run_cli([str(repo), "--install-hook"])[0], 0)
            hook = repo / ".git" / "hooks" / "pre-commit"
            self.assertTrue(hook.is_file())
            self.assertIn(rd.HOOK_MARKER, hook.read_text(encoding="utf-8"))

            self.assertEqual(_run_cli([str(repo), "--uninstall-hook"])[0], 0)
            self.assertFalse(hook.exists())

            # Refuse to clobber non-RepoDoctor hook without --force
            hook.write_text("#!/bin/sh\necho custom\n", encoding="utf-8")
            self.assertEqual(_run_cli([str(repo), "--install-hook"])[0], 1)
            self.assertEqual(_run_cli([str(repo), "--install-hook", "--force"])[0], 0)

            # Test --init-config and --list-rules
            self.assertEqual(_run_cli([str(repo), "--init-config"])[0], 0)
            self.assertTrue((repo / ".repodoctor.json").is_file())
            rc_rules, rules_out, _ = _run_cli(["--list-rules"])
            self.assertEqual(rc_rules, 0)
            self.assertIn("SEC001", rules_out)

    def test_broken_symlink_and_non_git_directory(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            folder = Path(td) / "plain_dir"
            folder.mkdir()
            (folder / "hello.py").write_text("print('hi')\n", encoding="utf-8")
            (folder / "dead_link").symlink_to(folder / "nonexistent_target")
            report = rd.run_audit(folder, rd.Config())
            self.assertFalse(report.git.is_git_repo)
            self.assertTrue(any(f.rule_id == "HYG001" for f in report.findings))


if __name__ == "__main__":
    unittest.main()
