#!/usr/bin/env python3
"""
RepoDoctor — Zero-Dependency Repository Health, Security & Intelligence Auditor.

A single-file, standard-library-only Python CLI that audits any local Git
repository or project directory for:
  - Secret & credential leaks (pattern + Shannon entropy + sensitive filenames)
  - Codebase metrics & language breakdown (SLOC / comments / blanks / duplicates)
  - Code quality, tech debt markers & Python AST static analysis (complexity,
    long functions, mutable defaults, dangerous calls)
  - Git engineering intelligence (weekly velocity sparkline, bus factor,
    churn x size hotspot risk matrix, stale branches, oversized Git blobs)
  - Project hygiene checklist (README, LICENSE, .gitignore, CI, tests, symlinks)
  - Multi-format reporting: Rich ANSI Terminal, Interactive HTML Dashboard,
    GitHub-Flavored Markdown, JSON, and SARIF 2.1.0 (GitHub Code Scanning)
  - Pre-commit hook integration (--staged, --install-hook) and CI quality gates

Requires Python 3.9+ with zero third-party packages.
"""

from __future__ import annotations

import argparse
import ast
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
import fnmatch
import hashlib
import html
import json
import math
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import time
from typing import Any, Callable, Iterable, Iterator, Optional, Sequence

__version__ = "1.0.0"

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
HOOK_MARKER = "# Managed by RepoDoctor"

DEFAULT_IGNORE_DIRS = frozenset({
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".tox",
    ".nox",
    "venv",
    ".venv",
    "env",
    "dist",
    "build",
    "target",
    ".next",
    ".nuxt",
    ".output",
    "vendor",
    "coverage",
    ".idea",
    ".vscode",
    ".gradle",
    "out",
})

BINARY_EXTENSIONS = frozenset({
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".tiff", ".psd",
    ".pdf", ".zip", ".tar", ".gz", ".bz2", ".xz", ".7z", ".rar", ".jar", ".war",
    ".whl", ".egg", ".pyc", ".pyo", ".so", ".dll", ".dylib", ".exe", ".bin",
    ".o", ".a", ".class", ".wasm", ".mp3", ".mp4", ".wav", ".avi", ".mov",
    ".mkv", ".flac", ".ogg", ".ttf", ".otf", ".woff", ".woff2", ".eot",
    ".sqlite", ".sqlite3", ".db", ".parquet", ".arrow", ".pickle", ".pkl",
    ".DS_Store",
})


# ---------------------------------------------------------------------------
# Configuration & Data Models
# ---------------------------------------------------------------------------

@dataclass
class Config:
    """Runtime configuration merged from defaults, .repodoctor.json, and CLI."""

    max_file_size_kb: int = 2048
    max_file_lines: int = 800
    max_function_lines: int = 80
    max_complexity: int = 15
    max_function_args: int = 7
    large_blob_mb: float = 5.0
    stale_branch_days: int = 90
    git_history_days: int = 180
    ignore_paths: list[str] = field(default_factory=list)
    disabled_rules: list[str] = field(default_factory=list)
    allowlist_patterns: list[str] = field(default_factory=list)


@dataclass
class Finding:
    """A single security, quality, or hygiene finding."""

    rule_id: str
    category: str  # "security" | "quality" | "hygiene" | "git"
    severity: str  # "critical" | "high" | "medium" | "low" | "info"
    title: str
    message: str
    file: str = ""
    line: int = 0
    snippet: str = ""
    recommendation: str = ""


@dataclass
class LanguageStat:
    """Line and file metrics for one programming/markup language."""

    language: str
    files: int = 0
    bytes: int = 0
    total_lines: int = 0
    code_lines: int = 0
    comment_lines: int = 0
    blank_lines: int = 0


@dataclass
class FileMetric:
    """Summary metrics for a single scanned file."""

    path: str
    language: str
    size_bytes: int
    total_lines: int = 0
    code_lines: int = 0
    comment_lines: int = 0
    blank_lines: int = 0
    is_binary: bool = False


@dataclass
class DuplicateGroup:
    """A set of files sharing identical content hash."""

    sha256: str
    size_bytes: int
    paths: list[str]

    @property
    def wasted_bytes(self) -> int:
        return self.size_bytes * (len(self.paths) - 1)


@dataclass
class TechDebtItem:
    """A TODO / FIXME / HACK / BUG marker found in source comments."""

    tag: str
    file: str
    line: int
    text: str


@dataclass
class Hotspot:
    """A file combining high recent commit churn with substantial code size."""

    path: str
    commits: int
    code_lines: int
    risk_score: float


@dataclass
class ContributorStat:
    """Contributor commit volume and share."""

    name: str
    commits: int
    share_pct: float


@dataclass
class LargeBlob:
    """An oversized Git object detected in repository history."""

    sha: str
    size_bytes: int
    path: str


@dataclass
class GitReport:
    """Git repository health, activity, bus factor, and hotspot analytics."""

    is_git_repo: bool = False
    branch: str = ""
    total_commits: int = 0
    commits_30d: int = 0
    commits_90d: int = 0
    weekly_commits: list[int] = field(default_factory=list)
    bus_factor: int = 0
    contributors: list[ContributorStat] = field(default_factory=list)
    hotspots: list[Hotspot] = field(default_factory=list)
    stale_branches: list[str] = field(default_factory=list)
    large_blobs: list[LargeBlob] = field(default_factory=list)
    staged_changes: int = 0
    unstaged_changes: int = 0
    untracked_files: int = 0


@dataclass
class HygieneItem:
    """One project hygiene checklist result."""

    key: str
    label: str
    passed: bool
    weight: int
    detail: str


@dataclass
class ScoreBreakdown:
    """Weighted health scores across five engineering dimensions."""

    overall: int
    grade: str
    security: int
    quality: int
    hygiene: int
    git_health: int
    maintainability: int


@dataclass
class AuditReport:
    """Complete structured output of a RepoDoctor audit run."""

    tool_version: str
    scanned_at: str
    duration_ms: int
    target_path: str
    repo_name: str
    scan_mode: str  # "full" | "staged" | "diff"
    total_files: int
    text_files: int
    binary_files: int
    total_bytes: int
    total_lines: int
    code_lines: int
    comment_lines: int
    blank_lines: int
    languages: list[LanguageStat]
    largest_files: list[FileMetric]
    duplicates: list[DuplicateGroup]
    tech_debt: list[TechDebtItem]
    findings: list[Finding]
    hygiene: list[HygieneItem]
    git: GitReport
    scores: ScoreBreakdown
    recommendations: list[dict[str, str]]


# ---------------------------------------------------------------------------
# Language Registry & Comment Syntax
# ---------------------------------------------------------------------------

# (language_name, single_line_prefixes, block_delimiters[(start, end)])
LangSpec = tuple[str, tuple[str, ...], tuple[tuple[str, str], ...]]

_C_STYLE: tuple[tuple[str, ...], tuple[tuple[str, str], ...]] = (("//",), (("/*", "*/"),))
_HASH_STYLE: tuple[tuple[str, ...], tuple[tuple[str, str], ...]] = (("#",), ())
_XML_STYLE: tuple[tuple[str, ...], tuple[tuple[str, str], ...]] = ((), (("<!--", "-->"),))
_SQL_STYLE: tuple[tuple[str, ...], tuple[tuple[str, str], ...]] = (("--",), (("/*", "*/"),))

EXTENSION_LANGS: dict[str, LangSpec] = {
    ".py": ("Python", ("#",), ()),
    ".pyi": ("Python", ("#",), ()),
    ".js": ("JavaScript", *_C_STYLE),
    ".mjs": ("JavaScript", *_C_STYLE),
    ".cjs": ("JavaScript", *_C_STYLE),
    ".jsx": ("JavaScript", *_C_STYLE),
    ".ts": ("TypeScript", *_C_STYLE),
    ".tsx": ("TypeScript", *_C_STYLE),
    ".mts": ("TypeScript", *_C_STYLE),
    ".go": ("Go", *_C_STYLE),
    ".rs": ("Rust", *_C_STYLE),
    ".java": ("Java", *_C_STYLE),
    ".kt": ("Kotlin", *_C_STYLE),
    ".kts": ("Kotlin", *_C_STYLE),
    ".scala": ("Scala", *_C_STYLE),
    ".c": ("C", *_C_STYLE),
    ".h": ("C/C++ Header", *_C_STYLE),
    ".cpp": ("C++", *_C_STYLE),
    ".cc": ("C++", *_C_STYLE),
    ".cxx": ("C++", *_C_STYLE),
    ".hpp": ("C++", *_C_STYLE),
    ".cs": ("C#", *_C_STYLE),
    ".swift": ("Swift", *_C_STYLE),
    ".dart": ("Dart", *_C_STYLE),
    ".php": ("PHP", ("//", "#"), (("/*", "*/"),)),
    ".rb": ("Ruby", ("#",), (("=begin", "=end"),)),
    ".sh": ("Shell", *_HASH_STYLE),
    ".bash": ("Shell", *_HASH_STYLE),
    ".zsh": ("Shell", *_HASH_STYLE),
    ".fish": ("Shell", *_HASH_STYLE),
    ".ps1": ("PowerShell", ("#",), (("<#", "#>"),)),
    ".lua": ("Lua", ("--",), (("--[[", "]]"),)),
    ".sql": ("SQL", *_SQL_STYLE),
    ".r": ("R", *_HASH_STYLE),
    ".R": ("R", *_HASH_STYLE),
    ".pl": ("Perl", *_HASH_STYLE),
    ".ex": ("Elixir", *_HASH_STYLE),
    ".exs": ("Elixir", *_HASH_STYLE),
    ".erl": ("Erlang", ("%",), ()),
    ".hs": ("Haskell", ("--",), (("{-", "-}"),)),
    ".html": ("HTML", *_XML_STYLE),
    ".htm": ("HTML", *_XML_STYLE),
    ".xml": ("XML", *_XML_STYLE),
    ".svg": ("SVG", *_XML_STYLE),
    ".vue": ("Vue", ("//",), (("<!--", "-->"), ("/*", "*/"))),
    ".svelte": ("Svelte", ("//",), (("<!--", "-->"), ("/*", "*/"))),
    ".css": ("CSS", (), (("/*", "*/"),)),
    ".scss": ("SCSS", *_C_STYLE),
    ".less": ("LESS", *_C_STYLE),
    ".json": ("JSON", (), ()),
    ".jsonc": ("JSON", *_C_STYLE),
    ".yaml": ("YAML", *_HASH_STYLE),
    ".yml": ("YAML", *_HASH_STYLE),
    ".toml": ("TOML", *_HASH_STYLE),
    ".ini": ("INI", ("#", ";"), ()),
    ".cfg": ("Config", ("#", ";"), ()),
    ".conf": ("Config", ("#", ";"), ()),
    ".md": ("Markdown", (), ()),
    ".mdx": ("Markdown", (), ()),
    ".rst": ("reStructuredText", (), ()),
    ".txt": ("Text", (), ()),
    ".tf": ("Terraform", ("#", "//"), (("/*", "*/"),)),
    ".proto": ("Protobuf", *_C_STYLE),
    ".graphql": ("GraphQL", *_HASH_STYLE),
    ".gql": ("GraphQL", *_HASH_STYLE),
    ".zig": ("Zig", ("//",), ()),
    ".nim": ("Nim", ("#",), (("#[", "]#"),)),
}

FILENAME_LANGS: dict[str, LangSpec] = {
    "Dockerfile": ("Dockerfile", *_HASH_STYLE),
    "Makefile": ("Makefile", *_HASH_STYLE),
    "GNUmakefile": ("Makefile", *_HASH_STYLE),
    "CMakeLists.txt": ("CMake", *_HASH_STYLE),
    "Jenkinsfile": ("Groovy", *_C_STYLE),
    "Justfile": ("Justfile", *_HASH_STYLE),
    ".gitignore": ("Gitignore", *_HASH_STYLE),
    ".dockerignore": ("Dockerignore", *_HASH_STYLE),
    ".editorconfig": ("EditorConfig", ("#", ";"), ()),
}


def detect_language(rel_path: str) -> LangSpec:
    """Return (language_name, line_comments, block_comments) for a path."""
    name = os.path.basename(rel_path)
    if name in FILENAME_LANGS:
        return FILENAME_LANGS[name]
    if name.startswith("Dockerfile."):
        return ("Dockerfile", *_HASH_STYLE)
    ext = os.path.splitext(name)[1]
    if ext in EXTENSION_LANGS:
        return EXTENSION_LANGS[ext]
    lower_ext = ext.lower()
    if lower_ext in EXTENSION_LANGS:
        return EXTENSION_LANGS[lower_ext]
    return ("Other", (), ())


# ---------------------------------------------------------------------------
# General Utilities
# ---------------------------------------------------------------------------

def format_bytes(num_bytes: int) -> str:
    """Human-readable file size formatter."""
    size = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024.0 or unit == "TB":
            return f"{int(size)} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024.0
    return f"{num_bytes} B"


def shannon_entropy(text: str) -> float:
    """Calculate Shannon entropy in bits per character."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def mask_secret(value: str) -> str:
    """Redact the middle portion of a potential secret for safe display."""
    cleaned = value.strip()
    if len(cleaned) <= 8:
        return "*" * len(cleaned)
    prefix = cleaned[:4]
    suffix = cleaned[-4:]
    return f"{prefix}{'*' * min(12, len(cleaned) - 8)}{suffix}"


def is_binary_bytes(sample: bytes, rel_path: str = "") -> bool:
    """Detect whether a file is binary via extension or null-byte heuristic."""
    ext = os.path.splitext(rel_path)[1].lower()
    if ext in BINARY_EXTENSIONS:
        return True
    if not sample:
        return False
    if b"\x00" in sample:
        return True
    # Check ratio of non-text control bytes
    text_chars = bytearray({7, 8, 9, 10, 12, 13, 27} | set(range(0x20, 0x100)))
    non_text = sample.translate(None, text_chars)
    return (len(non_text) / len(sample)) > 0.30


def run_cmd(
    args: Sequence[str],
    cwd: Path,
    timeout: float = 15.0,
    text: bool = True,
) -> subprocess.CompletedProcess[Any]:
    """Run a subprocess safely without shell expansion."""
    return subprocess.run(
        list(args),
        cwd=str(cwd),
        capture_output=True,
        text=text,
        timeout=timeout,
        check=False,
    )


def load_config(repo_root: Path, config_path: Optional[str]) -> Config:
    """Load optional .repodoctor.json configuration."""
    cfg = Config()
    path = Path(config_path) if config_path else repo_root / ".repodoctor.json"
    if not path.is_file():
        return cfg
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"Warning: failed to load config {path}: {exc}", file=sys.stderr)
        return cfg
    if not isinstance(data, dict):
        return cfg
    for field_name in (
        "max_file_size_kb",
        "max_file_lines",
        "max_function_lines",
        "max_complexity",
        "max_function_args",
        "large_blob_mb",
        "stale_branch_days",
        "git_history_days",
        "ignore_paths",
        "disabled_rules",
        "allowlist_patterns",
    ):
        if field_name in data:
            setattr(cfg, field_name, data[field_name])
    return cfg


def path_matches_any(rel_path: str, patterns: Sequence[str]) -> bool:
    """Check whether a relative POSIX path matches any glob pattern."""
    norm = rel_path.replace("\\", "/")
    parts = norm.split("/")
    for pat in patterns:
        clean = pat.strip().rstrip("/")
        if not clean:
            continue
        if fnmatch.fnmatch(norm, clean) or fnmatch.fnmatch(parts[-1], clean):
            return True
        if any(fnmatch.fnmatch(part, clean) for part in parts):
            return True
    return False


# ---------------------------------------------------------------------------
# File Discovery (.gitignore-aware + Git index / diff modes)
# ---------------------------------------------------------------------------

def is_git_repository(root: Path) -> bool:
    """Return True if root is inside a Git working tree."""
    if shutil.which("git") is None:
        return False
    try:
        proc = run_cmd(["git", "rev-parse", "--is-inside-work-tree"], root, timeout=5.0)
        return proc.returncode == 0 and proc.stdout.strip() == "true"
    except (OSError, subprocess.SubprocessError):
        return False


def _parse_gitignore_patterns(root: Path) -> list[str]:
    """Read top-level .gitignore patterns for pure-Python fallback walking."""
    gitignore = root / ".gitignore"
    if not gitignore.is_file():
        return []
    patterns: list[str] = []
    try:
        for raw in gitignore.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or line.startswith("!"):
                continue
            patterns.append(line.lstrip("/"))
    except OSError:
        return []
    return patterns


def _discover_via_walk(root: Path, extra_ignores: Sequence[str]) -> tuple[list[str], list[str]]:
    """Walk directory tree returning (rel_files, broken_symlinks)."""
    gitignore_pats = _parse_gitignore_patterns(root)
    all_ignores = list(gitignore_pats) + list(extra_ignores)
    files: list[str] = []
    broken_links: list[str] = []

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        rel_dir = os.path.relpath(dirpath, root)
        rel_dir = "" if rel_dir == "." else rel_dir.replace("\\", "/")

        kept_dirs: list[str] = []
        for d in sorted(dirnames):
            full_d = os.path.join(dirpath, d)
            rel_d = f"{rel_dir}/{d}" if rel_dir else d
            if os.path.islink(full_d) and not os.path.exists(full_d):
                broken_links.append(rel_d)
                continue
            if d in DEFAULT_IGNORE_DIRS or path_matches_any(rel_d, all_ignores):
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for f in sorted(filenames):
            rel_f = f"{rel_dir}/{f}" if rel_dir else f
            full_f = os.path.join(dirpath, f)
            if os.path.islink(full_f) and not os.path.exists(full_f):
                broken_links.append(rel_f)
                continue
            if path_matches_any(rel_f, all_ignores):
                continue
            files.append(rel_f)
    return files, broken_links


def _discover_via_git_ls(root: Path, extra_ignores: Sequence[str]) -> tuple[list[str], list[str]]:
    """List tracked + untracked non-ignored files using Git."""
    proc = run_cmd(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"],
        root,
        timeout=15.0,
        text=False,
    )
    if proc.returncode != 0:
        return _discover_via_walk(root, extra_ignores)

    files: list[str] = []
    broken_links: list[str] = []
    seen: set[str] = set()
    for raw in proc.stdout.split(b"\x00"):
        if not raw:
            continue
        rel = raw.decode("utf-8", errors="surrogateescape")
        if rel in seen:
            continue
        seen.add(rel)
        parts = rel.split("/")
        if any(p in DEFAULT_IGNORE_DIRS for p in parts[:-1]):
            continue
        if path_matches_any(rel, extra_ignores):
            continue
        full = root / rel
        if full.is_symlink() and not full.exists():
            broken_links.append(rel)
            continue
        if full.is_file():
            files.append(rel)
    return sorted(files), sorted(broken_links)


def _decode_nul_paths(stdout: bytes) -> list[str]:
    return [r.decode("utf-8", errors="surrogateescape") for r in stdout.split(b"\x00") if r]


def _discover_staged_files(root: Path, cfg: Config) -> Optional[list[str]]:
    proc = run_cmd(
        ["git", "diff", "--cached", "--name-only", "--diff-filter=ACM", "-z"],
        root, timeout=10.0, text=False,
    )
    if proc.returncode != 0:
        return None
    items = _decode_nul_paths(proc.stdout)
    return sorted(p for p in items if not path_matches_any(p, cfg.ignore_paths))


def _discover_diff_files(root: Path, cfg: Config, diff_ref: str) -> Optional[list[str]]:
    proc = run_cmd(
        ["git", "diff", "--name-only", "--diff-filter=ACM", "-z", f"{diff_ref}...HEAD"],
        root, timeout=10.0, text=False,
    )
    if proc.returncode != 0:
        proc = run_cmd(
            ["git", "diff", "--name-only", "--diff-filter=ACM", "-z", diff_ref],
            root, timeout=10.0, text=False,
        )
    if proc.returncode != 0:
        return None
    items = _decode_nul_paths(proc.stdout)
    return sorted(
        p for p in items
        if (root / p).is_file() and not path_matches_any(p, cfg.ignore_paths)
    )


def discover_files(
    root: Path,
    cfg: Config,
    is_git: bool,
    staged_only: bool = False,
    diff_ref: Optional[str] = None,
) -> tuple[list[str], list[str]]:
    """Return (relative_file_paths, broken_symlinks) based on scan mode."""
    if staged_only and is_git:
        staged = _discover_staged_files(root, cfg)
        if staged is not None:
            return staged, []

    if diff_ref and is_git:
        diffed = _discover_diff_files(root, cfg, diff_ref)
        if diffed is not None:
            return diffed, []

    if is_git:
        return _discover_via_git_ls(root, cfg.ignore_paths)
    return _discover_via_walk(root, cfg.ignore_paths)


def read_target_bytes(root: Path, rel_path: str, staged_only: bool, max_bytes: int) -> tuple[Optional[bytes], int]:
    """Read raw bytes from Git staging index or disk, respecting size cap."""
    if staged_only:
        proc = run_cmd(["git", "show", f":{rel_path}"], root, timeout=10.0, text=False)
        if proc.returncode != 0:
            return None, 0
        raw = proc.stdout
        return (raw if len(raw) <= max_bytes else None), len(raw)

    full = root / rel_path
    try:
        size = full.stat().st_size
    except OSError:
        return None, 0
    if size > max_bytes:
        return None, size
    try:
        return full.read_bytes(), size
    except OSError:
        return None, size


# ---------------------------------------------------------------------------
# Line Classifier (Code / Comments / Blanks)
# ---------------------------------------------------------------------------

def _starts_with_any(text: str, prefixes: tuple[str, ...]) -> bool:
    return any(text.startswith(p) for p in prefixes)


def _try_start_block(
    stripped: str,
    line_prefixes: tuple[str, ...],
    block_delims: tuple[tuple[str, str], ...],
) -> tuple[bool, bool, Optional[str]]:
    """Return (matched, is_code, next_active_end) when line starts a block comment."""
    for start_tok, end_tok in block_delims:
        if not stripped.startswith(start_tok):
            continue
        rest = stripped[len(start_tok):]
        if end_tok in rest:
            after = rest.split(end_tok, 1)[1].strip()
            is_code = bool(after) and not _starts_with_any(after, line_prefixes)
            return True, is_code, None
        return True, False, end_tok
    return False, False, None


def classify_lines(lines: Sequence[str], spec: LangSpec) -> tuple[int, int, int]:
    """Return (code_lines, comment_lines, blank_lines) for text lines."""
    lang_name, line_prefixes, block_delims = spec
    if lang_name == "Python":
        block_delims = (('"""', '"""'), ("'''", "'''"))

    code = comments = blanks = 0
    active_end: Optional[str] = None

    for raw in lines:
        stripped = raw.strip()
        if not stripped:
            blanks += 1
            continue

        if active_end is not None:
            if active_end in stripped:
                trailing = stripped.split(active_end, 1)[1].strip()
                active_end = None
                has_code = bool(trailing) and not _starts_with_any(trailing, line_prefixes)
                code += int(has_code)
                comments += int(not has_code)
            else:
                comments += 1
            continue

        if _starts_with_any(stripped, line_prefixes):
            comments += 1
            continue

        matched, is_code, active_end = _try_start_block(stripped, line_prefixes, block_delims)
        if matched:
            code += int(is_code)
            comments += int(not is_code)
        else:
            code += 1

    return code, comments, blanks


# ---------------------------------------------------------------------------
# Secret & Credential Scanner
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class SecretRule:
    """Regex + optional entropy rule for secret detection."""

    rule_id: str
    title: str
    severity: str
    pattern: re.Pattern[str]
    min_entropy: float = 0.0
    secret_group: int = 0


_PLACEHOLDER_WORDS = (
    "example", "sample", "dummy", "placeholder", "changeme", "change_me",
    "your_", "your-", "insert_", "replace_", "test_key", "fake_", "mock_",
    "redacted", "xxxxxx", "000000", "123456", "abcdef", "todo", "fixme",
)

SECRET_RULES: tuple[SecretRule, ...] = (
    SecretRule(
        "SEC001", "Private Key Material", "critical",
        re.compile(r"-----BEGIN\s+(?:RSA|DSA|EC|OPENSSH|PGP|ENCRYPTED)?\s*PRIVATE KEY-----"),
    ),
    SecretRule(
        "SEC002", "AWS Access Key ID", "critical",
        re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"),
        secret_group=1,
    ),
    SecretRule(
        "SEC003", "GitHub Token", "critical",
        re.compile(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,82})\b"),
        secret_group=1,
    ),
    SecretRule(
        "SEC004", "Google API Key", "high",
        re.compile(r"\b(AIza[0-9A-Za-z_-]{35})\b"),
        secret_group=1,
    ),
    SecretRule(
        "SEC005", "OpenAI / Anthropic API Key", "critical",
        re.compile(r"\b(sk-(?:proj-|ant-api\d+-)[A-Za-z0-9_-]{24,})\b"),
        secret_group=1,
    ),
    SecretRule(
        "SEC006", "Slack Token or Webhook", "high",
        re.compile(
            r"\b(xox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9]{20,}"
            r"|https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+)\b"
        ),
        secret_group=1,
    ),
    SecretRule(
        "SEC007", "Stripe Live Secret Key", "critical",
        re.compile(r"\b([sr]k_live_[0-9a-zA-Z]{24,})\b"),
        secret_group=1,
    ),
    SecretRule(
        "SEC008", "Database URL With Embedded Password", "high",
        re.compile(
            r"\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|amqp)"
            r"://[^:\s/@]+:([^@\s/]{6,})@[^/\s]+)"
        ),
        min_entropy=2.4,
        secret_group=2,
    ),
    SecretRule(
        "SEC009", "JSON Web Token (JWT)", "medium",
        re.compile(r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{15,})\b"),
        min_entropy=3.8,
        secret_group=1,
    ),
    SecretRule(
        "SEC010", "Hardcoded Secret Assignment", "high",
        re.compile(
            r"""(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|"""
            r"""client[_-]?secret|private[_-]?key|db[_-]?password|passwd|bearer[_-]?token)\b"""
            r"""\s*[:=]\s*["']([A-Za-z0-9/+_.=-]{16,})["']"""
        ),
        min_entropy=3.4,
        secret_group=1,
    ),
)

SENSITIVE_FILENAME_PATTERNS = (
    re.compile(r"^\.env(?:\.(?!example$|sample$|template$|dist$).+)?$", re.IGNORECASE),
    re.compile(r"^id_(?:rsa|dsa|ecdsa|ed25519)$"),
    re.compile(r"\.(?:pem|p12|pfx|key|jks|keystore)$", re.IGNORECASE),
    re.compile(r"^credentials\.json$", re.IGNORECASE),
)

IGNORE_DIRECTIVE_RE = re.compile(r"repo-doctor:\s*ignore", re.IGNORECASE)


def _looks_like_placeholder(value: str) -> bool:
    low = value.lower()
    if any(w in low for w in _PLACEHOLDER_WORDS):
        return True
    if len(set(low)) <= 4:
        return True
    # Environment variable interpolation like ${API_KEY} or $TOKEN
    if value.startswith(("$", "${", "{{", "<")) and value.endswith(("}", ">")):
        return True
    return False


def scan_sensitive_filename(rel_path: str, disabled: set[str]) -> Optional[Finding]:
    """Flag committed credential / secret files such as .env or private key files."""
    if "SEC011" in disabled:
        return None
    base = os.path.basename(rel_path)
    for pat in SENSITIVE_FILENAME_PATTERNS:
        if pat.search(base):
            return Finding(
                rule_id="SEC011",
                category="security",
                severity="high",
                title="Sensitive Credential File Tracked",
                message=f"Potentially sensitive file '{rel_path}' is present in the repository.",
                file=rel_path,
                line=0,
                recommendation="Add this file pattern to .gitignore and rotate any credentials it contains.",
            )
    return None


def scan_text_for_secrets(
    rel_path: str,
    lines: Sequence[str],
    cfg: Config,
    disabled: set[str],
) -> list[Finding]:
    """Scan lines of a file for hardcoded credentials and secret tokens."""
    findings: list[Finding] = []
    allow_res = [re.compile(p) for p in cfg.allowlist_patterns]

    for lineno, line in enumerate(lines, start=1):
        if len(line) > 4000 or IGNORE_DIRECTIVE_RE.search(line):
            continue
        if any(rx.search(line) for rx in allow_res):
            continue
        for rule in SECRET_RULES:
            if rule.rule_id in disabled:
                continue
            match = rule.pattern.search(line)
            if not match:
                continue
            token = match.group(rule.secret_group)
            if _looks_like_placeholder(token):
                continue
            if rule.min_entropy > 0.0 and shannon_entropy(token) < rule.min_entropy:
                continue
            findings.append(Finding(
                rule_id=rule.rule_id,
                category="security",
                severity=rule.severity,
                title=rule.title,
                message=f"Potential {rule.title.lower()} detected ({mask_secret(token)}).",
                file=rel_path,
                line=lineno,
                snippet=mask_secret(token),
                recommendation="Revoke/rotate this credential immediately and load it from environment variables or a secret manager.",
            ))
            break  # One finding per line avoids duplicate cascades
    return findings


# ---------------------------------------------------------------------------
# Code Quality, Tech Debt & Python AST Analysis
# ---------------------------------------------------------------------------

TECH_DEBT_RE = re.compile(
    r"(?:#|//|/\*|--|<!--)\s*\b(TODO|FIXME|HACK|XXX|BUG|OPTIMIZE)\b[:\s-]*(.*)$"
)
CONFLICT_START_RE = re.compile(r"^(?:<{7}\s+\S+|>{7}\s+\S+)")


def scan_common_quality(
    rel_path: str,
    raw_bytes: bytes,
    lines: Sequence[str],
    cfg: Config,
    disabled: set[str],
) -> tuple[list[Finding], list[TechDebtItem]]:
    """Run cross-language quality checks and extract tech-debt markers."""
    findings: list[Finding] = []
    debt: list[TechDebtItem] = []

    if "QUAL001" not in disabled and len(lines) > cfg.max_file_lines:
        sev = "high" if len(lines) > cfg.max_file_lines * 2 else "medium"
        findings.append(Finding(
            rule_id="QUAL001",
            category="quality",
            severity=sev,
            title="Oversized Source File",
            message=f"File has {len(lines)} lines (threshold: {cfg.max_file_lines}).",
            file=rel_path,
            line=1,
            recommendation="Split large modules into smaller, focused components with clear responsibilities.",
        ))

    if "QUAL002" not in disabled and b"\r\n" in raw_bytes:
        without_crlf = raw_bytes.replace(b"\r\n", b"")
        if b"\n" in without_crlf:
            findings.append(Finding(
                rule_id="QUAL002",
                category="quality",
                severity="low",
                title="Mixed Line Endings (CRLF & LF)",
                message="File mixes Windows (CRLF) and Unix (LF) line endings.",
                file=rel_path,
                line=1,
                recommendation="Normalize line endings via .gitattributes or .editorconfig.",
            ))

    for lineno, line in enumerate(lines, start=1):
        if IGNORE_DIRECTIVE_RE.search(line):
            continue
        if "QUAL003" not in disabled and CONFLICT_START_RE.match(line):
            findings.append(Finding(
                rule_id="QUAL003",
                category="quality",
                severity="critical",
                title="Unresolved Merge Conflict Marker",
                message="Git merge conflict marker found in file.",
                file=rel_path,
                line=lineno,
                snippet=line.strip()[:80],
                recommendation="Resolve the merge conflict completely before committing.",
            ))
        debt_match = TECH_DEBT_RE.search(line)
        if debt_match:
            tag = debt_match.group(1)
            desc = debt_match.group(2).strip()[:120]
            debt.append(TechDebtItem(tag=tag, file=rel_path, line=lineno, text=desc))

    return findings, debt


def _cyclomatic_complexity(node: ast.AST) -> int:
    """Compute McCabe cyclomatic complexity for a Python function AST node."""
    complexity = 1
    for child in ast.walk(node):
        if isinstance(child, (ast.If, ast.While, ast.For, ast.AsyncFor, ast.ExceptHandler, ast.With, ast.AsyncWith, ast.IfExp, ast.Assert)):
            complexity += 1
        elif isinstance(child, ast.BoolOp):
            complexity += max(0, len(child.values) - 1)
        elif isinstance(child, ast.comprehension):
            complexity += 1 + len(child.ifs)
        elif hasattr(ast, "MatchCase") and isinstance(child, ast.MatchCase):
            complexity += 1
    return complexity


def _count_function_params(args: ast.arguments) -> int:
    total = len(args.posonlyargs) + len(args.args) + len(args.kwonlyargs)
    if args.args and args.args[0].arg in ("self", "cls"):
        total -= 1
    return total


def _has_mutable_default(args: ast.arguments) -> bool:
    defaults = list(args.defaults) + [d for d in args.kw_defaults if d is not None]
    return any(isinstance(d, (ast.List, ast.Dict, ast.Set)) for d in defaults)


def _check_python_function(
    rel_path: str,
    node: ast.FunctionDef | ast.AsyncFunctionDef,
    cfg: Config,
    disabled: set[str],
    ignored_lines: set[int],
) -> list[Finding]:
    """Evaluate complexity, length, parameter count, and mutable defaults."""
    if node.lineno in ignored_lines:
        return []
    findings: list[Finding] = []

    end_line = getattr(node, "end_lineno", node.lineno) or node.lineno
    func_len = end_line - node.lineno + 1
    if "PY001" not in disabled and func_len > cfg.max_function_lines:
        findings.append(Finding(
            rule_id="PY001", category="quality", severity="medium",
            title="Overlong Python Function",
            message=f"Function '{node.name}' is {func_len} lines long (limit: {cfg.max_function_lines}).",
            file=rel_path, line=node.lineno,
            recommendation="Extract cohesive helper functions to improve readability and testability.",
        ))

    cc = _cyclomatic_complexity(node)
    if "PY002" not in disabled and cc > cfg.max_complexity:
        sev = "high" if cc > cfg.max_complexity + 10 else "medium"
        findings.append(Finding(
            rule_id="PY002", category="quality", severity=sev,
            title="High Cyclomatic Complexity",
            message=f"Function '{node.name}' has cyclomatic complexity {cc} (limit: {cfg.max_complexity}).",
            file=rel_path, line=node.lineno,
            recommendation="Simplify branching logic with early returns, lookup tables, or helper functions.",
        ))

    total_args = _count_function_params(node.args)
    if "PY003" not in disabled and total_args > cfg.max_function_args:
        findings.append(Finding(
            rule_id="PY003", category="quality", severity="low",
            title="Too Many Function Parameters",
            message=f"Function '{node.name}' accepts {total_args} parameters (limit: {cfg.max_function_args}).",
            file=rel_path, line=node.lineno,
            recommendation="Group related parameters into a dataclass or configuration object.",
        ))

    if "PY004" not in disabled and _has_mutable_default(node.args):
        findings.append(Finding(
            rule_id="PY004", category="quality", severity="medium",
            title="Mutable Default Argument",
            message=f"Function '{node.name}' uses a mutable default argument.",
            file=rel_path, line=node.lineno,
            recommendation="Use None as the default and initialize the container inside the function body.",
        ))
    return findings


def _resolve_call_name(func: ast.expr) -> str:
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        owner = func.value.id if isinstance(func.value, ast.Name) else ""
        return f"{owner}.{func.attr}" if owner else func.attr
    return ""


def _uses_shell_true(call_name: str, node: ast.Call) -> bool:
    if call_name == "os.system":
        return True
    if not call_name.startswith("subprocess."):
        return False
    return any(
        kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
        for kw in node.keywords
    )


def _check_python_call_security(
    rel_path: str,
    node: ast.Call,
    disabled: set[str],
    ignored_lines: set[int],
) -> Optional[Finding]:
    """Detect high-risk Python calls (eval, exec, shell=True, unsafe pickle)."""
    if node.lineno in ignored_lines or "SEC020" in disabled:
        return None
    call_name = _resolve_call_name(node.func)

    if call_name in ("eval", "exec"):
        return Finding(
            rule_id="SEC020", category="security", severity="high",
            title=f"Dangerous Dynamic Execution ({call_name})",
            message=f"Use of '{call_name}()' can enable arbitrary code execution if inputs are untrusted.",
            file=rel_path, line=node.lineno,
            recommendation="Replace with ast.literal_eval() or explicit parsing/dispatch logic.",
        )

    if call_name in ("pickle.loads", "pickle.load"):
        return Finding(
            rule_id="SEC020", category="security", severity="medium",
            title="Unsafe Deserialization (pickle)",
            message=f"'{call_name}()' can execute arbitrary code when loading untrusted data.",
            file=rel_path, line=node.lineno,
            recommendation="Prefer JSON or another safe serialization format for external data.",
        )

    if _uses_shell_true(call_name, node):
        return Finding(
            rule_id="SEC020", category="security", severity="high",
            title="Shell Injection Risk (shell=True)",
            message=f"'{call_name}' invokes a shell; untrusted arguments could lead to command injection.",
            file=rel_path, line=node.lineno,
            recommendation="Pass a list of arguments to subprocess.run(..., shell=False).",
        )
    return None


def analyze_python_ast(
    rel_path: str,
    source: str,
    lines: Sequence[str],
    cfg: Config,
    disabled: set[str],
) -> list[Finding]:
    """Run static AST analysis on a Python source file."""
    try:
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError as exc:
        if "PY000" in disabled:
            return []
        return [Finding(
            rule_id="PY000",
            category="quality",
            severity="high",
            title="Python Syntax Error",
            message=f"Failed to parse Python syntax: {exc.msg}",
            file=rel_path,
            line=exc.lineno or 1,
            recommendation="Fix the syntax error before committing.",
        )]

    ignored_lines = {
        idx for idx, line in enumerate(lines, start=1) if IGNORE_DIRECTIVE_RE.search(line)
    }
    findings: list[Finding] = []

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            findings.extend(_check_python_function(rel_path, node, cfg, disabled, ignored_lines))
        elif isinstance(node, ast.ExceptHandler):
            if "PY005" not in disabled and node.type is None and node.lineno not in ignored_lines:
                findings.append(Finding(
                    rule_id="PY005",
                    category="quality",
                    severity="low",
                    title="Bare 'except:' Clause",
                    message="Bare 'except:' catches SystemExit and KeyboardInterrupt as well as errors.",
                    file=rel_path,
                    line=node.lineno,
                    recommendation="Catch specific exception classes (or 'except Exception:').",
                ))
        elif isinstance(node, ast.Call):
            sec = _check_python_call_security(rel_path, node, disabled, ignored_lines)
            if sec is not None:
                findings.append(sec)

    return findings


# ---------------------------------------------------------------------------
# Duplicate File Detector
# ---------------------------------------------------------------------------

def _hash_file(path: Path) -> Optional[str]:
    h = hashlib.sha256()
    try:
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def find_duplicate_files(root: Path, file_metrics: Sequence[FileMetric]) -> list[DuplicateGroup]:
    """Identify identical non-empty files using size bucketing + streaming SHA-256."""
    by_size: dict[int, list[str]] = defaultdict(list)
    for fm in file_metrics:
        if fm.size_bytes > 0:
            by_size[fm.size_bytes].append(fm.path)

    groups: list[DuplicateGroup] = []
    for size, candidates in by_size.items():
        if len(candidates) < 2:
            continue
        by_hash: dict[str, list[str]] = defaultdict(list)
        for rel in candidates:
            digest = _hash_file(root / rel)
            if digest:
                by_hash[digest].append(rel)
        for digest, paths in by_hash.items():
            if len(paths) >= 2:
                groups.append(DuplicateGroup(sha256=digest[:12], size_bytes=size, paths=sorted(paths)))

    groups.sort(key=lambda g: g.wasted_bytes, reverse=True)
    return groups


# ---------------------------------------------------------------------------
# Git Repository Intelligence
# ---------------------------------------------------------------------------

def _parse_git_status(root: Path) -> tuple[int, int, int]:
    proc = run_cmd(["git", "status", "--porcelain"], root, timeout=5.0)
    if proc.returncode != 0:
        return 0, 0, 0
    staged = unstaged = untracked = 0
    for line in proc.stdout.splitlines():
        if len(line) < 2:
            continue
        if line[:2] == "??":
            untracked += 1
        else:
            if line[0] != " ":
                staged += 1
            if line[1] != " ":
                unstaged += 1
    return staged, unstaged, untracked


def _parse_commit_entry(line: str) -> Optional[tuple[datetime, str]]:
    if "|" not in line:
        return None
    ts_str, author = line.split("|", 1)
    try:
        dt = datetime.fromtimestamp(int(ts_str), tz=timezone.utc)
    except (ValueError, OSError):
        return None
    return dt, (author.strip() or "Unknown")


def _compute_bus_factor(authors: Counter[str]) -> int:
    total = sum(authors.values())
    if total == 0:
        return 0
    cumulative = 0
    bf = 0
    for _, count in authors.most_common():
        cumulative += count
        bf += 1
        if cumulative >= total * 0.5:
            break
    return bf


def _analyze_git_commits(root: Path, report: GitReport) -> None:
    """Populate total commits, recent commit velocity, weekly sparkline & contributors."""
    cnt = run_cmd(["git", "rev-list", "--count", "HEAD"], root, timeout=10.0)
    if cnt.returncode != 0:
        return
    try:
        report.total_commits = int(cnt.stdout.strip())
    except ValueError:
        return
    if report.total_commits == 0:
        return

    log_proc = run_cmd(["git", "log", "-n", "2000", "--format=%at|%aN"], root, timeout=15.0)
    if log_proc.returncode != 0:
        return

    now = datetime.now(timezone.utc)
    cutoff_30 = now - timedelta(days=30)
    cutoff_90 = now - timedelta(days=90)
    weeks = [0] * 16
    authors: Counter[str] = Counter()

    for line in log_proc.stdout.splitlines():
        entry = _parse_commit_entry(line)
        if entry is None:
            continue
        dt, author = entry
        authors[author] += 1
        report.commits_30d += int(dt >= cutoff_30)
        report.commits_90d += int(dt >= cutoff_90)
        weeks_ago = int((now - dt).days // 7)
        if 0 <= weeks_ago < 16:
            weeks[15 - weeks_ago] += 1

    report.weekly_commits = weeks
    total_sampled = sum(authors.values())
    if total_sampled > 0:
        report.contributors = [
            ContributorStat(name=name, commits=c, share_pct=round(c * 100.0 / total_sampled, 1))
            for name, c in authors.most_common(10)
        ]
        report.bus_factor = _compute_bus_factor(authors)


def _analyze_git_hotspots(
    root: Path,
    cfg: Config,
    code_lines_map: dict[str, int],
) -> list[Hotspot]:
    """Rank files by churn (recent commit touches) x log-scaled SLOC."""
    proc = run_cmd(
        ["git", "log", f"--since={cfg.git_history_days}.days", "--name-only", "--pretty=format:"],
        root,
        timeout=15.0,
    )
    if proc.returncode != 0:
        return []
    churn: Counter[str] = Counter()
    for line in proc.stdout.splitlines():
        p = line.strip()
        if p and p in code_lines_map and code_lines_map[p] > 0:
            churn[p] += 1

    hotspots: list[Hotspot] = []
    for path, commits in churn.items():
        sloc = code_lines_map[path]
        risk = round(commits * math.log2(sloc + 1), 1)
        hotspots.append(Hotspot(path=path, commits=commits, code_lines=sloc, risk_score=risk))

    hotspots.sort(key=lambda h: h.risk_score, reverse=True)
    return hotspots[:10]


def _find_stale_branches(root: Path, stale_days: int) -> list[str]:
    proc = run_cmd(
        [
            "git", "for-each-ref",
            "--format=%(refname:short)|%(committerdate:unix)",
            "refs/heads",
        ],
        root,
        timeout=10.0,
    )
    if proc.returncode != 0:
        return []
    cutoff = time.time() - stale_days * 86400
    stale: list[str] = []
    protected = {"main", "master", "develop", "dev"}
    for line in proc.stdout.splitlines():
        if "|" not in line:
            continue
        branch, ts_str = line.rsplit("|", 1)
        if branch in protected:
            continue
        try:
            if float(ts_str) < cutoff:
                stale.append(branch)
        except ValueError:
            continue
    return sorted(stale)


def _find_large_git_blobs(root: Path, threshold_mb: float) -> list[LargeBlob]:
    """Scan Git object database for blobs exceeding threshold_mb."""
    rev = run_cmd(["git", "rev-list", "--objects", "--all", "-n", "1000"], root, timeout=15.0)
    if rev.returncode != 0 or not rev.stdout.strip():
        return []

    obj_paths: dict[str, str] = {}
    shas: list[str] = []
    for line in rev.stdout.splitlines():
        parts = line.split(" ", 1)
        sha = parts[0]
        if len(parts) == 2 and sha not in obj_paths:
            obj_paths[sha] = parts[1]
            shas.append(sha)

    if not shas:
        return []

    try:
        cat = subprocess.run(
            ["git", "cat-file", "--batch-check=%(objectname) %(objecttype) %(objectsize)"],
            input="\n".join(shas) + "\n",
            cwd=str(root),
            capture_output=True,
            text=True,
            timeout=15.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    if cat.returncode != 0:
        return []

    threshold_bytes = int(threshold_mb * 1024 * 1024)
    blobs: list[LargeBlob] = []
    for line in cat.stdout.splitlines():
        parts = line.split(" ")
        if len(parts) != 3 or parts[1] != "blob":
            continue
        size = int(parts[2])
        if size >= threshold_bytes:
            sha = parts[0]
            blobs.append(LargeBlob(sha=sha[:10], size_bytes=size, path=obj_paths.get(sha, "")))

    blobs.sort(key=lambda b: b.size_bytes, reverse=True)
    return blobs[:10]


def analyze_git(
    root: Path,
    cfg: Config,
    is_git: bool,
    code_lines_map: dict[str, int],
) -> tuple[GitReport, list[Finding]]:
    """Run Git analytics and produce related findings."""
    report = GitReport(is_git_repo=is_git)
    findings: list[Finding] = []
    if not is_git:
        return report, findings

    br = run_cmd(["git", "rev-parse", "--abbrev-ref", "HEAD"], root, timeout=5.0)
    if br.returncode == 0:
        report.branch = br.stdout.strip()

    report.staged_changes, report.unstaged_changes, report.untracked_files = _parse_git_status(root)
    _analyze_git_commits(root, report)
    if report.total_commits > 0:
        report.hotspots = _analyze_git_hotspots(root, cfg, code_lines_map)
        report.stale_branches = _find_stale_branches(root, cfg.stale_branch_days)
        report.large_blobs = _find_large_git_blobs(root, cfg.large_blob_mb)

    disabled = set(cfg.disabled_rules)
    if "GIT001" not in disabled:
        for blob in report.large_blobs:
            findings.append(Finding(
                rule_id="GIT001",
                category="git",
                severity="medium",
                title="Oversized Blob in Git History",
                message=f"Git object {blob.sha} ({blob.path}) is {format_bytes(blob.size_bytes)}.",
                file=blob.path,
                recommendation="Use Git LFS for large assets or rewrite history with git-filter-repo.",
            ))

    if "GIT002" not in disabled and report.total_commits >= 20 and report.bus_factor == 1 and len(report.contributors) >= 2:
        top = report.contributors[0]
        findings.append(Finding(
            rule_id="GIT002",
            category="git",
            severity="low",
            title="Single-Author Bus Factor",
            message=f"Top contributor '{top.name}' accounts for {top.share_pct}% of sampled commits.",
            recommendation="Encourage cross-reviews and shared ownership across core modules.",
        ))

    return report, findings


# ---------------------------------------------------------------------------
# Project Hygiene Checklist
# ---------------------------------------------------------------------------

def _has_any_file(root: Path, candidates: Sequence[str]) -> Optional[str]:
    for rel in candidates:
        if (root / rel).exists():
            return rel
    return None


def _has_tests(files: Sequence[str]) -> bool:
    for rel in files:
        lower = rel.lower()
        parts = lower.split("/")
        base = parts[-1]
        if any(p in ("test", "tests", "__tests__", "spec", "specs") for p in parts[:-1]):
            return True
        if base.startswith("test_") or ".test." in base or ".spec." in base or base.endswith("_test.go") or base.endswith("_test.py"):
            return True
    return False


def _check_ci_config(root: Path) -> Optional[str]:
    gh_wf = root / ".github" / "workflows"
    if gh_wf.is_dir() and any(gh_wf.glob("*.y*ml")):
        return ".github/workflows/"
    return _has_any_file(root, [
        ".gitlab-ci.yml", ".circleci/config.yml", "Jenkinsfile",
        "azure-pipelines.yml", ".travis.yml", "bitbucket-pipelines.yml",
    ])


def evaluate_hygiene(
    root: Path,
    files: Sequence[str],
    broken_symlinks: Sequence[str],
    disabled: set[str],
) -> tuple[list[HygieneItem], list[Finding]]:
    """Assess foundational repository engineering hygiene."""
    items: list[HygieneItem] = []
    findings: list[Finding] = []

    readme = _has_any_file(root, ["README.md", "README.rst", "README.txt", "README"])
    readme_ok = False
    readme_detail = "Missing README"
    if readme:
        size = (root / readme).stat().st_size
        readme_ok = size >= 60
        readme_detail = f"{readme} ({format_bytes(size)})" if readme_ok else f"{readme} is very short ({size} B)"
    items.append(HygieneItem("readme", "README documentation", readme_ok, 20, readme_detail))

    gitignore = _has_any_file(root, [".gitignore"])
    items.append(HygieneItem("gitignore", ".gitignore present", bool(gitignore), 20, gitignore or "Missing .gitignore"))

    lic = _has_any_file(root, ["LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING"])
    items.append(HygieneItem("license", "LICENSE file", bool(lic), 15, lic or "No license declared"))

    ci = _check_ci_config(root)
    items.append(HygieneItem("ci", "CI/CD pipeline", bool(ci), 20, ci or "No CI configuration found"))

    tests_ok = _has_tests(files)
    items.append(HygieneItem("tests", "Automated tests", tests_ok, 20, "Test suite detected" if tests_ok else "No test files detected"))

    symlinks_ok = len(broken_symlinks) == 0
    items.append(HygieneItem(
        "symlinks",
        "No broken symlinks",
        symlinks_ok,
        5,
        "All symlinks valid" if symlinks_ok else f"{len(broken_symlinks)} broken symlink(s)",
    ))

    if "HYG001" not in disabled:
        for link in broken_symlinks:
            findings.append(Finding(
                rule_id="HYG001",
                category="hygiene",
                severity="medium",
                title="Broken Symbolic Link",
                message=f"Symbolic link '{link}' points to a non-existent target.",
                file=link,
                recommendation="Repair the symlink target or remove the dead link.",
            ))

    if "HYG002" not in disabled and (root / "package.json").is_file():
        has_lock = _has_any_file(root, ["package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lockb", "bun.lock"])
        if not has_lock:
            findings.append(Finding(
                rule_id="HYG002",
                category="hygiene",
                severity="low",
                title="Missing JavaScript Lockfile",
                message="package.json found without a lockfile (package-lock.json / pnpm-lock.yaml / yarn.lock).",
                file="package.json",
                recommendation="Commit a lockfile for deterministic, reproducible builds.",
            ))

    return items, findings


# ---------------------------------------------------------------------------
# Scoring & Recommendations Engine
# ---------------------------------------------------------------------------

def _grade_from_score(score: int) -> str:
    if score >= 95:
        return "A+"
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def _score_category(findings: Sequence[Finding], category: str, weights: dict[str, int]) -> int:
    penalty = sum(weights.get(f.severity, 0) for f in findings if f.category == category)
    return max(0, 100 - penalty)


def _score_git_health(git: GitReport) -> int:
    if not git.is_git_repo:
        return 100
    score = 100 - min(40, len(git.large_blobs) * 15) - min(15, len(git.stale_branches) * 3)
    if git.total_commits >= 20 and git.bus_factor == 1 and len(git.contributors) >= 2:
        score -= 10
    return max(0, score)


def _score_maintainability(
    duplicates: Sequence[DuplicateGroup],
    total_code_lines: int,
    total_comment_lines: int,
) -> int:
    score = 100
    wasted_mb = sum(d.wasted_bytes for d in duplicates) / (1024 * 1024)
    if wasted_mb > 1.0:
        score -= min(25, int(wasted_mb * 5))
    elif len(duplicates) >= 3:
        score -= min(15, len(duplicates) * 3)
    if total_code_lines >= 200:
        comment_ratio = total_comment_lines / max(1, total_code_lines + total_comment_lines)
        if comment_ratio < 0.03:
            score -= 10
    return max(0, score)


def compute_scores(
    findings: Sequence[Finding],
    hygiene: Sequence[HygieneItem],
    duplicates: Sequence[DuplicateGroup],
    tech_debt: Sequence[TechDebtItem],
    git: GitReport,
    total_code_lines: int,
    total_comment_lines: int,
) -> ScoreBreakdown:
    """Calculate transparent weighted dimension scores and overall grade."""
    security = _score_category(findings, "security", {"critical": 40, "high": 25, "medium": 12, "low": 5})

    qual_base = _score_category(findings, "quality", {"critical": 35, "high": 15, "medium": 6, "low": 2})
    urgent_debt = sum(1 for d in tech_debt if d.tag in ("FIXME", "BUG", "HACK"))
    quality = max(0, qual_base - min(15, urgent_debt * 2))

    if hygiene:
        total_w = sum(h.weight for h in hygiene) or 1
        earned_w = sum(h.weight for h in hygiene if h.passed)
        hygiene_score = round(earned_w * 100 / total_w)
    else:
        hygiene_score = 100

    git_score = _score_git_health(git)
    maint_score = _score_maintainability(duplicates, total_code_lines, total_comment_lines)

    overall = round(
        security * 0.35
        + quality * 0.25
        + hygiene_score * 0.20
        + git_score * 0.10
        + maint_score * 0.10
    )
    if any(f.severity == "critical" for f in findings):
        overall = min(overall, 65)

    return ScoreBreakdown(
        overall=overall,
        grade=_grade_from_score(overall),
        security=security,
        quality=quality,
        hygiene=hygiene_score,
        git_health=git_score,
        maintainability=maint_score,
    )


def _add_rec(recs: list[dict[str, str]], priority: str, title: str, detail: str) -> None:
    recs.append({"priority": priority, "title": title, "detail": detail})


def _count_finding_groups(findings: Sequence[Finding]) -> tuple[int, int, int]:
    """Return (security_count, conflict_count, quality_hotspot_count) in one pass."""
    sec = conflicts = qual = 0
    for f in findings:
        if f.category == "security":
            sec += 1
        elif f.rule_id == "QUAL003":
            conflicts += 1
        elif f.category == "quality" and f.severity in ("high", "medium"):
            qual += 1
    return sec, conflicts, qual


def build_recommendations(
    findings: Sequence[Finding],
    hygiene: Sequence[HygieneItem],
    duplicates: Sequence[DuplicateGroup],
    git: GitReport,
) -> list[dict[str, str]]:
    """Generate prioritized, actionable next steps."""
    recs: list[dict[str, str]] = []
    sec_count, conflict_count, qual_count = _count_finding_groups(findings)

    if sec_count:
        _add_rec(
            recs, "P0", f"Remediate {sec_count} security finding(s)",
            "Rotate exposed credentials, purge secrets from git history, and run `repo_doctor.py --install-hook`.",
        )
    if conflict_count:
        _add_rec(
            recs, "P0", f"Resolve {conflict_count} merge conflict marker(s)",
            "Files contain raw git conflict markers that will break execution or parsing.",
        )
    if qual_count:
        _add_rec(
            recs, "P1", f"Refactor {qual_count} complexity / size hotspot(s)",
            "Break down overly complex or long functions/files to reduce regression risk.",
        )

    for item in hygiene:
        if not item.passed and item.weight >= 15:
            _add_rec(recs, "P2", f"Add {item.label}", f"Currently failing: {item.detail}.")

    if git.large_blobs:
        _add_rec(
            recs, "P2", f"Clean up {len(git.large_blobs)} oversized Git blob(s)",
            "Large binary objects slow down clones for every contributor.",
        )
    if duplicates:
        wasted = sum(d.wasted_bytes for d in duplicates)
        _add_rec(
            recs, "P3", f"Deduplicate {len(duplicates)} duplicate file group(s)",
            f"Removing duplicate copies can reclaim {format_bytes(wasted)}.",
        )
    if not recs:
        _add_rec(
            recs, "OK", "Repository looks healthy!",
            "Consider adding RepoDoctor to CI (`--fail-on-secrets --sarif`) to keep standards high.",
        )
    return recs[:8]


# ---------------------------------------------------------------------------
# Core Audit Orchestrator
# ---------------------------------------------------------------------------

@dataclass
class _ScanAccumulator:
    """Mutable accumulator collected while scanning files."""

    lang_stats: dict[str, LanguageStat] = field(default_factory=dict)
    file_metrics: list[FileMetric] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    tech_debt: list[TechDebtItem] = field(default_factory=list)
    text_files: int = 0
    binary_files: int = 0
    total_bytes: int = 0
    total_lines: int = 0
    code_lines: int = 0
    comment_lines: int = 0
    blank_lines: int = 0


def _scan_single_file(
    root: Path,
    rel: str,
    cfg: Config,
    disabled: set[str],
    staged_only: bool,
    acc: _ScanAccumulator,
) -> None:
    """Inspect a single file for metrics, secrets, quality, and AST checks."""
    sf = scan_sensitive_filename(rel, disabled)
    if sf is not None:
        acc.findings.append(sf)

    max_bytes = cfg.max_file_size_kb * 1024
    raw, size = read_target_bytes(root, rel, staged_only=staged_only, max_bytes=max_bytes)
    acc.total_bytes += size
    spec = detect_language(rel)

    if raw is None:
        acc.binary_files += 1
        acc.file_metrics.append(FileMetric(path=rel, language=spec[0], size_bytes=size, is_binary=True))
        if size > max_bytes and "HYG003" not in disabled:
            acc.findings.append(Finding(
                rule_id="HYG003",
                category="hygiene",
                severity="low",
                title="Oversized File Skipped From Text Scan",
                message=f"File size is {format_bytes(size)} (limit: {format_bytes(max_bytes)}).",
                file=rel,
                recommendation="Store large assets outside Git or track them with Git LFS.",
            ))
        return

    if is_binary_bytes(raw[:8192], rel):
        acc.binary_files += 1
        acc.file_metrics.append(FileMetric(path=rel, language="Binary", size_bytes=size, is_binary=True))
        return

    acc.text_files += 1
    text_str = raw.decode("utf-8", errors="replace")
    lines = text_str.splitlines()
    c_lines, cm_lines, b_lines = classify_lines(lines, spec)

    acc.total_lines += len(lines)
    acc.code_lines += c_lines
    acc.comment_lines += cm_lines
    acc.blank_lines += b_lines

    ls = acc.lang_stats.setdefault(spec[0], LanguageStat(language=spec[0]))
    ls.files += 1
    ls.bytes += size
    ls.total_lines += len(lines)
    ls.code_lines += c_lines
    ls.comment_lines += cm_lines
    ls.blank_lines += b_lines

    acc.file_metrics.append(FileMetric(
        path=rel, language=spec[0], size_bytes=size,
        total_lines=len(lines), code_lines=c_lines,
        comment_lines=cm_lines, blank_lines=b_lines, is_binary=False,
    ))

    acc.findings.extend(scan_text_for_secrets(rel, lines, cfg, disabled))
    q_findings, file_debt = scan_common_quality(rel, raw, lines, cfg, disabled)
    acc.findings.extend(q_findings)
    acc.tech_debt.extend(file_debt)
    if spec[0] == "Python":
        acc.findings.extend(analyze_python_ast(rel, text_str, lines, cfg, disabled))


def run_audit(
    target_dir: Path,
    cfg: Config,
    staged_only: bool = False,
    diff_ref: Optional[str] = None,
) -> AuditReport:
    """Execute the full repository audit pipeline and return an AuditReport."""
    t0 = time.perf_counter()
    root = target_dir.resolve()
    is_git = is_git_repository(root)
    scan_mode = "staged" if staged_only else ("diff" if diff_ref else "full")
    disabled = set(cfg.disabled_rules)

    files, broken_symlinks = discover_files(root, cfg, is_git, staged_only=staged_only, diff_ref=diff_ref)
    acc = _ScanAccumulator()
    for rel in files:
        _scan_single_file(root, rel, cfg, disabled, staged_only, acc)

    is_full = scan_mode == "full"
    duplicates = find_duplicate_files(root, acc.file_metrics) if is_full else []
    hygiene, hyg_findings = evaluate_hygiene(root, files, broken_symlinks, disabled) if is_full else ([], [])
    acc.findings.extend(hyg_findings)

    code_lines_map = {fm.path: fm.code_lines for fm in acc.file_metrics if not fm.is_binary}
    git_report, git_findings = (
        analyze_git(root, cfg, is_git, code_lines_map) if is_full else (GitReport(is_git_repo=is_git), [])
    )
    acc.findings.extend(git_findings)
    acc.findings.sort(key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.category, f.file, f.line))

    scores = compute_scores(
        findings=acc.findings,
        hygiene=hygiene,
        duplicates=duplicates,
        tech_debt=acc.tech_debt,
        git=git_report,
        total_code_lines=acc.code_lines,
        total_comment_lines=acc.comment_lines,
    )
    recommendations = build_recommendations(acc.findings, hygiene, duplicates, git_report)
    duration_ms = int((time.perf_counter() - t0) * 1000)

    return AuditReport(
        tool_version=__version__,
        scanned_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        duration_ms=duration_ms,
        target_path=str(root),
        repo_name=root.name,
        scan_mode=scan_mode,
        total_files=len(files),
        text_files=acc.text_files,
        binary_files=acc.binary_files,
        total_bytes=acc.total_bytes,
        total_lines=acc.total_lines,
        code_lines=acc.code_lines,
        comment_lines=acc.comment_lines,
        blank_lines=acc.blank_lines,
        languages=sorted(acc.lang_stats.values(), key=lambda x: (-x.code_lines, -x.files)),
        largest_files=sorted(acc.file_metrics, key=lambda x: -x.size_bytes)[:10],
        duplicates=duplicates,
        tech_debt=acc.tech_debt,
        findings=acc.findings,
        hygiene=hygiene,
        git=git_report,
        scores=scores,
        recommendations=recommendations,
    )


# ---------------------------------------------------------------------------
# Terminal ANSI Renderer
# ---------------------------------------------------------------------------

class _Ansi:
    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled

    def wrap(self, code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.enabled else text

    def bold(self, s: str) -> str: return self.wrap("1", s)
    def dim(self, s: str) -> str: return self.wrap("2", s)
    def red(self, s: str) -> str: return self.wrap("31", s)
    def green(self, s: str) -> str: return self.wrap("32", s)
    def yellow(self, s: str) -> str: return self.wrap("33", s)
    def blue(self, s: str) -> str: return self.wrap("34", s)
    def magenta(self, s: str) -> str: return self.wrap("35", s)
    def cyan(self, s: str) -> str: return self.wrap("36", s)


def _bar(pct: float, width: int = 20) -> str:
    filled = max(0, min(width, round(pct * width / 100.0)))
    return "█" * filled + "░" * (width - filled)


def _sparkline(values: Sequence[int]) -> str:
    if not values:
        return ""
    blocks = " ▁▂▃▄▅▆▇█"
    mx = max(values)
    if mx == 0:
        return "▁" * len(values)
    return "".join(blocks[min(8, round(v * 8 / mx))] for v in values)


def _score_color(c: _Ansi, score: int, text: str) -> str:
    if score >= 85:
        return c.green(text)
    if score >= 70:
        return c.yellow(text)
    return c.red(text)


def _sev_badge(c: _Ansi, sev: str) -> str:
    label = f"[{sev.upper():<8}]"
    color_fn = {
        "critical": lambda s: c.bold(c.red(s)),
        "high": c.red,
        "medium": c.yellow,
        "low": c.cyan,
    }.get(sev, c.dim)
    return color_fn(label)


def _render_term_header(c: _Ansi, report: AuditReport) -> list[str]:
    sc = report.scores
    title = f" RepoDoctor v{report.tool_version}  ·  {report.repo_name} ({report.scan_mode} scan)"
    grade_str = _score_color(c, sc.overall, f"{sc.overall}/100 (Grade {sc.grade})")
    out = [
        c.bold(c.cyan(f"╭{'─' * 66}╮")),
        c.bold(c.cyan("│")) + c.bold(f"{title:<66}") + c.bold(c.cyan("│")),
        c.bold(c.cyan(f"╰{'─' * 66}╯")),
        f"  Health Score: {c.bold(grade_str)}  {_score_color(c, sc.overall, _bar(sc.overall, 24))}"
        f"   {c.dim(f'{report.duration_ms} ms')}",
        f"  Files: {c.bold(str(report.total_files))} ({report.text_files} text, {report.binary_files} binary)"
        f"  ·  Size: {c.bold(format_bytes(report.total_bytes))}  ·  SLOC: {c.bold(f'{report.code_lines:,}')} "
        f"{c.dim(f'(+{report.comment_lines:,} comments, {report.blank_lines:,} blanks)')}",
        "\n" + c.bold("Score Breakdown"),
    ]
    pillars = (
        ("Security (35%)", sc.security),
        ("Code Quality (25%)", sc.quality),
        ("Project Hygiene (20%)", sc.hygiene),
        ("Git Health (10%)", sc.git_health),
        ("Maintainability (10%)", sc.maintainability),
    )
    for label, val in pillars:
        out.append(f"  {label:<24} {_score_color(c, val, _bar(val, 20))}  {val:>3}/100")
    return out


def _render_term_languages(c: _Ansi, report: AuditReport) -> list[str]:
    if not report.languages:
        return []
    out = ["\n" + c.bold("Language Breakdown (Top 8)")]
    denom = max(1, report.code_lines)
    for lang in report.languages[:8]:
        pct = lang.code_lines * 100.0 / denom
        unit = "file" if lang.files == 1 else "files"
        out.append(
            f"  {lang.language:<16} {c.blue(_bar(pct, 16))}  "
            f"{pct:5.1f}%  {lang.code_lines:>7,} loc  {c.dim(f'({lang.files} {unit})')}"
        )
    return out


def _render_term_git(c: _Ansi, g: GitReport) -> list[str]:
    if not (g.is_git_repo and g.total_commits > 0):
        return []
    out = [
        "\n" + c.bold("Git Intelligence"),
        f"  Branch: {c.cyan(g.branch or 'HEAD')}  ·  Commits: {g.total_commits:,} total "
        f"({g.commits_30d} in 30d, {g.commits_90d} in 90d)  ·  Bus Factor: {c.bold(str(g.bus_factor))}",
    ]
    if g.weekly_commits:
        out.append(f"  16-Week Activity:  {c.green(_sparkline(g.weekly_commits))}  {c.dim('(oldest -> newest)')}")
    if g.hotspots:
        out.append("  " + c.dim("Top Churn x Size Hotspots:"))
        for hs in g.hotspots[:5]:
            out.append(f"    • {hs.path:<40} {hs.commits:>3} commits  {hs.code_lines:>5} loc  risk={hs.risk_score}")
    return out


def _render_term_findings(c: _Ansi, report: AuditReport) -> list[str]:
    out = [f"\n{c.bold(f'Findings ({len(report.findings)})')}"]
    if not report.findings:
        out.append("  " + c.green("✓ No security, quality, or hygiene issues detected!"))
        return out
    for f in report.findings[:25]:
        loc = f"{f.file}:{f.line}" if f.file and f.line else (f.file or "repository")
        out.append(f"  {_sev_badge(c, f.severity)} {c.bold(f.rule_id)} {f.title}  {c.dim(loc)}")
        out.append(f"             {f.message}")
    if len(report.findings) > 25:
        out.append(c.dim(f"  ... and {len(report.findings) - 25} more finding(s) (export --html or --json for full list)."))
    return out


def render_terminal(report: AuditReport, use_color: bool = True) -> str:
    """Render a crisp, scannable ANSI terminal audit report."""
    c = _Ansi(use_color)
    out = _render_term_header(c, report)
    out.extend(_render_term_languages(c, report))
    out.extend(_render_term_git(c, report.git))

    if report.hygiene:
        out.append("\n" + c.bold("Project Hygiene"))
        for item in report.hygiene:
            icon = c.green("✓") if item.passed else c.red("✗")
            out.append(f"  {icon} {item.label:<24} {c.dim(item.detail)}")

    out.extend(_render_term_findings(c, report))

    if report.tech_debt:
        counts = Counter(d.tag for d in report.tech_debt)
        summary = ", ".join(f"{k}: {v}" for k, v in counts.most_common())
        out.append(f"\n{c.bold('Tech Debt Markers')}: {len(report.tech_debt)} ({summary})")

    if report.duplicates:
        wasted = sum(d.wasted_bytes for d in report.duplicates)
        out.append(f"\n{c.bold('Duplicate Files')}: {len(report.duplicates)} group(s), {format_bytes(wasted)} reclaimable")

    out.append("\n" + c.bold("Prioritized Recommendations"))
    prio_colors = {"P0": c.red, "P1": c.yellow, "P2": c.cyan}
    for rec in report.recommendations:
        prio = rec["priority"]
        badge = prio_colors.get(prio, c.green)(f"[{prio}]")
        out.append(f"  {badge} {c.bold(rec['title'])} — {rec['detail']}")

    return "\n".join(out)


# ---------------------------------------------------------------------------
# Markdown, JSON & SARIF 2.1.0 Renderers
# ---------------------------------------------------------------------------

def render_json(report: AuditReport) -> str:
    """Serialize AuditReport to formatted JSON."""
    return json.dumps(asdict(report), indent=2, ensure_ascii=False)


def render_markdown(report: AuditReport) -> str:
    """Render GitHub-Flavored Markdown summary ideal for PR comments or Step Summary."""
    sc = report.scores
    lines = [
        f"# RepoDoctor Audit Report — `{report.repo_name}`",
        "",
        f"> **Overall Health:** **{sc.overall}/100 (Grade {sc.grade})** · "
        f"**Mode:** `{report.scan_mode}` · **Scanned:** `{report.scanned_at}` ({report.duration_ms} ms)",
        "",
        "## Score Breakdown",
        "",
        "| Dimension | Weight | Score |",
        "| --- | ---: | ---: |",
        f"| Security | 35% | **{sc.security}/100** |",
        f"| Code Quality | 25% | **{sc.quality}/100** |",
        f"| Project Hygiene | 20% | **{sc.hygiene}/100** |",
        f"| Git Health | 10% | **{sc.git_health}/100** |",
        f"| Maintainability | 10% | **{sc.maintainability}/100** |",
        "",
        "## Codebase Overview",
        "",
        f"- **Files:** {report.total_files} ({report.text_files} text, {report.binary_files} binary) — {format_bytes(report.total_bytes)}",
        f"- **Lines:** {report.code_lines:,} code · {report.comment_lines:,} comments · {report.blank_lines:,} blanks",
    ]

    if report.languages:
        lines.extend(["", "| Language | Files | Code Lines | Comments | Share |", "| --- | ---: | ---: | ---: | ---: |"])
        denom = max(1, report.code_lines)
        for lang in report.languages[:10]:
            pct = lang.code_lines * 100.0 / denom
            lines.append(f"| {lang.language} | {lang.files} | {lang.code_lines:,} | {lang.comment_lines:,} | {pct:.1f}% |")

    if report.hygiene:
        lines.extend(["", "## Project Hygiene", ""])
        for item in report.hygiene:
            mark = "x" if item.passed else " "
            lines.append(f"- [{mark}] **{item.label}** — {item.detail}")

    lines.extend(["", f"## Findings ({len(report.findings)})", ""])
    if not report.findings:
        lines.append("No issues detected.")
    else:
        lines.extend(["| Severity | Rule | Location | Description |", "| --- | --- | --- | --- |"])
        for f in report.findings[:50]:
            loc = f"`{f.file}:{f.line}`" if f.file and f.line else (f"`{f.file}`" if f.file else "-")
            safe_msg = f.message.replace("|", "\\|")
            lines.append(f"| `{f.severity.upper()}` | `{f.rule_id}` | {loc} | {safe_msg} |")

    if report.git.is_git_repo and report.git.hotspots:
        lines.extend(["", "## Top Risk Hotspots (Churn x Size)", "", "| File | Recent Commits | Code Lines | Risk Score |", "| --- | ---: | ---: | ---: |"])
        for hs in report.git.hotspots[:8]:
            lines.append(f"| `{hs.path}` | {hs.commits} | {hs.code_lines:,} | {hs.risk_score} |")

    lines.extend(["", "## Recommendations", ""])
    for rec in report.recommendations:
        lines.append(f"- **[{rec['priority']}] {rec['title']}**: {rec['detail']}")

    return "\n".join(lines) + "\n"


def render_sarif(report: AuditReport) -> str:
    """Render OASIS SARIF 2.1.0 for native GitHub Code Scanning ingestion."""
    level_map = {
        "critical": "error",
        "high": "error",
        "medium": "warning",
        "low": "note",
        "info": "note",
    }
    rules_index: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in report.findings:
        if f.rule_id not in rules_index:
            rules_index[f.rule_id] = {
                "id": f.rule_id,
                "name": f.title.replace(" ", ""),
                "shortDescription": {"text": f.title},
                "help": {"text": f.recommendation or f.message},
                "properties": {"category": f.category, "severity": f.severity},
            }
        location: dict[str, Any] = {
            "physicalLocation": {
                "artifactLocation": {"uri": f.file or "."},
                "region": {"startLine": max(1, f.line)},
            }
        }
        results.append({
            "ruleId": f.rule_id,
            "level": level_map.get(f.severity, "warning"),
            "message": {"text": f.message},
            "locations": [location],
        })

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "RepoDoctor",
                    "version": report.tool_version,
                    "informationUri": "https://github.com/ccyup0226/FirstTest",
                    "rules": list(rules_index.values()),
                }
            },
            "results": results,
        }],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False)


# ---------------------------------------------------------------------------
# Self-Contained Interactive HTML Dashboard Renderer
# ---------------------------------------------------------------------------

def _svg_score_ring(score: int, grade: str) -> str:
    radius = 54
    circ = 2 * math.pi * radius
    offset = circ * (1 - score / 100.0)
    color = "#22c55e" if score >= 85 else ("#f59e0b" if score >= 70 else "#ef4444")
    return (
        f'<svg viewBox="0 0 140 140" class="ring">'
        f'<circle cx="70" cy="70" r="{radius}" class="ring-bg"/>'
        f'<circle cx="70" cy="70" r="{radius}" class="ring-fg" '
        f'stroke="{color}" stroke-dasharray="{circ:.1f}" stroke-dashoffset="{offset:.1f}"/>'
        f'<text x="70" y="66" text-anchor="middle" class="ring-score">{score}</text>'
        f'<text x="70" y="88" text-anchor="middle" class="ring-grade">Grade {html.escape(grade)}</text>'
        f"</svg>"
    )


def _svg_weekly_chart(weeks: Sequence[int]) -> str:
    if not weeks:
        return '<p class="muted">No Git commit history available.</p>'
    mx = max(weeks) or 1
    bars: list[str] = []
    for idx, count in enumerate(weeks):
        h = max(4, round((count / mx) * 84))
        x = idx * 24 + 8
        y = 92 - h
        bars.append(
            f'<rect x="{x}" y="{y}" width="16" height="{h}" rx="4" fill="var(--accent)">'
            f"<title>Week -{len(weeks) - idx}: {count} commits</title></rect>"
        )
    width = len(weeks) * 24 + 16
    return f'<svg viewBox="0 0 {width} 104" class="spark-svg">{"".join(bars)}</svg>'


_HTML_CSS = """
:root {
  --bg: #0f172a; --card: #1e293b; --border: #334155; --text: #f1f5f9;
  --muted: #94a3b8; --accent: #38bdf8; --accent-2: #818cf8;
}
body.light {
  --bg: #f8fafc; --card: #ffffff; --border: #e2e8f0; --text: #0f172a;
  --muted: #64748b; --accent: #0284c7; --accent-2: #4f46e5;
}
* { box-sizing: border-box; }
body {
  margin: 0; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
  background: var(--bg); color: var(--text); line-height: 1.5; padding: 24px;
}
.wrap { max-width: 1180px; margin: 0 auto; }
header { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; margin-bottom: 24px; }
h1 { margin: 0; font-size: 1.6rem; }
h2 { margin: 0 0 14px; font-size: 1.1rem; }
.muted { color: var(--muted); font-size: 0.9rem; }
.btn {
  background: var(--card); color: var(--text); border: 1px solid var(--border);
  padding: 8px 14px; border-radius: 8px; cursor: pointer; font-weight: 600;
}
.grid { display: grid; gap: 18px; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); margin-bottom: 18px; }
.card {
  background: var(--card); border: 1px solid var(--border); border-radius: 14px;
  padding: 20px; box-shadow: 0 4px 20px rgba(0,0,0,0.12);
}
.hero { display: flex; align-items: center; gap: 24px; flex-wrap: wrap; }
.ring { width: 132px; height: 132px; flex-shrink: 0; }
.ring-bg { fill: none; stroke: var(--border); stroke-width: 11; }
.ring-fg { fill: none; stroke-width: 11; stroke-linecap: round; transform: rotate(-90deg); transform-origin: 70px 70px; }
.ring-score { fill: var(--text); font-size: 28px; font-weight: 800; }
.ring-grade { fill: var(--muted); font-size: 13px; font-weight: 600; }
.kpis { display: grid; grid-template-columns: repeat(2, minmax(120px, 1fr)); gap: 12px; flex: 1; }
.kpi { background: rgba(148,163,184,0.08); border-radius: 10px; padding: 10px 14px; }
.kpi b { display: block; font-size: 1.25rem; }
.pillar { margin-bottom: 10px; }
.pillar-top { display: flex; justify-content: space-between; font-size: 0.9rem; margin-bottom: 4px; }
.bar-row { display: grid; grid-template-columns: 110px 1fr 120px; gap: 10px; align-items: center; margin-bottom: 8px; font-size: 0.88rem; }
.bar-track { height: 9px; background: var(--border); border-radius: 99px; overflow: hidden; }
.bar-fill { height: 100%; background: linear-gradient(90deg, var(--accent), var(--accent-2)); border-radius: 99px; }
.bar-val { text-align: right; color: var(--muted); font-variant-numeric: tabular-nums; }
.hyg-item { display: flex; gap: 10px; align-items: center; padding: 6px 0; border-bottom: 1px solid var(--border); font-size: 0.92rem; }
.hyg-item.pass > span:first-child { color: #22c55e; font-weight: 700; }
.hyg-item.fail > span:first-child { color: #ef4444; font-weight: 700; }
.spark-svg { width: 100%; height: 104px; }
.filters { display: flex; gap: 10px; flex-wrap: wrap; margin-bottom: 12px; }
input, select {
  background: var(--bg); color: var(--text); border: 1px solid var(--border);
  border-radius: 8px; padding: 8px 10px; font-size: 0.9rem;
}
table { width: 100%; border-collapse: collapse; font-size: 0.9rem; }
th, td { text-align: left; padding: 10px 8px; border-bottom: 1px solid var(--border); vertical-align: top; }
th { color: var(--muted); font-weight: 600; }
code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.85em; }
.badge { display: inline-block; padding: 2px 8px; border-radius: 99px; font-size: 0.75rem; font-weight: 700; }
.sev-critical, .prio-P0 { background: rgba(239,68,68,0.2); color: #f87171; }
.sev-high, .prio-P1 { background: rgba(249,115,22,0.2); color: #fb923c; }
.sev-medium, .prio-P2 { background: rgba(234,179,8,0.2); color: #facc15; }
.sev-low, .prio-P3 { background: rgba(56,189,248,0.2); color: #38bdf8; }
.sev-info, .prio-OK { background: rgba(34,197,94,0.2); color: #4ade80; }
.rec-list { list-style: none; padding: 0; margin: 0; }
.rec-item { padding: 8px 0; border-bottom: 1px solid var(--border); }
""".strip()

_HTML_SCRIPT = """
function filterFindings() {
  const q = document.getElementById('q').value.toLowerCase();
  const sev = document.getElementById('sev').value;
  const cat = document.getElementById('cat').value;
  document.querySelectorAll('#findings-body tr[data-sev]').forEach(tr => {
    const okSev = !sev || tr.dataset.sev === sev;
    const okCat = !cat || tr.dataset.cat === cat;
    const okText = !q || tr.textContent.toLowerCase().includes(q);
    tr.style.display = (okSev && okCat && okText) ? '' : 'none';
  });
}
""".strip()


def _html_lang_bars(report: AuditReport) -> str:
    esc = html.escape
    denom = max(1, report.code_lines)
    rows = [
        f'<div class="bar-row"><span class="bar-label">{esc(lang.language)}</span>'
        f'<div class="bar-track"><div class="bar-fill" style="width:{lang.code_lines * 100.0 / denom:.1f}%"></div></div>'
        f'<span class="bar-val">{lang.code_lines:,} ({lang.code_lines * 100.0 / denom:.1f}%)</span></div>'
        for lang in report.languages[:10]
    ]
    return "".join(rows) or '<p class="muted">No source files scanned.</p>'


def _html_findings_rows(findings: Sequence[Finding]) -> str:
    esc = html.escape
    rows: list[str] = []
    for f in findings:
        loc = f"{f.file}:{f.line}" if f.file and f.line else (f.file or "repository")
        rows.append(
            f'<tr data-sev="{esc(f.severity)}" data-cat="{esc(f.category)}">'
            f'<td><span class="badge sev-{esc(f.severity)}">{esc(f.severity.upper())}</span></td>'
            f"<td><code>{esc(f.rule_id)}</code></td>"
            f"<td><strong>{esc(f.title)}</strong><div class='muted'>{esc(f.message)}</div></td>"
            f"<td><code>{esc(loc)}</code></td>"
            f"<td class='muted'>{esc(f.recommendation)}</td></tr>"
        )
    return "".join(rows) or '<tr><td colspan="5" class="muted">No findings detected.</td></tr>'


def _html_hotspots_card(hotspots: Sequence[Hotspot]) -> str:
    if not hotspots:
        return ""
    esc = html.escape
    rows = "".join(
        f"<tr><td><code>{esc(h.path)}</code></td><td>{h.commits}</td>"
        f"<td>{h.code_lines:,}</td><td><strong>{h.risk_score}</strong></td></tr>"
        for h in hotspots[:8]
    )
    return (
        "<div class='card' style='margin-bottom:18px'>"
        "<h2>Risk Hotspots (Churn x Size)</h2>"
        "<table><thead><tr><th>File</th><th>Commits</th><th>SLOC</th><th>Risk Score</th></tr></thead>"
        f"<tbody>{rows}</tbody></table></div>"
    )


def _html_pillars(sc: ScoreBreakdown) -> str:
    pairs = (
        ("Security", sc.security),
        ("Code Quality", sc.quality),
        ("Project Hygiene", sc.hygiene),
        ("Git Health", sc.git_health),
        ("Maintainability", sc.maintainability),
    )
    return "".join(
        f'<div class="pillar"><div class="pillar-top"><span>{label}</span><strong>{val}/100</strong></div>'
        f'<div class="bar-track"><div class="bar-fill" style="width:{val}%"></div></div></div>'
        for label, val in pairs
    )


def render_html(report: AuditReport) -> str:
    """Render a zero-CDN, single-file interactive HTML dashboard report."""
    esc = html.escape
    sc = report.scores
    hygiene_html = "".join(
        f'<div class="hyg-item {"pass" if h.passed else "fail"}">'
        f'<span>{"✓" if h.passed else "✗"}</span><strong>{esc(h.label)}</strong>'
        f'<span class="muted">{esc(h.detail)}</span></div>'
        for h in report.hygiene
    ) or '<p class="muted">Run full scan for hygiene checklist.</p>'

    recs_html = "".join(
        f'<li class="rec-item"><span class="badge prio-{esc(r["priority"])}">{esc(r["priority"])}</span>'
        f'<strong>{esc(r["title"])}</strong> — <span class="muted">{esc(r["detail"])}</span></li>'
        for r in report.recommendations
    )

    return (
        f"<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n"
        f"<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
        f"<title>RepoDoctor Report — {esc(report.repo_name)}</title>\n"
        f"<style>\n{_HTML_CSS}\n</style>\n</head>\n<body>\n<div class=\"wrap\">\n"
        f"  <header><div><h1>RepoDoctor — {esc(report.repo_name)}</h1>"
        f"<div class=\"muted\">v{esc(report.tool_version)} · {esc(report.scan_mode)} scan · "
        f"{esc(report.scanned_at)} · {report.duration_ms} ms</div></div>"
        f"<button class=\"btn\" onclick=\"document.body.classList.toggle('light')\">Toggle Theme</button></header>\n"
        f"  <div class=\"grid\">\n"
        f"    <div class=\"card hero\">{_svg_score_ring(sc.overall, sc.grade)}"
        f"<div class=\"kpis\">"
        f"<div class=\"kpi\"><span class=\"muted\">Files</span><b>{report.total_files:,}</b></div>"
        f"<div class=\"kpi\"><span class=\"muted\">Code Lines</span><b>{report.code_lines:,}</b></div>"
        f"<div class=\"kpi\"><span class=\"muted\">Repo Size</span><b>{esc(format_bytes(report.total_bytes))}</b></div>"
        f"<div class=\"kpi\"><span class=\"muted\">Findings</span><b>{len(report.findings)}</b></div>"
        f"</div></div>\n"
        f"    <div class=\"card\"><h2>Health Pillars</h2>{_html_pillars(sc)}</div>\n"
        f"  </div>\n"
        f"  <div class=\"grid\">\n"
        f"    <div class=\"card\"><h2>Language Breakdown</h2>{_html_lang_bars(report)}</div>\n"
        f"    <div class=\"card\"><h2>16-Week Commit Activity</h2>{_svg_weekly_chart(report.git.weekly_commits)}"
        f"<div class=\"muted\" style=\"margin-top:8px\">Branch: <code>{esc(report.git.branch or 'n/a')}</code> · "
        f"Total commits: <strong>{report.git.total_commits:,}</strong> · "
        f"Bus factor: <strong>{report.git.bus_factor}</strong></div></div>\n"
        f"  </div>\n"
        f"  <div class=\"grid\">\n"
        f"    <div class=\"card\"><h2>Project Hygiene</h2>{hygiene_html}</div>\n"
        f"    <div class=\"card\"><h2>Prioritized Recommendations</h2><ul class=\"rec-list\">{recs_html}</ul></div>\n"
        f"  </div>\n"
        f"  {_html_hotspots_card(report.git.hotspots)}\n"
        f"  <div class=\"card\"><h2>Findings ({len(report.findings)})</h2>"
        f"<div class=\"filters\">"
        f"<input id=\"q\" type=\"search\" placeholder=\"Filter by path, rule, or text...\" oninput=\"filterFindings()\">"
        f"<select id=\"sev\" onchange=\"filterFindings()\"><option value=\"\">All severities</option>"
        f"<option value=\"critical\">Critical</option><option value=\"high\">High</option>"
        f"<option value=\"medium\">Medium</option><option value=\"low\">Low</option></select>"
        f"<select id=\"cat\" onchange=\"filterFindings()\"><option value=\"\">All categories</option>"
        f"<option value=\"security\">Security</option><option value=\"quality\">Quality</option>"
        f"<option value=\"hygiene\">Hygiene</option><option value=\"git\">Git</option></select></div>"
        f"<table><thead><tr><th>Severity</th><th>Rule</th><th>Issue</th><th>Location</th><th>Recommendation</th></tr></thead>"
        f"<tbody id=\"findings-body\">{_html_findings_rows(report.findings)}</tbody></table></div>\n"
        f"</div>\n<script>\n{_HTML_SCRIPT}\n</script>\n</body>\n</html>\n"
    )


# ---------------------------------------------------------------------------
# Rule Catalog, Config Generator & Git Pre-Commit Hook Installer
# ---------------------------------------------------------------------------

RULE_CATALOG: tuple[tuple[str, str, str, str], ...] = (
    ("SEC001", "security", "critical", "Private key header detected"),
    ("SEC002", "security", "critical", "AWS Access Key ID detected"),
    ("SEC003", "security", "critical", "GitHub Personal Access Token detected"),
    ("SEC004", "security", "high", "Google API key detected"),
    ("SEC005", "security", "critical", "OpenAI / Anthropic API key detected"),
    ("SEC006", "security", "high", "Slack token or incoming webhook detected"),
    ("SEC007", "security", "critical", "Stripe live secret key detected"),
    ("SEC008", "security", "high", "Database URL with embedded password"),
    ("SEC009", "security", "medium", "Hardcoded JSON Web Token (JWT)"),
    ("SEC010", "security", "high", "High-entropy hardcoded secret assignment"),
    ("SEC011", "security", "high", "Sensitive credential file tracked (.env, .pem, id_rsa)"),
    ("SEC020", "security", "high", "Dangerous Python call (eval, exec, pickle, shell=True)"),
    ("QUAL001", "quality", "medium", "Oversized source file exceeding line threshold"),
    ("QUAL002", "quality", "low", "Mixed CRLF and LF line endings"),
    ("QUAL003", "quality", "critical", "Unresolved Git merge conflict marker"),
    ("PY000", "quality", "high", "Python syntax error"),
    ("PY001", "quality", "medium", "Overlong Python function"),
    ("PY002", "quality", "medium", "High McCabe cyclomatic complexity"),
    ("PY003", "quality", "low", "Too many function parameters"),
    ("PY004", "quality", "medium", "Mutable default argument in function signature"),
    ("PY005", "quality", "low", "Bare 'except:' clause"),
    ("GIT001", "git", "medium", "Oversized blob in Git history"),
    ("GIT002", "git", "low", "Single-author bus factor warning"),
    ("HYG001", "hygiene", "medium", "Broken symbolic link"),
    ("HYG002", "hygiene", "low", "package.json without committed lockfile"),
    ("HYG003", "hygiene", "low", "Oversized file skipped from text scanning"),
)


def format_rules_table() -> str:
    """Return a formatted reference list of all built-in RepoDoctor rules."""
    lines = [f"{'RULE':<10} {'CATEGORY':<10} {'SEVERITY':<10} DESCRIPTION", "-" * 72]
    for rule_id, cat, sev, desc in RULE_CATALOG:
        lines.append(f"{rule_id:<10} {cat:<10} {sev:<10} {desc}")
    return "\n".join(lines)


def write_starter_config(repo_root: Path, force: bool = False) -> tuple[bool, str]:
    """Generate a .repodoctor.json starter config file in repo_root."""
    dest = repo_root / ".repodoctor.json"
    if dest.exists() and not force:
        return False, f"{dest} already exists (pass --force to overwrite)."
    dest.write_text(json.dumps(asdict(Config()), indent=2) + "\n", encoding="utf-8")
    return True, f"Created starter configuration at {dest}"


def install_pre_commit_hook(repo_root: Path, script_path: Path, force: bool = False) -> tuple[bool, str]:
    """Install a Git pre-commit hook that audits staged changes for secrets/conflicts."""
    hooks_dir = repo_root / ".git" / "hooks"
    if not hooks_dir.is_dir():
        return False, f"Not a Git repository (missing {hooks_dir})."
    hook_file = hooks_dir / "pre-commit"
    if hook_file.exists():
        existing = hook_file.read_text(encoding="utf-8", errors="ignore")
        if HOOK_MARKER not in existing and not force:
            return False, (
                f"Existing pre-commit hook found at {hook_file}. "
                "Re-run with --force to replace it."
            )

    py = sys.executable or "python3"
    content = (
        "#!/usr/bin/env sh\n"
        f"{HOOK_MARKER}\n"
        f'exec "{py}" "{script_path.resolve()}" --staged --fail-on-secrets --fail-on-severity critical "$@"\n'
    )
    hook_file.write_text(content, encoding="utf-8")
    current_mode = hook_file.stat().st_mode
    hook_file.chmod(current_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return True, f"Installed RepoDoctor pre-commit hook at {hook_file}"


def uninstall_pre_commit_hook(repo_root: Path) -> tuple[bool, str]:
    """Remove the RepoDoctor-managed pre-commit hook if present."""
    hook_file = repo_root / ".git" / "hooks" / "pre-commit"
    if not hook_file.exists():
        return False, "No pre-commit hook is currently installed."
    existing = hook_file.read_text(encoding="utf-8", errors="ignore")
    if HOOK_MARKER not in existing:
        return False, "Existing pre-commit hook is not managed by RepoDoctor; left untouched."
    hook_file.unlink()
    return True, f"Removed RepoDoctor pre-commit hook from {hook_file}"


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="repo_doctor.py",
        description="Zero-dependency repository health, security, quality & Git intelligence auditor.",
    )
    parser.add_argument("path", nargs="?", default=".", help="Target repository or directory (default: .)")
    parser.add_argument("--version", action="version", version=f"RepoDoctor {__version__}")
    parser.add_argument("--list-rules", action="store_true", help="List all built-in audit rules and exit")
    parser.add_argument("--init-config", action="store_true", help="Write a starter .repodoctor.json config and exit")
    parser.add_argument("--config", help="Path to .repodoctor.json configuration file")
    parser.add_argument("--staged", action="store_true", help="Scan only Git staged blobs (ideal for pre-commit)")
    parser.add_argument("--diff", metavar="REF", help="Scan only files changed relative to Git ref (e.g. origin/main)")
    parser.add_argument("--format", choices=["terminal", "json", "markdown", "sarif"], default="terminal", help="Primary stdout output format")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI terminal colors")
    parser.add_argument("--json", dest="json_out", metavar="FILE", help="Write full JSON report to FILE")
    parser.add_argument("--markdown", dest="md_out", metavar="FILE", help="Write Markdown summary to FILE")
    parser.add_argument("--html", dest="html_out", metavar="FILE", help="Write interactive HTML dashboard to FILE")
    parser.add_argument("--sarif", dest="sarif_out", metavar="FILE", help="Write SARIF 2.1.0 report to FILE")
    parser.add_argument("--fail-on-secrets", action="store_true", help="Exit 2 if any secret finding is detected")
    parser.add_argument(
        "--fail-on-severity",
        choices=["critical", "high", "medium", "low"],
        help="Exit 3 if any finding meets or exceeds this severity",
    )
    parser.add_argument("--min-score", type=int, metavar="N", help="Exit 4 if overall health score < N")
    parser.add_argument("--install-hook", action="store_true", help="Install Git pre-commit hook and exit")
    parser.add_argument("--uninstall-hook", action="store_true", help="Uninstall RepoDoctor Git pre-commit hook and exit")
    parser.add_argument("--force", action="store_true", help="Force overwrite existing hook or config file")
    return parser


def _evaluate_exit_code(args: argparse.Namespace, report: AuditReport) -> int:
    if args.fail_on_secrets and any(
        f.category == "security" and f.rule_id.startswith("SEC0") and f.rule_id != "SEC020"
        for f in report.findings
    ):
        return 2
    if args.fail_on_severity:
        threshold = SEVERITY_ORDER[args.fail_on_severity]
        if any(SEVERITY_ORDER.get(f.severity, 0) >= threshold for f in report.findings):
            return 3
    if args.min_score is not None and report.scores.overall < args.min_score:
        return 4
    return 0


def _write_exports(args: argparse.Namespace, report: AuditReport) -> None:
    exports: list[tuple[Optional[str], Callable[[AuditReport], str]]] = [
        (args.json_out, render_json),
        (args.md_out, render_markdown),
        (args.html_out, render_html),
        (args.sarif_out, render_sarif),
    ]
    for dest, renderer in exports:
        if dest:
            out_path = Path(dest)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(renderer(report), encoding="utf-8")


def _dispatch_management_action(args: argparse.Namespace, target: Path) -> Optional[int]:
    if args.list_rules:
        print(format_rules_table())
        return 0
    if args.init_config:
        ok, msg = write_starter_config(target, force=args.force)
        print(msg, file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1
    if args.install_hook:
        ok, msg = install_pre_commit_hook(target, Path(__file__), force=args.force)
        print(msg, file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1
    if args.uninstall_hook:
        ok, msg = uninstall_pre_commit_hook(target)
        print(msg, file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1
    return None


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.list_rules:
        print(format_rules_table())
        return 0

    target = Path(args.path).resolve()
    if not target.is_dir():
        print(f"Error: target directory does not exist: {target}", file=sys.stderr)
        return 1

    action_rc = _dispatch_management_action(args, target)
    if action_rc is not None:
        return action_rc

    cfg = load_config(target, args.config)
    report = run_audit(target, cfg, staged_only=args.staged, diff_ref=args.diff)
    _write_exports(args, report)

    use_color = not args.no_color and os.environ.get("NO_COLOR") is None and sys.stdout.isatty()
    renderers: dict[str, Callable[[AuditReport], str]] = {
        "json": render_json,
        "markdown": render_markdown,
        "sarif": render_sarif,
        "terminal": lambda r: render_terminal(r, use_color=use_color),
    }
    print(renderers[args.format](report))
    return _evaluate_exit_code(args, report)


if __name__ == "__main__":
    raise SystemExit(main())

