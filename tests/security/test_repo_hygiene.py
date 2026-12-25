"""Automated repository hygiene & anti-secret/anti-personal-data audit for public release."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SKIP_DIRS = {".git", "__pycache__", ".pytest_cache"}
BINARY_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pyc", ".gz", ".zip"}
PRIVATE_DOCS_PREFIX = "docs/" + "private/"
PROVISIONAL_LICENSE_RE = re.compile(r"Provisional\s+" + r"MIT")
LEGACY_OMEGA_PATH_RE = re.compile(r"~/omega/" + r"Omega")
PRIVATE_DOCS_REF_RE = re.compile(r"docs/" + r"private/")
AUTHOR_HANDLE_RE = re.compile(r"Her" + r"mes", re.I)
PUBLIC_DOC_TOPLEVEL = {"ROADMAP.md", "CONTRIBUTING.md", "THIRD_PARTY_NOTICES.md"}

FORBIDDEN_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("GitHub/GitLab personal token", re.compile(r"(?:ghp_|gho_|github_pat_|glpat-)[A-Za-z0-9_]{10,}")),
    ("Private key block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("ADB TCP 5555 exposure", re.compile(r"service\.adb\.tcp\.port")),
    ("GPL pyTelegramBotAPI import", re.compile(r"^\s*(?:import|from)\s+telebot\b", re.M)),
    ("External JS CDN script", re.compile(r"https?://(?:cdn\.jsdelivr\.net|unpkg\.com|cdnjs\.cloudflare\.com)/")),
    ("Hardcoded Termux home path", re.compile(r"/data/data/com\.termux/files/home/")),
    ("Hardcoded Linux /home/<user>/ path", re.compile(r"/home/[A-Za-z0-9._-]+/")),
    ("Personal email domain", re.compile(r"@(?:gmail|outlook)\.com\b", re.I)),
]


def _iter_public_text_files() -> list[tuple[str, Path]]:
    files: list[tuple[str, Path]] = []
    for path in sorted(REPO_ROOT.rglob("*")):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if not path.is_file() or path.suffix.lower() in BINARY_EXTS:
            continue
        rel = path.relative_to(REPO_ROOT).as_posix()
        # Skip self (holds detection regexes) and gitignored private development docs
        if rel == "tests/security/test_repo_hygiene.py" or rel.startswith(PRIVATE_DOCS_PREFIX):
            continue
        files.append((rel, path))
    return files


class TestRepositoryHygiene(unittest.TestCase):
    def test_no_secrets_personal_data_cdns_gpl_or_adb_tcp(self) -> None:
        violations: list[str] = []
        for rel, path in _iter_public_text_files():
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            for label, rx in FORBIDDEN_PATTERNS:
                if rx.search(text):
                    violations.append(f"{rel}: matched forbidden pattern [{label}]")
        self.assertEqual(violations, [], "\n".join(violations))

    def test_no_public_release_hygiene_leaks(self) -> None:
        violations: list[str] = []
        for rel, path in _iter_public_text_files():
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if PROVISIONAL_LICENSE_RE.search(text):
                violations.append(f"{rel}: matched provisional license wording")
            if LEGACY_OMEGA_PATH_RE.search(text):
                violations.append(f"{rel}: matched legacy local workspace reference")
            if rel != ".gitignore" and PRIVATE_DOCS_REF_RE.search(text):
                violations.append(f"{rel}: matched private docs path reference")
            is_public_doc = (
                rel in PUBLIC_DOC_TOPLEVEL
                or (rel.startswith("README") and rel.endswith(".md") and "/" not in rel)
                or (rel.startswith("docs/") and rel.endswith(".md") and rel.count("/") == 1)
            )
            if is_public_doc and AUTHOR_HANDLE_RE.search(text):
                violations.append(f"{rel}: matched personal handle in public documentation")
        self.assertEqual(violations, [], "\n".join(violations))

    def test_private_docs_are_gitignored(self) -> None:
        gi = (REPO_ROOT / ".gitignore").read_text(encoding="utf-8")
        self.assertIn(PRIVATE_DOCS_PREFIX, gi)

    def test_no_runtime_secret_files_in_repo(self) -> None:
        for bad_name in (".env", "hub.key", "auth.json", "config.json", "session_epoch.json"):
            self.assertFalse((REPO_ROOT / bad_name).exists(), f"Runtime file found in repo root: {bad_name}")


if __name__ == "__main__":
    unittest.main()
