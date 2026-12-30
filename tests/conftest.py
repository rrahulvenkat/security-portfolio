"""The tests read the real projects: PORTFOLIO_REPOS names a folder with their clones (default: .repos, then the parent folder)."""
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT))
from sources import REPOS, File  # noqa: E402

@pytest.fixture(scope="session")
def repos() -> Path:
    for folder in (os.environ.get("PORTFOLIO_REPOS"), ROOT / ".repos", ROOT.parent):
        if folder and all((Path(folder) / repo / ".git").exists() for repo in REPOS):
            return Path(folder)
    pytest.fail("Run python build.py first: it clones the projects")

@pytest.fixture
def copy(repos, tmp_path):
    """Small repositories with the files that the page reads. edit() commits a change to one, and returns their folder."""
    files = [("log-detection-engine", "results/REAL_DATA.md"), ("log-detection-engine", "README.md"),
             ("security-data-lake", "results/attack_coverage_layer.json"), ("security-data-lake", "results/TUNING.md"), ("security-data-lake", "README.md"),
             ("agent-guard", "docs/llm-demo-output.txt"), ("agent-guard", "docs/test-report.txt"), ("ssh-detection-eval", "results/REPORT.md"),
             ("ai-security-lab", "projects/01_prompt_injection/README.md"),
             *(("ai-security-lab", f"docs/articles/{name}.md") for name in ("02-prompt-injection-summariser", "threat-model"))]
    def git(repo: str, *command: str) -> None:
        subprocess.run(["git", "-C", str(tmp_path / repo), "-c", "user.name=test", "-c", "user.email=test@example.com", "-c", "commit.gpgsign=false", *command],
                       check=True, capture_output=True)
    for repo, path in files:
        target = tmp_path / repo / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(File(repos, repo, path).text, encoding="utf-8")
    for repo in REPOS:
        git(repo, "init", "-q")
        git(repo, "add", ".")
        git(repo, "commit", "-qm", "copy")

    def edit(repo: str = "", path: str = "", old: str = "", new: str = "") -> Path:
        if repo:
            file = tmp_path / repo / path
            text = file.read_text(encoding="utf-8")
            assert old in text
            file.write_text(text.replace(old, new), encoding="utf-8") if old else file.unlink()
            git(repo, "commit", "-qam", "edit")
        return tmp_path
    yield edit
    shutil.rmtree(tmp_path, ignore_errors=True)
