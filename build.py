"""Builds site/index.html, the whole page in one file.

    python build.py               # Clones the projects into .repos/ and reads their newest results
    python build.py --repos ..    # Uses the clones that are already in that folder, at their current commits
"""
import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import urllib.request
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from sources import OWNER, REPOS, SourceError, read_all

HERE = Path(__file__).parent

def fetch(folder: Path) -> Path:
    folder.mkdir(exist_ok=True)
    for repo in REPOS:
        if (folder / repo).exists():
            commands = [["git", "-C", folder / repo, "fetch", "-q", "origin", "main"], ["git", "-C", folder / repo, "reset", "-q", "--soft", "FETCH_HEAD"]]
        else:  # The whole history, to know which commit changed a file, but no old file contents
            commands = [["git", "clone", "-q", "--filter=blob:none", "--no-checkout", "--branch", "main", f"{OWNER}/{repo}.git", folder / repo]]
        for command in commands:
            subprocess.run(command, check=True)
    return folder

def ci_status(repo: str) -> str:
    """Whether the newest finished run of every workflow on main passed. Without a connection the page says that it doesn't know."""
    request = urllib.request.Request(f"https://api.github.com/repos/rrahulvenkat/{repo}/actions/runs?branch=main&status=completed&per_page=50")
    if token := os.environ.get("GITHUB_TOKEN"):
        request.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            runs = json.load(response)["workflow_runs"]
    except (OSError, ValueError, KeyError):
        return "unknown"
    newest = {}
    for run in runs:  # Newest first. GitHub's own runs, such as publishing a page, have another kind of path
        if run["path"].startswith(".github/workflows/"):
            newest.setdefault(run["path"], run["conclusion"])
    return "none" if not newest else "passing" if set(newest.values()) == {"success"} else "failing"

def read_recording(path: Path) -> dict:
    recording = json.loads(path.read_text(encoding="utf-8"))
    failures = recording["failures"]
    if failures != sorted(failures) or sum(when <= recording["alert_after"] for when in failures) < recording["alert_failures"]:
        raise SourceError(f"{path.name}: the alert doesn't fit the failed logins. Record it again")
    return recording

def digest(text: str) -> str:
    return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode()).digest()).decode() + "'"

def render(data: dict, template: str) -> str:
    """Puts the data in as JSON that can't end its own script tag, and allows only this page's script and style to run."""
    text = json.dumps(data, default=asdict, ensure_ascii=False).replace("<", "\\u003c").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
    script, style = (re.search(rf"<{tag}>(.*?)</{tag}>", template, re.DOTALL)[1] for tag in ("script", "style"))
    policy = f"default-src 'none'; script-src {digest(script)}; style-src {digest(style)}; img-src data:; base-uri 'none'; form-action 'none'"
    return template.replace("{{POLICY}}", policy).replace("{{DATA}}", text)

def build(repos: Path, check_ci: bool = True) -> str:
    names = json.loads((HERE / "attack_names.json").read_text(encoding="utf-8"))
    data = read_all(repos, names)
    data |= {"attack": read_recording(HERE / "recordings/ssh_attack.json"), "names_source": names["source"], "owner": OWNER,
             "ci": {repo: ci_status(repo) if check_ci else "unknown" for repo in REPOS}, "built": f"{datetime.now(timezone.utc):%d %B %Y}"}
    return render(data, (HERE / "template.html").read_text(encoding="utf-8"))

def main() -> None:
    parser = argparse.ArgumentParser(description="Builds site/index.html")
    parser.add_argument("--repos", type=Path, help="a folder with clones of the projects")
    args = parser.parse_args()
    try:
        page = build(args.repos or fetch(HERE / ".repos"))
    except SourceError as error:
        sys.exit(f"[BUILD] {error}")
    (HERE / "site").mkdir(exist_ok=True)
    (HERE / "site/index.html").write_text(page, encoding="utf-8")
    print(f"[BUILD] Wrote site/index.html ({len(page) // 1024} KB)")

if __name__ == "__main__":
    main()
