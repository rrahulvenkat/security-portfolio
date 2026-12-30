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
from html import escape
from pathlib import Path

from sources import OWNER, REPOS, SourceError, read_all

HERE = Path(__file__).parent
PAGE = "https://rrahulvenkat.github.io/security-portfolio/"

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

def projects(data: dict) -> list[dict]:
    """From left to right on the map. "next" is the arrow to the project on the right."""
    hunts = [f"Hunt for {hunt['label'].lower()}: found {hunt['value']} ({hunt['kind']})" for hunt in data["hunts"]]
    return [
        {"repo": "ssh-detection-eval", "name": "Rules or AI?", "short": "Measures when AI is worth its cost", "next": ("→", "why rules come first"),
         "text": "Runs a rule-based tool and an AI on the same real log, and scores both against an answer key.", "facts": [data["rules_or_ai"]["figure"]]},
        {"repo": "log-detection-engine", "name": "Detection engine", "short": "Recognises attacks in logs", "next": ("→", "finds attacks for"),
         "text": "Reads server, web, Windows, cloud and AI agent logs, and raises an alert when they show an attack.",
         "facts": [data["ssh"]["figure"], data["details"]["false_positives"]]},
        {"repo": "security-data-lake", "name": "Security data lake", "short": "Watches live, keeps everything searchable", "main": True,
         "next": ("←", "sends its activity log to"), "text": "Checks logs as they arrive, stores all of them, and lets analysts hunt for what no alert caught. "
         "An AI analyst can read it, but can't change it.", "facts": [data["storage"]["figure"], data["coverage"]["figure"]], "extra": hunts},
        {"repo": "agent-guard", "name": "AgentGuard", "short": "Stops AI agents from overstepping", "next": ("←", "shows the need for"),
         "text": "Checks every action of an AI agent against what its task allows, outside the AI, so a trick in a document can't widen its permissions.",
         "facts": [data["agent"]["figure"], data["details"]["guard_tests"]]},
        {"repo": "ai-security-lab", "name": "AI security lab", "short": "Attacks AI assistants to test them",
         "text": "Attacks AI applications built for the purpose, adds defences, and measures the difference.", "facts": [data["injection"]["figure"]]},
    ]

def draw_map(data: dict) -> str:
    items = []
    for project in projects(data):
        arrow = '<span class="arrow"><i aria-hidden="true">{}</i>{}</span>'.format(*map(escape, project["next"])) if "next" in project else ""
        items.append(f'<li><a class="project{" main" if project.get("main") else ""}" data-project="{escape(project["repo"])}" '
                     f'href="{escape(OWNER)}/{escape(project["repo"])}"><b>{escape(project["name"])}</b> <span class="soft">{escape(project["short"])}</span></a>{arrow}</li>')
    return "\n".join(items)

def draw_figures(data: dict) -> str:
    return "\n".join(
        f'<a class="tile" href="{escape(figure.source)}" target="_blank" rel="noopener"><strong>{escape(figure.value)}</strong> <span>{escape(figure.label)}</span> '
        f'<span class="soft">{escape(figure.note)}</span> <span class="kind"><span data-kind="{escape(figure.kind)}">{escape(figure.kind)}</span> Source ↗</span></a>'
        for figure in (data[part]["figure"] for part in ("ssh", "coverage", "rules_or_ai", "agent", "hunting", "storage")))

def draw_coverage(coverage: dict) -> tuple[str, str]:
    """Each technique once, at the first stage it belongs to. Also names the stages that have none."""
    columns, gaps = [], []
    for stage in coverage["stages"]:
        members = [technique for technique in coverage["techniques"] if stage in technique["stages"]]
        if not members:
            gaps.append(stage)
            continue
        buttons = [f'<button class="{"real" if t["real"] else ""}" data-technique="{escape(t["id"])}" title="{escape(t["name"])} ({escape(t["id"])})">'
                   f'{"✓ " if t["real"] else ""}{escape(t["name"])}</button>' for t in members if t["stages"][0] == stage]
        columns.append(f'<div class="stage"><h3>{escape(stage)}</h3>{"".join(buttons) or f"<p>{len(members)}, shown at an earlier stage</p>"}</div>')
    return "\n".join(columns), escape(f"Nothing covered yet: {', '.join(gaps)}." if gaps else "Every stage has some coverage.")

def draw_footer(data: dict) -> str:
    links = [f'<span>Article: <a href="{escape(article["link"])}" target="_blank" rel="noopener">{escape(article["title"])}</a></span>' for article in data["articles"]]
    return "\n".join([*links, f'<span>Built {escape(data["built"])}. Technique names: {escape(data["names_source"])}</span>'])

def render(data: dict, template: str) -> str:
    """Writes the overview as HTML, and the data for the demo as JSON that can't end its own script tag. Only this page's script and style may run."""
    data = {**data, "projects": projects(data)}
    text = json.dumps(data, default=asdict, ensure_ascii=False).replace("<", "\\u003c").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
    script, style = (re.search(rf"<{tag}>(.*?)</{tag}>", template, re.DOTALL)[1] for tag in ("script", "style"))
    policy = f"default-src 'none'; script-src {digest(script)}; style-src {digest(style)}; img-src data:; base-uri 'none'; form-action 'none'"
    coverage, gaps = draw_coverage(data["coverage"])
    parts = {"POLICY": policy, "PAGE": PAGE, "MAP": draw_map(data), "FIGURES": draw_figures(data), "COVERAGE": coverage, "GAPS": gaps,
             "FOOTER": draw_footer(data), "DATA": text}
    return re.sub(r"\{\{([A-Z]+)\}\}", lambda match: parts[match[1]], template)  # In one pass, so that text from the data is never filled in again

def collect(repos: Path, check_ci: bool = True) -> dict:
    names = json.loads((HERE / "attack_names.json").read_text(encoding="utf-8"))
    data = read_all(repos, names)
    data |= {"attack": read_recording(HERE / "recordings/ssh_attack.json"), "names_source": names["source"], "owner": OWNER,
             "ci": {repo: ci_status(repo) if check_ci else "unknown" for repo in REPOS}, "built": f"{datetime.now(timezone.utc):%d %B %Y}"}
    return data

def build(repos: Path, check_ci: bool = True) -> str:
    return render(collect(repos, check_ci), (HERE / "template.html").read_text(encoding="utf-8"))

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
