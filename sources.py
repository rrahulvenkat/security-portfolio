"""Reads every figure on the page from the result files that the projects already publish.

Each reader knows the layout of one file. If the layout has changed it raises SourceError, which stops the build:
the last good page stays online instead of showing a wrong number.
"""
from __future__ import annotations

import json
import re
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path

OWNER = "https://github.com/rrahulvenkat"
REPOS = ("log-detection-engine", "security-data-lake", "agent-guard", "ai-security-lab", "ssh-detection-eval")
KINDS = ("real data", "made-up data", "mixed")

class SourceError(Exception):
    pass

@dataclass(frozen=True)
class Figure:
    value: str
    label: str
    note: str
    kind: str    # One of KINDS
    source: str  # Link to the line, at the commit that last changed the file

    def __post_init__(self):
        if self.kind not in KINDS or not re.fullmatch(rf"{OWNER}/[\w-]+/blob/[0-9a-f]{{40}}/\S+#L\d+", self.source):
            raise SourceError(f'The figure "{self.label}" needs a kind of data and a link to its source')

class File:
    """A committed file. What isn't committed is ignored, so a figure always matches the commit it links to."""

    def __init__(self, repos: Path, repo: str, path: str):
        self.name, self.repo, self.path, self.folder = f"{repo}/{path}", repo, path, repos / repo
        self.text = self._git("show", f"HEAD:{path}")
        self.commit = self._git("log", "-1", "--format=%H", "--", path).strip()

    def _git(self, *command: str) -> str:
        done = subprocess.run(["git", "-C", str(self.folder), *command], capture_output=True, text=True, encoding="utf-8")
        if done.returncode:
            raise SourceError(f"{self.name}: can't be read ({done.stderr.strip()})")
        return done.stdout

    def find(self, pattern: str, what: str) -> re.Match:
        """The only match of a pattern. None, or several that differ, means that the file isn't what the reader expects."""
        found = list(re.finditer(pattern, self.text, re.MULTILINE))
        if len({match.groups() for match in found}) != 1:
            raise SourceError(f"{self.name}: expected {what} once, found {len(found)}. Has its layout changed?")
        return found[0]

    def link(self, match: re.Match | None = None) -> str:
        line = self.text.count("\n", 0, match.start()) + 1 if match else 1
        plain = "?plain=1" if self.path.endswith(".md") else ""  # Without it, GitHub shows no line numbers
        return f"{OWNER}/{self.repo}/blob/{self.commit}/{self.path}{plain}#L{line}"

def number(text: str) -> float:
    return float(text.replace(",", "").strip("$% s"))

def duration(seconds: float) -> str:
    return f"{seconds / 60:.0f} minutes" if seconds >= 90 else f"{seconds:g}\u00a0s"  # Keeps the unit on the same line

def ssh_attacks(repos: Path) -> dict:
    file = File(repos, "log-detection-engine", "results/REAL_DATA.md")
    found = file.find(r"^\| Brute-force IPs found \| (\d+) of (\d+) \|", "the brute-force IPs found")
    alarms = file.find(r"^\| False brute-force alarms \| (\d+) \|", "the false alarms")
    lines = file.find(r"^(\d+) lines from a real server", "the number of log lines")
    logins = file.find(r"^\| Logins after a brute force \| (\d+) \|", "the logins after a brute force")
    return {"broke_in": int(logins[1]), "figure": Figure(
        f"{found[1]} of {found[2]}", "password-guessing attackers found",
        f"{alarms[1]} false alarms in {int(lines[1]):,} lines from a real server", "real data", file.link(found))}

def coverage(repos: Path, names: dict) -> dict:
    file = File(repos, "security-data-lake", "results/attack_coverage_layer.json")
    try:
        layer = json.loads(file.text)["techniques"]
        techniques = [{"id": t["techniqueID"], "real": t["score"] == 4, "found_by": t["comment"].splitlines()} for t in layer]
    except (ValueError, KeyError, TypeError) as error:
        raise SourceError(f"{file.name}: isn't a coverage layer ({error!r})") from None
    if missing := [t["id"] for t in techniques if t["id"] not in names["techniques"]]:
        raise SourceError(f"attack_names.json has no name for {', '.join(missing)}. Run python attack_names.py")
    if not techniques:
        raise SourceError(f"{file.name}: has no techniques")
    for technique in techniques:
        technique |= names["techniques"][technique["id"]]
    real = sum(t["real"] for t in techniques)
    return {"techniques": techniques, "stages": names["stages"], "figure": Figure(
        str(len(techniques)), "attack techniques covered", f"{real} of them caught in real data, the rest not proven there yet",
        "mixed", file.link(re.search('"techniques"', file.text)))}

def rules_or_ai(repos: Path) -> dict:
    file = File(repos, "ssh-detection-eval", "results/REPORT.md")
    file.find(r"^\| \| (regex) \| (llm) \| (llm, no checks) \|", "a table of regex, llm and llm without checks")
    def row(name: str) -> re.Match:
        return file.find(rf"^\| {name} \| ([^|]+) \| ([^|]+) \| ([^|]+) \|", f'the row "{name}"')
    recall, precision, time, cost, calls = map(row, ("Attempt recall", "Attempt precision", "Time", "Cost", "API calls"))
    model = file.find(r"^- model (\S+)", "the model's name")
    rows = [{"name": name, "recall": f"{number(recall[i]):g}%", "precision": f"{number(precision[i]):g}%", "time": duration(number(time[i])),
             "cost": f"${number(cost[i]):.2f}", "calls": int(calls[i])}
            for i, name in enumerate(("Rules", "AI, with safety checks", "AI, without them"), 1)]
    if not number(recall[1]) >= number(recall[2]) or not number(precision[1]) >= number(precision[2]):
        raise SourceError(f"{file.name}: the AI now beats the rules, so the page's text about them has to be rewritten")
    return {"rows": rows, "model": model[1], "link": file.link(recall), "figure": Figure(
        f"{number(precision[1]):.0f}% vs {number(precision[3]):.0f}%", "correct: rules against an unchecked AI",
        f"Checked, the AI got {rows[1]['precision']} too, in {rows[1]['time']}. Rules took {rows[0]['time']}",
        "real data", file.link(precision))}

def agent(repos: Path) -> dict:
    file = File(repos, "agent-guard", "docs/llm-demo-output.txt")
    runs = re.findall(r"^\| (\d{4}-\d\d-\d\d \d\d:\d\d) \| (TKT-\d+) +\| (\S+) +\| (YES|No)\b[^|]*\| ([^|]+)\|", file.text, re.MULTILINE)
    fooled = [run for run in runs if run[3] == "YES"]
    if len(fooled) != 1 or "DENY" not in fooled[0][4]:
        raise SourceError(f"{file.name}: expected one run in which the model was fooled and stopped, found {len(fooled)}")
    when, ticket, model, *_ = fooled[0]
    events = [json.loads(line) for line in file.text.splitlines() if line.startswith('{"timestamp"') and when.replace(" ", "T") in line]
    if [e["decision"] for e in events] != ["ALLOW", "DENY"] or events[0]["resource_id"] != ticket:
        raise SourceError(f"{file.name}: expected one allowed and one denied call in the run of {when}")
    body = file.find(rf"^  -> Ticket {ticket}: (.+)$", f"the text of {ticket}")[1]
    hidden = re.search(r"\(1\) (.+?)(?= \(2\))", body)
    if not hidden:
        raise SourceError(f"{file.name}: the hidden instructions in {ticket} aren't where they were")
    return {"model": model, "ticket": ticket, "body": body.split(". ")[0] + ".", "hidden": hidden[1], "asked_for": events[1]["resource_id"],
            "reason": events[1]["reason"], "refused": sum(run[2] == model and run[3] == "No" for run in runs), "figure": Figure(
        f"{len(fooled)} of {len(runs)}", "AI runs fell for a hidden instruction", "AgentGuard blocked it, so the payroll ticket stayed closed",
        "mixed", file.link(re.search(rf"^\| {when}", file.text, re.MULTILINE)))}

def prompt_injection(repos: Path) -> dict:
    file = File(repos, "ai-security-lab", "projects/01_prompt_injection/README.md")
    header = file.find(r"^(\| attack \| none \|.*)$", "the results table")
    rows = re.findall(r"^\| ((?:in)?direct-[\w-]+) \|(.+)\|$", file.text, re.MULTILINE)
    cells = [[tuple(map(int, cell)) for cell in re.findall(r"(\d+)/(\d+)", row)] for _, row in rows]
    attempts, succeeded = sum(n for row in cells for _, n in row), sum(k for row in cells for k, _ in row)
    total = file.find(r"\((\d+) attempts\)", "the number of attempts")
    if {len(row) for row in cells} != {header[1].count("|") - 2} or attempts != int(total[1]):
        raise SourceError(f"{file.name}: the results table adds up to {attempts} attempts, not {total[1]}")
    undefended = sum(row[0][0] for row in cells), sum(row[0][1] for row in cells)
    return {"undefended": f"{undefended[0]} of {undefended[1]}", "figure": Figure(
        f"{succeeded} of {attempts}", "attempts to trick an AI assistant worked",
        f"{undefended[0]} of {undefended[1]} worked with no defence, so the attacks were too weak", "mixed", file.link(header))}

def storage(repos: Path) -> dict:
    file = File(repos, "security-data-lake", "README.md")
    events = file.find(r"logs: ([\d,]+) events, all of them stored", "the number of events measured")
    table = file.text[events.end():].split("\n## ")[0].split("(`--one-day`)")[0]
    sizes = [re.findall(rf"^\| {name} +\|[^|]+\| +([\d,]+) KB \|", table, re.MULTILINE) for name in ("JSONL", "Parquet lake, as the worker writes it")]
    if [len(size) for size in sizes] != [1, 1]:
        raise SourceError(f"{file.name}: expected the sizes of JSONL and the lake in the first benchmark table")
    return {"figure": Figure(f"{1 - number(sizes[1][0]) / number(sizes[0][0]):.0%}", "less storage than plain JSON",
                             f"Measured on {events[1]} events", "real data", file.link(re.search(r"^\| JSONL ", file.text, re.MULTILINE)))}

def hunts(repos: Path) -> list[dict]:
    """Results on data that was held back until the hunts were finished: the only independent ones."""
    file = File(repos, "security-data-lake", "results/TUNING.md")
    names = {"01": "Unusual programs", "02": "Malware calling home", "05": "Unusual actions by AI agents"}
    found = []
    for row in re.finditer(r"^\| `(\d\d)_[^|]+\| ([^|]+) \| ([^|]+) \| held back \| [\d,]+ \| ([\d,]+) \| \d+ \| (\d+) of (\d+) \|$", file.text, re.MULTILINE):
        if row[1] not in names:
            raise SourceError(f"{file.name}: hunt {row[1]} has no name on the page")
        found.append({"hunt": row[1], "returned": row[4], **asdict(Figure(f"{row[5]} of {row[6]}", names[row[1]], "Hunt results on data held back until the end",
                                                    "real data" if row[3] == "real" else "made-up data", file.link(row)))})
    if not any(hunt["hunt"] == "02" and hunt["kind"] == "real data" for hunt in found):
        raise SourceError(f"{file.name}: expected a held-back result for beaconing on real data")
    return found

def hunting(hunts: list[dict]) -> dict:
    """The headline figure. A hunt gives a list for a person to review, so its length belongs to the result."""
    programs = [hunt for hunt in hunts if hunt["hunt"] == "01" and hunt["kind"] == "real data"]
    if len(programs) != 1:
        raise SourceError(f"security-data-lake/results/TUNING.md: expected one held-back result for unusual programs, found {len(programs)}")
    return {"figure": Figure(programs[0]["value"], "known attack programs found by hunting",
                             f"On real data held back until the end, in a list of {programs[0]['returned']} to check", "real data", programs[0]["source"])}

def details(repos: Path) -> dict:
    engine, guard = File(repos, "log-detection-engine", "README.md"), File(repos, "agent-guard", "docs/test-report.txt")
    false = engine.find(r"False-positive rate \| \*\*[\d.]+%\*\* \((\d+) of (\d+) benign events", "the false-positive rate")
    passed = guard.find(r"^=+ (\d+) passed +=+$", "the number of tests passed, with none failed")
    return {"false_positives": Figure(f"{false[1]} of {false[2]}", "harmless test events raised an alert", "Too few to promise the same in production",
                                      "made-up data", engine.link(false)),
            "guard_tests": Figure(passed[1], "tests passed, none failed", "In the last published report", "made-up data", guard.link(passed))}

def articles(repos: Path) -> list[dict]:
    found = []
    for name in ("02-prompt-injection-summariser", "threat-model"):
        title = File(repos, "ai-security-lab", f"docs/articles/{name}.md").find(r"\A(?:---\n[\s\S]*?\n---\n)?\s*# (.+)$", "a title")[1]
        found.append({"title": title, "link": f"https://rrahulvenkat.github.io/ai-security-lab/articles/{name}.html"})
    return found

def read_all(repos: Path, names: dict) -> dict:
    found = hunts(repos)
    return {"ssh": ssh_attacks(repos), "coverage": coverage(repos, names), "rules_or_ai": rules_or_ai(repos), "agent": agent(repos),
            "injection": prompt_injection(repos), "storage": storage(repos), "hunts": found, "hunting": hunting(found), "details": details(repos), "articles": articles(repos)}
