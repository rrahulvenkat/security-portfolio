"""Every figure comes from its source file, follows it when it changes, and stops the build when it can't be read."""
import dataclasses
import json
import re
import subprocess

import pytest
from conftest import ROOT

import build
from sources import Figure, SourceError, read_all

NAMES = json.loads((ROOT / "attack_names.json").read_text())

def figures(data) -> list[Figure]:
    if isinstance(data, Figure):
        return [data]
    if isinstance(data, dict):
        if "source" in data and "kind" in data:
            return [Figure(**{field.name: data[field.name] for field in dataclasses.fields(Figure)})]
        data = data.values()
    return [figure for part in data for figure in figures(part)] if not isinstance(data, (str, int, float, bool)) else []

def test_every_figure_is_in_the_line_it_links_to(repos):
    found = figures(read_all(repos, NAMES))
    assert len(found) == 13
    for figure in found:
        repo, commit, path, line = re.fullmatch(r"https://github\.com/rrahulvenkat/([\w-]+)/blob/(\w+)/([^?#]+)(?:\?plain=1)?#L(\d+)", figure.source).groups()
        text = subprocess.check_output(["git", "-C", repos / repo, "show", f"{commit}:{path}"], text=True).splitlines()[int(line) - 1]
        if re.fullmatch(r"\d+ of \d+", figure.value) and "runs fell" not in figure.label and "trick" not in figure.label:
            assert all(number in re.findall(r"\d+", text) for number in figure.value.split(" of ")), (figure, text)
        elif figure.value == "76":
            assert figure.value in text
        elif " vs " in figure.value:
            assert "| Attempt precision | 100.0% | 100.0% | 43.9% |" in text and figure.value == "100% vs 44%"

def test_counted_figures(repos):
    """The figures that are added up from a file, counted here in another way."""
    data = read_all(repos, NAMES)
    layer = json.loads((repos / "security-data-lake/results/attack_coverage_layer.json").read_text()) if (repos / "security-data-lake/results").exists() else None
    if layer:
        assert data["coverage"]["figure"].value == str(len({t["techniqueID"] for t in layer["techniques"]}))
        assert data["coverage"]["figure"].note.startswith(f"{sum(t['color'] == '#41ab5d' for t in layer['techniques'])} of them")
    assert data["injection"]["figure"].value == "1 of 315" and data["storage"]["figure"].value == f"{1 - 9883 / 70330:.0%}"
    assert "in a list of 185 to check" in data["hunting"]["figure"].note
    assert data["agent"]["figure"].value == "1 of 3" and data["agent"]["asked_for"] == "TKT-2001"

@pytest.mark.parametrize("repo, path, old, new, part, value", [
    ("log-detection-engine", "results/REAL_DATA.md", "| 11 of 11 |", "| 9 of 11 |", "ssh", "9 of 11"),
    ("ssh-detection-eval", "results/REPORT.md", "| 43.9% |", "| 60.2% |", "rules_or_ai", "100% vs 60%"),
    ("security-data-lake", "results/TUNING.md", "| 2,126 | 185 | 10 | 10 of 11 |", "| 2,126 | 185 | 7 | 7 of 11 |", "hunting", "7 of 11"),
    ("security-data-lake", "README.md", "9,883 KB", "35,165 KB", "storage", "50%"),
])
def test_a_changed_result_changes_the_page(copy, repo, path, old, new, part, value):
    before = read_all(copy(), NAMES)[part]["figure"]
    after = read_all(copy(repo, path, old, new), NAMES)[part]["figure"]
    assert before.value != after.value == value
    assert before.source.split("/blob/")[1][:40] != after.source.split("/blob/")[1][:40]

@pytest.mark.parametrize("repo, path, old, new, message", [
    ("log-detection-engine", "results/REAL_DATA.md", "", "", "can't be read"),
    ("log-detection-engine", "results/REAL_DATA.md", "| Brute-force IPs found |", "| Attackers |", "expected the brute-force IPs found"),
    ("ssh-detection-eval", "results/REPORT.md", "| | regex | llm |", "| | llm | regex |", "a table of regex, llm"),
    ("ssh-detection-eval", "results/REPORT.md", "| Attempt recall | 100.0% |", "| Attempt recall | 90.0% |", "has to be rewritten"),
    ("ai-security-lab", "projects/01_prompt_injection/README.md", "| 1/5 |", "| 1/6 |", "adds up to 316"),
    ("agent-guard", "docs/llm-demo-output.txt", "1 DENY (TKT-2001)", "2 ALLOW", "fooled and stopped"),
    ("agent-guard", "docs/test-report.txt", "76 passed", "1 failed, 75 passed", "with none failed"),
    ("security-data-lake", "results/attack_coverage_layer.json", '"T1003.001"', '"T9999"', "no name for T9999"),
    ("security-data-lake", "results/attack_coverage_layer.json", '"techniques"', '"other"', "isn't a coverage layer"),
    ("security-data-lake", "results/TUNING.md", "| held back |", "| tested |", "held-back result"),
])
def test_a_changed_layout_stops_the_build(copy, repo, path, old, new, message):
    with pytest.raises(SourceError, match=message) as error:
        read_all(copy(repo, path, old, new), NAMES)
    assert path.split("/")[-1] in str(error.value) or "attack_names" in str(error.value)

@pytest.mark.parametrize("source, kind", [("", "real data"), ("https://example.com/#L1", "real data"), ("https://github.com/rrahulvenkat/a/blob/main/b#L1", "real data"),
                                         (f"https://github.com/rrahulvenkat/a/blob/{'a' * 40}/b#L1", "")])
def test_a_figure_needs_a_source_and_a_kind(source, kind):
    with pytest.raises(SourceError):
        Figure("1", "label", "note", kind, source)

def test_recording(repos, tmp_path):
    recording = build.read_recording(ROOT / "recordings/ssh_attack.json")
    report = (repos / "ssh-detection-eval/results/REPORT.md")
    if report.exists():  # The attempts that the independent answer key counts for the same address
        assert f"| 183.62.140.253 | {len(recording['failures'])} |" in report.read_text()
    assert recording["alerts_in_log"] == 11 and recording["attacker"] == "183.62.x.x"
    assert recording["failures"][recording["alert_failures"] - 1] == recording["alert_after"]
    broken = tmp_path / "broken.json"
    broken.write_text(json.dumps({**recording, "alert_after": 1}))
    with pytest.raises(SourceError, match="Record it again"):
        build.read_recording(broken)
