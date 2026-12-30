"""Writes attack_names.json: the name and attack stages of each technique in the lake's coverage layer.

    python attack_names.py path/to/security-data-lake

Run it when the build reports a technique without a name. It downloads about 50 MB from MITRE.
"""
import json
import sys
import urllib.request
from pathlib import Path

URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"

def main(lake: Path) -> None:
    wanted = {t["techniqueID"] for t in json.loads((lake / "results/attack_coverage_layer.json").read_text())["techniques"]}
    with urllib.request.urlopen(URL) as response:
        objects = json.load(response)["objects"]
    version = next(o["x_mitre_version"] for o in objects if o["type"] == "x-mitre-collection")
    tactics = {o["id"]: o for o in objects if o["type"] == "x-mitre-tactic"}
    matrix = next(o for o in objects if o["type"] == "x-mitre-matrix")
    stages = {tactics[t]["x_mitre_shortname"]: tactics[t]["name"] for t in matrix["tactic_refs"]}
    techniques = {}
    for o in objects:
        if o["type"] == "attack-pattern" and not o.get("revoked"):
            id = next(r["external_id"] for r in o["external_references"] if r["source_name"] == "mitre-attack")
            if id in wanted:
                phases = {p["phase_name"] for p in o["kill_chain_phases"]}
                techniques[id] = {"name": o["name"], "stages": [name for key, name in stages.items() if key in phases]}
    if missing := wanted - techniques.keys():
        sys.exit(f"MITRE's data doesn't have {', '.join(sorted(missing))}")
    names = {"source": f"MITRE ATT&CK {version}", "stages": list(stages.values()), "techniques": dict(sorted(techniques.items()))}
    Path("attack_names.json").write_text(json.dumps(names, indent=1) + "\n")

if __name__ == "__main__":
    main(Path(sys.argv[1]))
