# Security Portfolio

One page that shows how five security projects connect and what they achieved, with a demo that takes about five minutes.

**Page:** https://rrahulvenkat.github.io/security-portfolio/

- **Overview:** the projects, six headline figures, and the attack techniques covered
- **Demo:** six steps for a live audience, with two replays. [`DEMO.md`](DEMO.md) has the script and likely questions
- **Without JavaScript:** the overview still shows everything; only the demo and the details need it
- **Works offline:** it is one file that loads nothing from elsewhere

## Where the figures come from

[`sources.py`](sources.py) reads them from result files that the projects publish. Each figure links to its line, at the commit that last changed the file, and says whether it rests on real data, made-up data or a mix.

| Project | Files |
|---|---|
| [log-detection-engine](https://github.com/rrahulvenkat/log-detection-engine) | `results/REAL_DATA.md`, `README.md` |
| [security-data-lake](https://github.com/rrahulvenkat/security-data-lake) | `results/attack_coverage_layer.json`, `results/TUNING.md`, `README.md` |
| [agent-guard](https://github.com/rrahulvenkat/agent-guard) | `docs/llm-demo-output.txt`, `docs/test-report.txt` |
| [ai-security-lab](https://github.com/rrahulvenkat/ai-security-lab) | `projects/01_prompt_injection/README.md` |
| [ssh-detection-eval](https://github.com/rrahulvenkat/ssh-detection-eval) | `results/REPORT.md` |

GitHub Actions rebuilds the page on every push and once a day. If a file is missing or its layout has changed, the build stops with a message that names it, and the last good page stays online.

The sentences around the figures are written by hand. If a result changes a lot, check that [`template.html`](template.html) and `DEMO.md` still fit it.

## Build it

It needs Python 3.10 or newer, and nothing else:

```bash
python build.py              # Clones the projects into .repos/ and writes site/index.html
python build.py --repos ..   # Uses clones you already have, at their current commits
python preview.py            # Optional: the picture shown with links to the page. Needs Playwright
```

To test it:

```bash
pip install pytest playwright && playwright install chromium
pytest
```

## The replays

- **The attack** is [`recordings/ssh_attack.json`](recordings/ssh_attack.json): what the data lake's producer and worker made of the [Loghub OpenSSH sample](https://github.com/logpai/loghub/tree/master/OpenSSH), a log from a real server. It holds counts and times, with the attacker's address masked. The first seconds play at real speed, the rest faster.
- **The AI agent** comes from AgentGuard's published run with a real model and made-up tickets.

To record the attack again, use the data lake's Python and an empty Redis database, which the script clears afterwards:

```bash
../security-data-lake/.venv/bin/python record_replay.py path/to/OpenSSH_2k.log --lake ../security-data-lake --redis redis://localhost:6379/15
```

If the build reports a technique without a name, run `python attack_names.py ../security-data-lake`.

## Known limits

- **Times in the attack replay are the log's own.** They don't show how fast the system is.
- **Techniques appear once**, at the first stage they belong to. Clicking one lists all its stages.
- **GitHub pauses the daily build** after 60 days without activity in this repository.
- **The status of a project's tests** is the one at the last build.

Technique names and stages are from [MITRE ATT&CK](https://attack.mitre.org/). © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.
