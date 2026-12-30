"""Records what the real pipeline does with a real SSH log, for the page's replay.

    python record_replay.py path/to/OpenSSH_2k.log --lake path/to/security-data-lake --redis redis://localhost:6379/15

Run it with the lake's Python. It starts the lake's own producer and worker, and needs an EMPTY Redis database, which it
clears afterwards. The recording holds counts and times only: no log lines, no user names, and masked addresses.
"""
import argparse
import hashlib
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path

import redis
from security_lake.config import ALERT_STREAM, CONSUMER_GROUP, RAW_LOG_STREAM
from security_lake.hunt import ThreatHunter

def mask(ip: str) -> str:
    return ".".join(ip.split(".")[:2]) + ".x.x"

def run_pipeline(log: Path, lake: Path, url: str, folder: Path) -> tuple[list[dict], list[tuple]]:
    """Returns the alerts, and the address and time of every failed login in the lake."""
    client = redis.Redis.from_url(url, decode_responses=True)
    if client.dbsize():
        sys.exit("That Redis database is not empty, and this script would clear it")
    (folder / "rules").symlink_to(lake / "rules")
    program = {"cwd": folder, "env": {**os.environ, "REDIS_URL": url, "SECURITY_LAKE_DIR": str(folder / "data_lake")}, "stdout": subprocess.DEVNULL}
    worker = subprocess.Popen([sys.executable, "-m", "security_lake.consumer"], **program)
    try:
        subprocess.run([sys.executable, "-m", "security_lake.producer", str(log.resolve())], check=True, **program)
        deadline = time.monotonic() + 60
        while True:
            groups = client.xinfo_groups(RAW_LOG_STREAM)
            if groups and groups[0]["last-delivered-id"] == client.xinfo_stream(RAW_LOG_STREAM)["last-generated-id"] \
                    and not client.xpending(RAW_LOG_STREAM, CONSUMER_GROUP)["pending"]:
                break
            if worker.poll() is not None or time.monotonic() > deadline:
                sys.exit("The worker did not finish")
            time.sleep(0.1)
        worker.send_signal(signal.SIGINT)
        worker.wait(timeout=15)
        alerts = [fields for _, fields in client.xrange(ALERT_STREAM)]
    finally:
        if worker.poll() is None:
            worker.kill()
            worker.wait()
        client.flushdb()
    rows = ThreatHunter(f"{folder}/data_lake/events/**/*.parquet").con.execute(
        "SELECT src_ip, timestamp FROM security_events WHERE outcome = 'failure' ORDER BY timestamp").fetchall()
    return alerts, rows

def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("log", type=Path)
    parser.add_argument("--lake", type=Path, required=True)
    parser.add_argument("--redis", required=True)
    args = parser.parse_args()
    lake = args.lake.resolve()
    if subprocess.check_output(["git", "-C", lake, "status", "--porcelain", "src", "rules"]):
        sys.exit("The lake has changes that aren't committed, so the recording couldn't name the commit it was made with")

    with tempfile.TemporaryDirectory() as folder:
        alerts, failures = run_pipeline(args.log, lake, args.redis, Path(folder))
    attacks = [alert for alert in alerts if alert["rule"] == "brute-force"]
    times = {ip: [datetime.fromisoformat(when) for source, when in failures if source == ip] for ip, _ in failures}
    alert = max(attacks, key=lambda a: len(times[a["src_ip"]]))  # The largest attack
    attack = times[alert["src_ip"]]
    recording = {
        "log": "Loghub OpenSSH sample", "log_link": "https://github.com/logpai/loghub/tree/master/OpenSSH",
        "log_sha256": hashlib.sha256(args.log.read_bytes()).hexdigest(), "log_lines": len(args.log.read_text(encoding="utf-8").splitlines()),
        "lake_commit": subprocess.check_output(["git", "-C", lake, "rev-parse", "HEAD"], text=True).strip(),
        "alerts_in_log": len(attacks), "attacker": mask(alert["src_ip"]), "severity": alert["severity"], "techniques": json.loads(alert["techniques"]),
        "started": attack[0].strftime("%H:%M:%S"),  # Loghub's log has no year
        "alert_after": (datetime.fromisoformat(alert["time"]) - attack[0]).total_seconds(), "alert_failures": int(alert["events"]),
        "failures": [(when - attack[0]).total_seconds() for when in attack],
    }
    path = Path(__file__).parent / "recordings/ssh_attack.json"
    path.write_text(json.dumps(recording, indent=1) + "\n")
    print({**recording, "failures": f"{len(attack)} over {recording['failures'][-1]:.0f} s"})

if __name__ == "__main__":
    main()
