#!/bin/bash
# Copies the results of the lab into data/lab: what ran when, and the Windows events that the Wazuh
# manager stored from the start of the first run, which leaves out the task that starts the runs.
# Run it where vms.sh runs, from the repository.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$here/../data/lab
mkdir -p "$out"

python3 "$here/windows.py" 'Get-Content C:\lab\runs.csv' | tr -d '\r' > "$out/runs.csv"
first=$(sed -n 2p "$out/runs.csv" | python3 -c 'import csv, sys; print(next(csv.reader(sys.stdin))[4])')
ssh -i /var/lib/sarthi-lab/key -o LogLevel=ERROR lab@192.168.56.20 \
  'sudo cat /var/ossec/logs/archives/archives.json' |
  python3 -c '
import json, sys
from datetime import datetime
first = datetime.fromisoformat(sys.argv[1])
kept = broken = 0
for line in sys.stdin:
    try:
        record = json.loads(line)
    except ValueError:  # The line that the manager is still writing.
        broken += 1
        continue
    win = record.get("data", {}).get("win")
    # A few records keep only a message. They count as unreadable in the results.
    time = win and (win["system"].get("systemTime") or record["timestamp"])
    if win and datetime.fromisoformat(time) >= first:
        sys.stdout.write(line)
        kept += 1
print(kept, "Windows events,", broken, "incomplete lines left out", file=sys.stderr)
' "$first" | gzip -n -9 > "$out/archives.json.gz"
ls -l "$out"
