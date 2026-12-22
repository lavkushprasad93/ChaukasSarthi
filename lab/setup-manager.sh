#!/bin/bash
# Runs on the Debian machine: installs the Wazuh manager from /var/tmp/wazuh-manager.deb, without
# internet, and makes it keep every event instead of only its own alerts.
set -euo pipefail

if [ ! -f /swapfile ]; then
  fallocate -l 1500M /swapfile
  chmod 600 /swapfile
  mkswap -q /swapfile
  swapon /swapfile
  echo "/swapfile none swap sw 0 0" >> /etc/fstab
fi

dpkg -s wazuh-manager >/dev/null 2>&1 || dpkg -i /var/tmp/wazuh-manager.deb

config=/var/ossec/etc/ossec.conf
sed -i 's|<logall_json>no</logall_json>|<logall_json>yes</logall_json>|' "$config"
# These modules need the internet or the indexer, or only look at this machine.
python3 - "$config" <<'EOF'
import re
import sys

path = sys.argv[1]
text = open(path).read()
for block in ("vulnerability-detection", "indexer", "sca", "rootcheck", "syscheck"):
    text = re.sub(
        rf"(<{block}>.*?<(?:enabled|disabled)>)(yes|no)(</)",
        lambda m: m[1] + ("no" if "<enabled>" in m[1] else "yes") + m[3],
        text,
        count=1,
        flags=re.DOTALL,
    )
open(path, "w").write(text)
EOF

# The service gives up after 45 seconds, which is too short for a small virtual machine.
mkdir -p /etc/systemd/system/wazuh-manager.service.d
printf '[Service]\nTimeoutStartSec=900\n' > /etc/systemd/system/wazuh-manager.service.d/slow.conf
systemctl daemon-reload
systemctl enable -q wazuh-manager
systemctl restart wazuh-manager
/var/ossec/bin/wazuh-control status | grep "is running"
/var/ossec/bin/wazuh-control info
free -m
