#!/bin/bash
set -euo pipefail

# If a snort.lua exists in the shared volume, copy it to /etc/snort for snort to read
if [ -f /var/log/snort/snort.lua ]; then
  cp /var/log/snort/snort.lua /etc/snort/snort.lua
fi

exec python3 app.py
