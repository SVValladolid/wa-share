#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"

podman build -t wa-kiosk kiosk
podman build -t wa-web web

podman pod rm -f wa-poc 2>/dev/null || true
podman pod create --name wa-poc --shm-size=1g -p 127.0.0.1:6080:6080
podman run -d --pod wa-poc --name wa-kiosk --init --stop-timeout=30 \
  -v wa-profile:/home/kiosk/profile \
  -v wa-downloads:/home/kiosk/downloads wa-kiosk
podman run -d --pod wa-poc --name wa-web \
  -v wa-downloads:/usr/share/novnc/downloads:ro wa-web

echo "Open http://localhost:6080/poc.html"
