#!/bin/bash
set -u
export DISPLAY=:1 HOME=/home/kiosk
# Chromium on Linux resolves its UI locale from these variables, not --lang.
export LANG=C.UTF-8 LANGUAGE=es
PROFILE=$HOME/profile

# No VNC password: only reachable through the pod's loopback
Xtigervnc :1 -geometry 1280x800 -depth 24 -rfbport 5900 -localhost \
  -SecurityTypes None -AlwaysShared -AcceptSetDesktopSize &
for _ in $(seq 50); do [ -S /tmp/.X11-unix/X1 ] && break; sleep 0.1; done
[ -S /tmp/.X11-unix/X1 ] || { echo "X server did not start" >&2; exit 1; }
openbox --config-file /etc/kiosk-openbox.xml &

stopping=0
chrome=
# Let Chromium exit cleanly so the session is flushed to disk
trap 'stopping=1; kill -TERM "$chrome" 2>/dev/null' TERM INT

while [ "$stopping" = 0 ]; do
  # Stale locks from a previous container would block the profile
  rm -f "$PROFILE"/Singleton*
  chromium --user-data-dir="$PROFILE" --password-store=basic \
    --accept-lang=es-ES,es \
    --no-first-run --noerrdialogs --disable-session-crashed-bubble \
    --disable-gpu --load-extension=/opt/tabguard --kiosk --app=https://web.whatsapp.com &
  chrome=$!
  wait "$chrome"
  [ "$stopping" = 0 ] && sleep 2
done
wait "$chrome" 2>/dev/null
