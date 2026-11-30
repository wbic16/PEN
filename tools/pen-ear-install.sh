#!/bin/sh
# pen-ear-install.sh — run ON a ranch node. Installs the PEN ear from
# the distribution staged on the fleet's shared volume and starts it.
# Idempotent: safe to re-run (refreshes the code, keeps a live ear).
set -eu
DIST=${PEN_EAR_DIST:-/mnt/mirrorborn/shared/pen-ear-dist}
if [ ! -f "$DIST/pen-ear.py" ]; then
  echo "pen-ear-install: dist not found at $DIST (shared mount?)" >&2
  exit 1
fi
mkdir -p "$HOME/pen-ear"
cp "$DIST/pen-ear.py" "$HOME/pen-ear/pen-ear.py"
cp "$DIST/pen-ear-start.sh" "$HOME/pen-ear/start-ear.sh"
chmod +x "$HOME/pen-ear/pen-ear.py" "$HOME/pen-ear/start-ear.sh"
# survive reboots the way the fleet's other nohup daemons do: @reboot
if command -v crontab >/dev/null 2>&1; then
  line="@reboot $HOME/pen-ear/start-ear.sh >/dev/null 2>&1"
  if ! crontab -l 2>/dev/null | grep -Fq "pen-ear/start-ear.sh"; then
    ( crontab -l 2>/dev/null; echo "$line" ) | crontab -
    echo "pen-ear: @reboot crontab entry added"
  fi
fi
"$HOME/pen-ear/start-ear.sh"
sleep 2
python3 -c "import ast; ast.parse(open('$HOME/pen-ear/pen-ear.py').read())" \
  && echo "pen-ear: code parses"
echo "pen-ear installed on $(hostname | cut -d. -f1)"
