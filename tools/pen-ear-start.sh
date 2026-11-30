#!/bin/sh
# Idempotent start for the PEN ear (see pen-ear.py). Safe to run
# repeatedly: a live pid in the pidfile means it is already running.
# Same pattern as the whisper spool watcher's start script.
PIDFILE="$HOME/pen-ear/ear.pid"
LOG="$HOME/pen-ear/ear.log"
if [ -f "$PIDFILE" ]; then
  pid=$(cat "$PIDFILE" 2>/dev/null || true)
  if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
    echo "pen-ear already running (pid $pid)"
    exit 0
  fi
fi
cd "$HOME/pen-ear" || exit 1
nohup python3 "$HOME/pen-ear/pen-ear.py" >> "$LOG" 2>&1 &
echo $! > "$PIDFILE"
echo "pen-ear started (pid $!)"
