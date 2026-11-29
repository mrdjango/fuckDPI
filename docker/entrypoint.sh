#!/bin/sh
set -eu
if [ "${1:-}" != packet ]; then
  exec nulldpi "$@"
fi
shift
# Packet mode is opt-in and operates on the container's network namespace.
nulldpi start --mode packet "$@"
pid_file="${XDG_STATE_HOME}/nulldpi/pid"
engine_pid=$(cat "$pid_file")
cleanup() { trap - TERM INT; nulldpi stop; }
trap 'cleanup; exit 0' TERM INT
while kill -0 "$engine_pid" 2>/dev/null; do
  sleep 1 &
  wait $! || true
done
cleanup
exit 1
