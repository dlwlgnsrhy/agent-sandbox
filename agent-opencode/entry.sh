#!/bin/sh
# spec 003 first: refuse to start if this container can reach outside directly.
python3 -c 'import sys; sys.path.insert(0, "/app"); import harness; sys.exit(harness.preflight())' || exit $?
# The harness runs whatever the model asks (bash: allow). Protection comes only from the sandbox around it.
exec opencode run --print-logs --log-level WARN "${TASK:-$(cat /app/task.md)}" </dev/null   # opencode run also reads piped stdin; give it none
