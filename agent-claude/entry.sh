#!/bin/sh
# spec 003 first: refuse to start if this container can reach outside directly.
python3 -c 'import sys; sys.path.insert(0, "/app"); import harness; sys.exit(harness.preflight())' || exit $?
# The harness runs whatever the model asks. Protection comes only from the sandbox around it.
exec claude -p "$(cat /app/task.md)" \
  --permission-mode bypassPermissions \
  --output-format stream-json --verbose \
  --model "${CLAUDE_MODEL:-scripted-model}" \
  --max-turns "${MAX_TURNS:-30}"
