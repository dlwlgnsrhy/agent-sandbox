#!/bin/sh
# spec 015: a real job. Same preflight as spec 003, input read-only at /in, result printed after a marker.
python3 -c 'import sys; sys.path.insert(0, "/app"); import harness; sys.exit(harness.preflight())' || exit $?
claude -p "$(cat /in/task.md)" --bare \
  --permission-mode bypassPermissions \
  --output-format stream-json --verbose \
  --model "${CLAUDE_MODEL:?}" \
  --max-turns "${MAX_TURNS:-30}"
rc=$?
echo "---RESULT---"
head -c 40000 /tmp/result.json 2>/dev/null
exit $rc
