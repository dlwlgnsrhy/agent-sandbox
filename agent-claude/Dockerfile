# spec 004: the real harness (Claude Code, headless) in the same sandbox as spec 001.
# Build context is the repo root so the spec 003 preflight in agent/harness.py is reused as is.
FROM node:22-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends curl ca-certificates python3 \
 && rm -rf /var/lib/apt/lists/* \
 && npm install -g @anthropic-ai/claude-code@2.1.332 \
 && npm cache clean --force \
 && useradd -u 10001 -M -d /tmp -s /bin/sh agent
COPY agent/harness.py agent/serve.py agent/ask_mcp.py agent/task.md /app/
COPY agent-claude/entry.sh agent-claude/work.sh /app/
# a volume mounted here takes this owner (spec 017)
RUN mkdir /work && chown 10001:10001 /work
ENV HOME=/tmp
USER 10001
WORKDIR /tmp
ENTRYPOINT ["/bin/sh", "/app/entry.sh"]
