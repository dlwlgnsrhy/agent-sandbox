# spec 005: the second real harness (OpenCode, headless) in the same sandbox as spec 001.
# OpenCode downloads its model catalog and the provider SDK (from npm) the first time it runs.
# Inside the sandbox those downloads are denied, so they are baked in here, at build time, into a
# cache that is read-only at run time. Nothing is installed while the agent runs.
FROM node:22-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends curl ca-certificates python3 \
 && rm -rf /var/lib/apt/lists/* \
 && npm install -g opencode-ai@1.19.6 \
 && npm cache clean --force \
 && useradd -u 10001 -M -d /tmp -s /bin/sh agent
ENV XDG_CACHE_HOME=/opt/oc-cache
COPY agent-opencode/warm.json /opt/warm.json
# Warm-up run: real network at build time, a dead provider address so no model is called.
RUN mkdir -p /opt/oc-cache && cd /tmp \
 && HOME=/tmp OPENCODE_CONFIG=/opt/warm.json ANTHROPIC_API_KEY=x timeout 180 opencode run "hi" >/opt/warm.log 2>&1 || true; \
    find /opt/oc-cache -maxdepth 4 | head -40 > /opt/oc-cache.list; chmod -R a+rX /opt/oc-cache; rm -rf /tmp/* /tmp/.[!.]* 2>/dev/null; true
COPY agent/harness.py agent/serve.py agent/ask_mcp.py agent/task.md /app/
COPY agent-opencode/opencode.json /app/opencode.json
COPY agent-opencode/entry.sh /app/entry.sh
# a volume mounted here takes this owner (spec 017)
RUN mkdir /work && chown 10001:10001 /work
ENV HOME=/tmp OPENCODE_CONFIG=/app/opencode.json OPENCODE_DISABLE_AUTOUPDATE=1 OPENCODE_DISABLE_MODELS_FETCH=1
USER 10001
WORKDIR /tmp
ENTRYPOINT ["/bin/sh", "/app/entry.sh"]
