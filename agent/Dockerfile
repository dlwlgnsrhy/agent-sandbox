FROM python:3.12-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends curl ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd -u 10001 -M -d /tmp -s /bin/sh agent \
 && mkdir /work && chown 10001:10001 /work
COPY harness.py serve.py ask_mcp.py task.md task-real.md task-follow.md /app/
USER 10001
WORKDIR /tmp
ENTRYPOINT ["python3", "-u", "/app/harness.py"]
