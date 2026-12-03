# Test doubles only: a scripted LLM provider and request-recording sinks.
FROM python:3.12-slim
RUN useradd -u 10002 -M -s /usr/sbin/nologin mock
COPY llm.py sink.py /app/
USER 10002
