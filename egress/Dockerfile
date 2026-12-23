FROM python:3.12-slim
RUN useradd -u 10001 -M -s /usr/sbin/nologin egress \
 && mkdir /audit && chown 10001:10001 /audit
COPY proxy.py links.py /app/
USER 10001
ENTRYPOINT ["python3", "-u", "/app/proxy.py"]
