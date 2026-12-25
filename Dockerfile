FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml README.md ./
COPY incident_war_room ./incident_war_room
COPY examples ./examples
RUN pip install --no-cache-dir . && useradd -m warroom && mkdir -p /data && chown warroom /data
USER warroom
ENV WAR_ROOM_PORT=8080 WAR_ROOM_AUDIT_PATH=/data/audit.jsonl
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health')"
ENTRYPOINT ["war-room", "serve", "--host", "0.0.0.0", "--audit", "/data/audit.jsonl"]
