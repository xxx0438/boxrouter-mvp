# BoxRouter v1.0 — Multi-Role Production Image (api | worker | all-in-one)
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    BOXROUTER_ROLE=all-in-one \
    BOXROUTER_HOST=0.0.0.0 \
    BOXROUTER_PORT=8080 \
    BOXROUTER_DB_PATH=/data/boxrouter_control_plane.db

WORKDIR /app

COPY pyproject.toml README.md ./
COPY config ./config
COPY boxrouter ./boxrouter

RUN pip install --no-cache-dir . && \
    useradd -r -u 10001 -m boxrouter && \
    mkdir -p /data && chown -R boxrouter:boxrouter /data /app

USER boxrouter
EXPOSE 8080

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
  CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=3)" || exit 1

ENTRYPOINT ["sh", "-c", "if [ \"$BOXROUTER_ROLE\" = \"worker\" ]; then exec boxrouter worker --db-path \"$BOXROUTER_DB_PATH\" --workers \"${BOXROUTER_WORKERS:-4}\"; else exec boxrouter serve --host \"$BOXROUTER_HOST\" --port \"$BOXROUTER_PORT\" --mode \"$BOXROUTER_ROLE\" --db-path \"$BOXROUTER_DB_PATH\"; fi"]
