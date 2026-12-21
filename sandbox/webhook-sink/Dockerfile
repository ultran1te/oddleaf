FROM python:3.13-alpine

WORKDIR /app
COPY server.py /app/server.py

ENV WEBHOOK_PORT=8099 \
    WEBHOOK_LOG_PATH=/data/webhooks.ndjson \
    PYTHONUNBUFFERED=1

RUN mkdir -p /data && chown 65532:65532 /data
USER 65532:65532

EXPOSE 8099

CMD ["python3", "/app/server.py"]
