#!/usr/bin/env python3
"""Zero-dependency HTTP webhook sink for proving Oddleaf end-to-end alert delivery."""

from __future__ import annotations

import collections
import datetime
import json
import os
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(os.environ.get("WEBHOOK_PORT", "8099"))
LOG_PATH = os.environ.get("WEBHOOK_LOG_PATH", "/data/webhooks.ndjson")
MAX_MEMORY_ITEMS = int(os.environ.get("WEBHOOK_MAX_ITEMS", "5000"))

_LOCK = threading.Lock()
_WEBHOOKS: collections.deque[dict] = collections.deque(maxlen=MAX_MEMORY_ITEMS)
_TOTAL_RECEIVED = 0


def _ensure_log_dir() -> None:
    parent = os.path.dirname(LOG_PATH)
    if parent:
        os.makedirs(parent, exist_ok=True)


def _load_existing() -> None:
    global _TOTAL_RECEIVED
    if not LOG_PATH or not os.path.exists(LOG_PATH):
        return
    try:
        with open(LOG_PATH, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                    _WEBHOOKS.append(entry)
                    _TOTAL_RECEIVED += 1
                except json.JSONDecodeError:
                    continue
    except OSError:
        pass


class WebhookSinkHandler(BaseHTTPRequestHandler):
    server_version = "OddleafWebhookSink/1.0"

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        # Keep container logs clean and structured
        pass

    def _send_json(self, status: int, payload: dict) -> None:
        raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/healthz":
            with _LOCK:
                count = _TOTAL_RECEIVED
                buffered = len(_WEBHOOKS)
            self._send_json(200, {"status": "ok", "received": count, "buffered": buffered})
            return

        if parsed.path == "/webhooks":
            qs = urllib.parse.parse_qs(parsed.query)
            service_filter = qs.get("service", [None])[0]
            limit_raw = qs.get("limit", [None])[0]
            limit = None
            if limit_raw is not None:
                try:
                    limit = max(0, int(limit_raw))
                except ValueError:
                    self._send_json(400, {"error": "invalid limit"})
                    return

            with _LOCK:
                items = list(_WEBHOOKS)
                total = _TOTAL_RECEIVED

            if service_filter:
                items = [
                    item
                    for item in items
                    if isinstance(item.get("payload"), dict)
                    and item["payload"].get("service") == service_filter
                ]
            if limit is not None:
                items = items[-limit:] if limit > 0 else []

            self._send_json(
                200,
                {
                    "count": len(items),
                    "total_received": total,
                    "webhooks": items,
                },
            )
            return

        self._send_json(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        global _TOTAL_RECEIVED
        parsed = urllib.parse.urlparse(self.path)

        if parsed.path == "/reset":
            with _LOCK:
                _WEBHOOKS.clear()
                _TOTAL_RECEIVED = 0
                if LOG_PATH:
                    try:
                        _ensure_log_dir()
                        with open(LOG_PATH, "w", encoding="utf-8"):
                            pass
                    except OSError:
                        pass
            self._send_json(200, {"status": "reset"})
            return

        if parsed.path != "/webhook":
            self._send_json(404, {"error": "not found"})
            return

        try:
            content_length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            content_length = 0

        body = self.rfile.read(max(0, min(content_length, 4 * 1024 * 1024)))
        try:
            payload = json.loads(body.decode("utf-8")) if body else {}
        except (UnicodeDecodeError, json.JSONDecodeError):
            payload = {"raw": body.decode("utf-8", errors="replace")}

        record = {
            "received_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "remote_addr": self.client_address[0],
            "payload": payload,
        }

        with _LOCK:
            _WEBHOOKS.append(record)
            _TOTAL_RECEIVED += 1
            count = _TOTAL_RECEIVED
            if LOG_PATH:
                try:
                    _ensure_log_dir()
                    with open(LOG_PATH, "a", encoding="utf-8") as fh:
                        fh.write(json.dumps(record, separators=(",", ":")) + "\n")
                except OSError:
                    pass

        self._send_json(202, {"status": "received", "count": count})

    def do_DELETE(self) -> None:  # noqa: N802
        global _TOTAL_RECEIVED
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/webhooks":
            with _LOCK:
                _WEBHOOKS.clear()
                _TOTAL_RECEIVED = 0
                if LOG_PATH:
                    try:
                        _ensure_log_dir()
                        with open(LOG_PATH, "w", encoding="utf-8"):
                            pass
                    except OSError:
                        pass
            self._send_json(200, {"status": "cleared"})
            return
        self._send_json(404, {"error": "not found"})


def main() -> None:
    _ensure_log_dir()
    _load_existing()
    server = ThreadingHTTPServer(("0.0.0.0", PORT), WebhookSinkHandler)
    print(f"[webhook-sink] listening on 0.0.0.0:{PORT}, log={LOG_PATH}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
