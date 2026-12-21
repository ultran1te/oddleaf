"""Emit-only AlertEvent sink: NDJSON file log, in-memory ring buffer, and async webhooks.

Delivery paths:
1. Appends NDJSON line to ODDLEAF_ALERT_LOG_PATH (default /data/alerts.ndjson).
2. Stores recent AlertEvent objects in a bounded ring buffer (default 2000).
3. Dispatches non-blocking async HTTP POST webhooks to ODDLEAF_WEBHOOK_URLS (comma-separated,
   2.0s timeout, retry-free best-effort delivery).
"""

from __future__ import annotations

import asyncio
import logging
import os
from collections import deque
from pathlib import Path

import httpx

from oddleaf_engine.schemas import AlertEvent

logger = logging.getLogger("oddleaf_engine.emitter")


def parse_webhook_urls(raw: str | None) -> list[str]:
    if not raw:
        return []
    return [u.strip() for u in raw.split(",") if u.strip()]


class AlertEmitter:
    """Strictly emit-only alert publisher (NDJSON + ring buffer + async webhooks)."""

    def __init__(
        self,
        log_path: str | Path | None = None,
        webhook_urls: list[str] | None = None,
        ring_buffer_size: int = 2000,
        webhook_timeout_s: float = 2.0,
        log_to_stdout: bool = False,
    ) -> None:
        env_log_path = os.environ.get("ODDLEAF_ALERT_LOG_PATH", "/data/alerts.ndjson")
        self.log_path = Path(log_path) if log_path is not None else Path(env_log_path)
        self.webhook_urls: list[str] = (
            list(webhook_urls)
            if webhook_urls is not None
            else parse_webhook_urls(os.environ.get("ODDLEAF_WEBHOOK_URLS"))
        )
        self.ring_buffer_size = ring_buffer_size
        self.webhook_timeout_s = webhook_timeout_s
        self.log_to_stdout = log_to_stdout

        self._buffer: deque[AlertEvent] = deque(maxlen=ring_buffer_size)
        self._client: httpx.AsyncClient | None = None
        self._pending_tasks: set[asyncio.Task[None]] = set()

        self.total_emitted: int = 0
        self.webhook_success: int = 0
        self.webhook_errors: int = 0
        self.file_write_errors: int = 0
        self._file_disabled: bool = False

    async def start(self) -> None:
        if self._client is None:
            self._client = httpx.AsyncClient(timeout=self.webhook_timeout_s)

    async def close(self) -> None:
        if self._pending_tasks:
            await asyncio.gather(*list(self._pending_tasks), return_exceptions=True)
            self._pending_tasks.clear()
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    def reset(self, truncate_log: bool = False) -> None:
        self._buffer.clear()
        self.total_emitted = 0
        self.webhook_success = 0
        self.webhook_errors = 0
        if truncate_log and not self._file_disabled:
            try:
                if self.log_path.exists():
                    self.log_path.write_text("", encoding="utf-8")
            except OSError:
                self.file_write_errors += 1

    def _append_ndjson(self, alert: AlertEvent) -> None:
        if self._file_disabled:
            return
        try:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            with self.log_path.open("a", encoding="utf-8") as fh:
                fh.write(alert.model_dump_json() + "\n")
        except OSError as exc:
            self.file_write_errors += 1
            self._file_disabled = True
            logger.warning("Disabling alert NDJSON file writes (%s): %s", self.log_path, exc)

    async def _post_webhook(self, url: str, payload: dict[str, object]) -> None:
        client = self._client
        owned = False
        if client is None:
            client = httpx.AsyncClient(timeout=self.webhook_timeout_s)
            owned = True
        try:
            resp = await client.post(url, json=payload)
            if 200 <= resp.status_code < 300:
                self.webhook_success += 1
            else:
                self.webhook_errors += 1
                logger.warning("Webhook %s returned HTTP %s", url, resp.status_code)
        except Exception as exc:
            self.webhook_errors += 1
            logger.warning("Webhook delivery to %s failed: %s", url, exc)
        finally:
            if owned:
                await client.aclose()

    def emit(self, alert: AlertEvent) -> None:
        """Record alert in ring buffer, append NDJSON, and fan out non-blocking webhooks."""
        self._buffer.append(alert)
        self.total_emitted += 1
        self._append_ndjson(alert)

        if self.log_to_stdout:
            logger.info("ALERT %s", alert.model_dump_json())

        if not self.webhook_urls:
            return

        payload = alert.model_dump(mode="json")
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            # No running event loop (e.g. synchronous unit test)
            return

        for url in self.webhook_urls:
            task = loop.create_task(self._post_webhook(url, payload))
            self._pending_tasks.add(task)
            task.add_done_callback(self._pending_tasks.discard)

    async def flush_webhooks(self) -> None:
        """Await any currently in-flight webhook tasks (useful for tests/shutdown)."""
        if self._pending_tasks:
            await asyncio.gather(*list(self._pending_tasks), return_exceptions=True)

    def query_events(
        self,
        service: str | None = None,
        actor_id: str | None = None,
        severity: str | None = None,
        category: str | None = None,
        since_ms: int | None = None,
        limit: int = 200,
    ) -> list[AlertEvent]:
        """Return matching AlertEvents ordered newest-first."""
        out: list[AlertEvent] = []
        for ev in reversed(self._buffer):
            if service and ev.service != service:
                continue
            if actor_id and ev.actor_id != actor_id:
                continue
            if severity and ev.severity != severity:
                continue
            if category and category not in ev.categories:
                continue
            if since_ms is not None and ev.timestamp_ms < since_ms:
                continue
            out.append(ev)
            if len(out) >= limit:
                break
        return out
