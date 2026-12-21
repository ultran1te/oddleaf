"""Tiny launcher running real `oddleaf_engine.api.create_app` under uvicorn with
E2E multi-tenant responder tokens and `ODDLEAF_PRIORS_CHECKPOINT_PATH`."""

from __future__ import annotations

import json
import os
from pathlib import Path

import uvicorn

from oddleaf_engine.api import create_app
from oddleaf_engine.repository import StateRepository
from oddleaf_engine.trace_archive import TraceArchive


def main() -> None:
    port = int(os.environ["ODDLEAF_PORT"])
    state_db = Path(os.environ["ODDLEAF_STATE_DB"])
    trace_dir = Path(os.environ["ODDLEAF_TRACE_ARCHIVE_DIR"])
    ckpt_path = Path(os.environ["ODDLEAF_PRIORS_CHECKPOINT_PATH"])

    auth_tokens_raw = json.loads(os.environ["E2E_AUTH_TOKENS_JSON"])
    auth_tokens = {k: (v[0], v[1]) for k, v in auth_tokens_raw.items()}
    tenant_scopes_raw = json.loads(os.environ["E2E_TENANT_SCOPES_JSON"])
    tenant_scopes = {k: set(v) for k, v in tenant_scopes_raw.items()}

    repo = StateRepository(state_db)
    archive = TraceArchive(archive_dir=trace_dir, mode="local_archive")
    app = create_app(
        repository=repo,
        trace_archive=archive,
        auth_mode="local",
        auth_tokens=auth_tokens,
        tenant_scopes=tenant_scopes,
        priors_checkpoint_path=ckpt_path,
        priors_checkpoint_interval_s=2.0,
    )
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="info")


if __name__ == "__main__":
    main()
