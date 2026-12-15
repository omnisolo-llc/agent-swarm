# agent-swarm-py

Async Python client for [agent-swarm](https://github.com/omnisolo-llc/omni-agent-swarm)'s
`agent-swarmd` HTTP/Protobuf API (`application/x-protobuf` with JSON/SSE
compatibility). Licensed under `Apache-2.0`. Python >= 3.10. Single
runtime dependency: [`httpx`](https://www.python-httpx.org/) (BSD-3-Clause).

```bash
pip install agent-swarm-py
```

## Usage

```python
import asyncio
import os

from agent_swarm import AsyncSwarmClient, SwarmApiError, fresh_sandbox, reuse, task_request


async def main() -> None:
    async with AsyncSwarmClient("http://127.0.0.1:7878", os.environ["AGENT_SWARM_TOKEN"]) as swarm:
        # 1. Fresh session (default policy) — blocks until done.
        first = await swarm.run(task_request("codex", "Create hello.py"))

        # 2. Continue the SAME live session, guarded by the ownership fence.
        second = await swarm.run(task_request(
            "codex", "Add a unit test",
            policy=reuse(first["session_id"], expected_fence=first["fence"],
                         on_missing="import_capsule_to_fresh"),
        ))

        # 3. Untrusted multi-tenant work in a dedicated container sandbox.
        sub = await swarm.submit(task_request(
            "open_code", "Audit this repo", policy=fresh_sandbox("container"),
            tenant_id="acme", multi_tenant=True, budget_micro_usd=500_000,
        ))
        async for event in swarm.stream_events(sub["task_id"]):
            if event["type"] == "agent_message_chunk":
                print(event["text"], end="", flush=True)

        # 4. Hand a conversation to another harness via a capsule.
        capsule = await swarm.export_capsule(second["session_id"])
        moved = await swarm.run(task_request("claude_code", "Continue", capsule=capsule, payer="byok_api"))
        print(moved["loss_report"])


try:
    asyncio.run(main())
except SwarmApiError as err:
    print(err.code, err.status, err.message, "retryable" if err.retryable else "")
```

### API

| Method | HTTP |
| --- | --- |
| `submit(task)` | `POST /v1/tasks` -> `{task_id, events_url, status_url}` |
| `run(task, timeout=None)` | `POST /v1/tasks?wait=true` -> `TaskResult` |
| `get_task(task_id)` | `GET /v1/tasks/{id}` |
| `stream_events(task_id, after_seq=0)` | `GET /v1/tasks/{id}/events` (SSE, auto-resume) |
| `cancel_task(task_id)` | `POST /v1/tasks/{id}/cancel` |
| `cancel_session(session_id)` | `POST /v1/sessions/{id}/cancel` |
| `export_capsule(session_id)` | `GET /v1/sessions/{id}/capsule` |
| `close_session(session_id)` | `DELETE /v1/sessions/{id}` |
| `pool_status()` / `quota_status()` | `GET /v1/pool/status` / `GET /v1/quota/status` |
| `health()` / `metrics()` | `GET /healthz` / `GET /metrics` |

Errors raise `SwarmApiError(code, message, status)`; a stream that ends before
`finished` (with reconnects disabled or exhausted) raises `SwarmStreamError`.

## Development

```bash
python3 -m venv .venv && .venv/bin/pip install -e '.[test]'
.venv/bin/pytest -q
```

Tests bind an ephemeral local HTTP server on `127.0.0.1`.
