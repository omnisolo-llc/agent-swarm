"""Python SDK for agent-swarm.

Quick start::

    import asyncio
    from agent_swarm import AsyncSwarmClient, task_request, reuse

    async def main() -> None:
        async with AsyncSwarmClient("http://127.0.0.1:7878", "my-token") as swarm:
            first = await swarm.run(task_request("codex", "Create hello.py"))
            second = await swarm.run(task_request(
                "codex", "Add a unit test",
                policy=reuse(first["session_id"], expected_fence=first["fence"]),
            ))
            print(second["output"])

    asyncio.run(main())
"""

from .client import DEFAULT_TIMEOUT, AsyncSwarmClient
from .errors import SwarmApiError, SwarmError, SwarmStreamError
from .policy import custom_harness, fresh_sandbox, fresh_session, reuse, task_request, validate_harness
from .proto import PROTOBUF_CONTENT_TYPE, ProtoDecodeError
from .sse import SseMessage, parse_sse
from .types import (
    HARNESS_KINDS,
    ISOLATION_MODES,
    ON_MISSING,
    PAYER_MODES,
    SANDBOX_TIERS,
    TERMINAL_EVENT,
    WORKSPACE_MODES,
    AuthSlotStatus,
    BudgetScope,
    CapsuleTurn,
    FreshSandboxPolicy,
    FreshSessionPolicy,
    HarnessCapabilities,
    Health,
    IsolationMode,
    LossReport,
    McpHttpTransport,
    McpServerSpec,
    McpSseTransport,
    McpStdioTransport,
    McpTransportSpec,
    PoolStatus,
    QuotaStatus,
    ReuseSessionPolicy,
    ScopeSnapshot,
    SessionCapsule,
    SessionPolicy,
    SlotStatus,
    SubmitResponse,
    SwarmEvent,
    TaskRequest,
    TaskResult,
    TaskStatusResponse,
    Usage,
)

__version__ = "0.2.0"

__all__ = [
    "__version__",
    "AsyncSwarmClient",
    "DEFAULT_TIMEOUT",
    "PROTOBUF_CONTENT_TYPE",
    "ProtoDecodeError",
    "SwarmError",
    "SwarmApiError",
    "SwarmStreamError",
    "reuse",
    "fresh_session",
    "fresh_sandbox",
    "custom_harness",
    "validate_harness",
    "task_request",
    "SseMessage",
    "parse_sse",
    "HARNESS_KINDS",
    "ISOLATION_MODES",
    "ON_MISSING",
    "PAYER_MODES",
    "SANDBOX_TIERS",
    "WORKSPACE_MODES",
    "TERMINAL_EVENT",
    "AuthSlotStatus",
    "BudgetScope",
    "CapsuleTurn",
    "FreshSandboxPolicy",
    "FreshSessionPolicy",
    "HarnessCapabilities",
    "Health",
    "IsolationMode",
    "LossReport",
    "McpHttpTransport",
    "McpServerSpec",
    "McpSseTransport",
    "McpStdioTransport",
    "McpTransportSpec",
    "PoolStatus",
    "QuotaStatus",
    "ReuseSessionPolicy",
    "ScopeSnapshot",
    "SessionCapsule",
    "SessionPolicy",
    "SlotStatus",
    "SubmitResponse",
    "SwarmEvent",
    "TaskRequest",
    "TaskResult",
    "TaskStatusResponse",
    "Usage",
]
