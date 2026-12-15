# @omnisolo/agent-swarm

Zero-dependency TypeScript Protobuf client for
[agent-swarm](https://github.com/omnisolo-llc/omni-agent-swarm)'s `agent-swarmd`
HTTP/Protobuf API (`application/x-protobuf` with JSON/SSE compatibility). ESM,
strict types, global `fetch` + built-in Protobuf and streaming SSE parsers.
Licensed under `Apache-2.0`. Node >= 20.3 (or any runtime with `fetch`,
`ReadableStream` and `AbortSignal.any`).

```bash
npm install @omnisolo/agent-swarm
```

## Usage

```ts
import { SessionPolicy, SwarmApiError, SwarmClient, taskRequest } from "@omnisolo/agent-swarm";

const swarm = new SwarmClient({ baseUrl: "http://127.0.0.1:7878", token: process.env.AGENT_SWARM_TOKEN });

// Fresh session (default policy), blocking until done.
const first = await swarm.run(taskRequest("codex", "Create hello.ts"));

// Continue the SAME live session, guarded by the ownership fence.
const second = await swarm.run(
  taskRequest("codex", "Add tests", {
    policy: SessionPolicy.reuse(first.session_id, {
      expectedFence: first.fence,
      onMissing: "import_capsule_to_fresh",
    }),
  }),
);

// Untrusted work in a dedicated container sandbox, streamed.
const { task_id } = await swarm.submit(
  taskRequest("open_code", "Audit this repo", {
    policy: SessionPolicy.freshSandbox({ minTier: "container" }),
    tenant_id: "acme",
    multi_tenant: true,
  }),
);
for await (const ev of swarm.streamEvents(task_id)) {
  if (ev.type === "agent_message_chunk") process.stdout.write(ev.text);
  if (ev.type === "finished") console.log("\n", ev.status, ev.error);
}

try {
  await swarm.run(taskRequest("codex", "x", { policy: SessionPolicy.reuse("ses_gone") }));
} catch (err) {
  if (err instanceof SwarmApiError) console.error(err.code, err.status, err.detail, err.retryable);
}
```

`SessionPolicy.reuse / freshSession / freshSandbox` accept camelCase options
and emit the exact snake_case wire JSON. `streamEvents` resumes automatically
after a dropped connection (`after_seq` + `Last-Event-ID`) and yields each
event exactly once; pass `{ signal }` to stop early.

## Development

```bash
npm install
npm run typecheck
npm test        # vitest against a local node:http mock server
npm run build   # emits dist/
```
