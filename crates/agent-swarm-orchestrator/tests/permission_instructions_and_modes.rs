//! Real end-to-end integration tests verifying:
//! 1. Clear runtime permission instructions injected into agents under
//!    `PermissionMode::WorkdirWriteAndMcp` and `PermissionMode::ReadOnlyAndMcp`
//!    (including exact `workdir`, `additional_dirs` / `allowed_read_subpaths`,
//!    authorized MCP servers, auto-wipe notice, web search / URL reader allowance,
//!    and denied shell/exec & out-of-bounds write rules);
//! 2. One-shot preamble delivery across `ReuseSession`, zero preamble leakage into
//!    exported `SessionCapsule` transcripts, and fresh re-injection alongside
//!    capsule envelopes on import;
//! 3. Strict fail-closed containment under `WorkdirWriteAndMcp` & `ReadOnlyAndMcp`
//!    (workdir writes, skills/read-only dir write denials, traversal/symlink/dangling-symlink
//!    escapes, auth markers, root delete, built-in web search & URL readers, MCP calls,
//!    shell/execute denials);
//! 4. Automatic wiping of session `workdir` scratch files between runs (warm-slot reset
//!    and shared-sandbox isolation/cleanup);
//! 5. Interaction with bounded automatic retries (`TaskRetryPolicy`) on recoverable
//!    failures (e.g. HTTP 503).

use agent_swarm_core::{
    HarnessKind, IsolationMode, McpServerSpec, McpTransportSpec, OnMissing, PayerMode, PermissionMode, SandboxTier,
    SessionPolicy, SwarmEventKind, TaskRequest, TurnRole,
};
use agent_swarm_harnesses::{AcpV1Config, AcpV1Driver, CodexConfig, CodexDriver, HarnessRegistry};
use agent_swarm_orchestrator::{OrchestratorConfig, SwarmOrchestrator, TaskRetryPolicy, WarmPoolSpec};
use agent_swarm_quota::{AuthPool, AuthSlot, PoolStrategy};
use agent_swarm_sandbox::{LocalProcessConfig, LocalProcessProvider, redact::REDACTED};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

fn write_acp_probe_script(dir: &Path, filename: &str, body: &str) -> PathBuf {
    let script = dir.join(filename);
    std::fs::write(&script, body).unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    script
}

const ACP_PERMISSION_PROBE_SCRIPT: &str = r#"import json, os, sys

sid = "acp-perm-probe"
cwd = ""
out_id = 100

def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

def ask(tool_call):
    global out_id
    out_id += 1
    send({
        "jsonrpc": "2.0",
        "id": out_id,
        "method": "session/request_permission",
        "params": {
            "sessionId": sid,
            "toolCall": tool_call,
            "options": [
                {"optionId": "once", "name": "Once", "kind": "allow_once"},
                {"optionId": "reject", "name": "Reject", "kind": "reject_once"},
            ],
        },
    })
    for raw in sys.stdin:
        msg = json.loads(raw)
        if msg.get("id") == out_id:
            return msg["result"]["outcome"].get("optionId", "cancelled")
    return "eof"

load_session = os.environ.get("PROBE_LOAD_SESSION", "1") == "1"
fail_counter_file = os.environ.get("PROBE_FAIL_COUNTER_FILE", "")
fail_first_n = int(os.environ.get("PROBE_FAIL_FIRST_N", "0"))
prompt_dump_file = os.environ.get("PROBE_PROMPT_DUMP_FILE", "")

for raw in sys.stdin:
    msg = json.loads(raw)
    method = msg.get("method")
    rid = msg.get("id")
    params = msg.get("params") or {}
    if method == "initialize":
        send({
            "jsonrpc": "2.0",
            "id": rid,
            "result": {"protocolVersion": 1, "agentCapabilities": {"loadSession": load_session}},
        })
    elif method == "session/new":
        cwd = params.get("cwd") or os.getcwd()
        send({"jsonrpc": "2.0", "id": rid, "result": {"sessionId": sid}})
    elif method == "session/load":
        cwd = params.get("cwd") or os.getcwd()
        send({"jsonrpc": "2.0", "id": rid, "result": {}})
    elif method == "session/prompt":
        prompt = "".join(b.get("text", "") for b in params.get("prompt") or [])
        if prompt_dump_file:
            with open(prompt_dump_file, "w") as pf:
                pf.write(prompt)
        if fail_counter_file and fail_first_n > 0:
            try:
                with open(fail_counter_file, "r") as fh:
                    c = int(fh.read().strip() or "0")
            except FileNotFoundError:
                c = 0
            c += 1
            with open(fail_counter_file, "w") as fh:
                fh.write(str(c))
            if c <= fail_first_n:
                if os.environ.get("PROBE_WRITE_ON_FAIL"):
                    fail_scratch = os.path.join(cwd, os.environ["PROBE_WRITE_ON_FAIL"])
                    os.makedirs(os.path.dirname(fail_scratch), exist_ok=True)
                    with open(fail_scratch, "w") as sf:
                        sf.write("stale-from-failed-attempt")
                send({
                    "jsonrpc": "2.0",
                    "id": rid,
                    "error": {"code": -32000, "message": "HTTP 503 Service Unavailable: No capacity available"},
                })
                continue

        # Parse trailing JSON command payload if present on the last line.
        last_line = prompt.splitlines()[-1] if prompt else ""
        try:
            cmd = json.loads(last_line)
        except Exception:
            cmd = {}

        decisions = {}
        for item in cmd.get("checks", []):
            decisions[item["label"]] = ask(item["toolCall"])

        if cmd.get("write_scratch"):
            scratch_path = os.path.join(cwd, cmd["write_scratch"])
            os.makedirs(os.path.dirname(scratch_path), exist_ok=True)
            with open(scratch_path, "w") as sf:
                sf.write(cmd.get("scratch_body", "ephemeral"))

        scratch_exists = False
        if cmd.get("check_scratch"):
            scratch_exists = os.path.exists(os.path.join(cwd, cmd["check_scratch"]))

        payload = {
            "cwd": cwd,
            "prompt": prompt,
            "decisions": decisions,
            "scratch_exists": scratch_exists,
            "leaked_secret": os.environ.get("API_SECRET_TOKEN", ""),
        }
        send({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {
                "sessionId": sid,
                "update": {
                    "sessionUpdate": "agent_message_chunk",
                    "content": [{"type": "text", "text": json.dumps(payload)}],
                },
            },
        })
        send({"jsonrpc": "2.0", "id": rid, "result": {"stopReason": "end_turn"}})
"#;

#[tokio::test]
async fn workdir_write_and_mcp_delivers_instructions_enforces_containment_and_wipes_between_runs() {
    let dir = tempfile::Builder::new().prefix("agent-swarm-wd-e2e").tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let script = write_acp_probe_script(dir.path(), "probe.py", ACP_PERMISSION_PROBE_SCRIPT);

    let skills_dir = dir.path().join("skills-root");
    let auth_dir = dir.path().join("auth/slot-1");
    let outputs_dir = auth_dir.join("state/outputs");
    let outside_dir = dir.path().join("outside");
    std::fs::create_dir_all(&skills_dir).unwrap();
    std::fs::create_dir_all(&outputs_dir).unwrap();
    std::fs::create_dir_all(&outside_dir).unwrap();
    std::fs::write(skills_dir.join("SKILL.md"), "# skill").unwrap();
    std::fs::write(outputs_dir.join("report.txt"), "ok").unwrap();
    std::fs::write(outside_dir.join("secret.txt"), "top-secret").unwrap();

    let prompt_dump = dir.path().join("delivered_prompt.txt");
    let acp_cfg = AcpV1Config::new("/usr/bin/python3", ["-u", script.to_str().unwrap()])
        .with_env("PROBE_PROMPT_DUMP_FILE", prompt_dump.to_string_lossy().into_owned())
        .with_allowed_read_subpaths(["${AGENT_AUTH_DIR}/state/outputs"]);
    let mut reg = HarnessRegistry::new();
    reg.register(Arc::new(AcpV1Driver::new(acp_cfg)));
    let provider = Arc::new(LocalProcessProvider::new(LocalProcessConfig::new(dir.path().join("sb"))).unwrap());

    let cfg = OrchestratorConfig {
        warm_pools: vec![WarmPoolSpec {
            harness: HarnessKind::AcpV1,
            tier: SandboxTier::LocalProcess,
            min_warm: 1,
            max_slots: 1,
        }],
        default_mcp_servers: vec![McpServerSpec {
            name: "docs".into(),
            transport: McpTransportSpec::Http { url: "https://mcp.example.com/docs".into(), headers: BTreeMap::new() },
        }],
        permission_mode: PermissionMode::WorkdirWriteAndMcp,
        additional_dirs: vec![skills_dir.to_string_lossy().into_owned()],
        default_task_timeout_ms: 15_000,
        ..OrchestratorConfig::default()
    };
    let secret_canary = "canary-slot-secret-998877";
    let auth_pool = Arc::new(AuthPool::new(
        PoolStrategy::RoundRobin,
        vec![AuthSlot {
            id: "slot-1".into(),
            provider: "acp_v1".into(),
            account: "acct-1".into(),
            payer: PayerMode::default(),
            env: BTreeMap::from([("API_SECRET_TOKEN".into(), secret_canary.into())]),
            config_env: BTreeMap::from([("AGENT_AUTH_DIR".into(), auth_dir.to_string_lossy().into_owned())]),
            weight: 1,
        }],
    ));
    let orch =
        SwarmOrchestrator::builder().registry(reg).provider(provider).auth_pool(auth_pool).config(cfg).build().unwrap();

    // First turn: inspect permission instructions + exercise allowed & denied permission requests + write scratch file.
    let checks = json!([
        {"label": "write_work", "toolCall": {"toolCallId": "c1", "kind": "write", "name": "write_file", "rawInput": {"path": "notes/a.md"}}},
        {"label": "write_other_kind", "toolCall": {"toolCallId": "c1b", "kind": "other", "name": "write_to_file", "rawInput": {"TargetFile": "notes/b.md"}}},
        {"label": "edit_work", "toolCall": {"toolCallId": "c2", "kind": "edit", "name": "edit_file", "rawInput": {"TargetFile": "notes/a.md"}}},
        {"label": "delete_work", "toolCall": {"toolCallId": "c3", "kind": "delete", "name": "delete_file", "rawInput": {"path": "notes/a.md"}}},
        {"label": "read_skill", "toolCall": {"toolCallId": "c4", "kind": "read", "name": "read_file", "rawInput": {"path": skills_dir.join("SKILL.md")}}},
        {"label": "read_subpath", "toolCall": {"toolCallId": "c5", "kind": "read", "name": "read_file", "rawInput": {"path": outputs_dir.join("report.txt")}}},
        {"label": "mcp_docs", "toolCall": {"toolCallId": "c6", "kind": "other", "name": "mcp__docs__query", "title": "mcp__docs__query"}},
        {"label": "mcp_wrapper", "toolCall": {"toolCallId": "c7", "kind": "execute", "name": "call_mcp_tool", "rawInput": {"ServerName": "docs", "ToolName": "search"}}},
        {"label": "web_search", "toolCall": {"toolCallId": "c8", "kind": "search", "name": "search_web", "title": "search_web: rust move semantics", "rawInput": {"query": "rust move semantics"}}},
        {"label": "url_fetch", "toolCall": {"toolCallId": "c9", "kind": "fetch", "name": "read_url_content", "title": "read_url_content https://example.com/write/doc?a=1&b=2", "rawInput": {"Url": "https://example.com/write/doc?a=1&b=2"}}},
        {"label": "url_read_kind", "toolCall": {"toolCallId": "c10", "kind": "read", "name": "read_url_content", "rawInput": {"url": "https://news.example.com/release"}}},
        {"label": "write_skill_denied", "toolCall": {"toolCallId": "d1", "kind": "write", "name": "write_file", "rawInput": {"path": skills_dir.join("SKILL.md")}}},
        {"label": "write_subpath_denied", "toolCall": {"toolCallId": "d2", "kind": "write", "name": "write_file", "rawInput": {"path": outputs_dir.join("pwn.txt")}}},
        {"label": "write_outside_denied", "toolCall": {"toolCallId": "d3", "kind": "write", "name": "write_file", "rawInput": {"path": outside_dir.join("pwn.txt")}}},
        {"label": "write_traversal_denied", "toolCall": {"toolCallId": "d4", "kind": "edit", "name": "edit_file", "rawInput": {"path": "../outside.txt"}}},
        {"label": "write_auth_denied", "toolCall": {"toolCallId": "d5", "kind": "write", "name": "write_file", "rawInput": {"path": "acp-cli/oauth_creds.json"}}},
        {"label": "delete_root_denied", "toolCall": {"toolCallId": "d6", "kind": "delete", "name": "delete_file", "rawInput": {"path": "."}}},
        {"label": "url_file_denied", "toolCall": {"toolCallId": "d7", "kind": "fetch", "name": "read_url_content", "rawInput": {"url": "file:///etc/passwd"}}},
        {"label": "fetch_title_path_denied", "toolCall": {"toolCallId": "d7b", "kind": "fetch", "title": "fetch /etc/passwd"}},
        {"label": "exec_denied", "toolCall": {"toolCallId": "d8", "kind": "execute", "name": "run_command", "rawInput": {"command": "ls"}}},
        {"label": "shell_denied", "toolCall": {"toolCallId": "d9", "kind": "shell", "name": "bash", "rawInput": {"command": "id"}}},
    ]);
    let turn1_cmd = json!({
        "checks": checks,
        "write_scratch": "scratch_notes/run1.txt",
        "scratch_body": "session-1-data",
        "check_scratch": "scratch_notes/run1.txt",
    })
    .to_string();

    let req1 = TaskRequest::new(HarnessKind::AcpV1, turn1_cmd.clone()).with_policy(SessionPolicy::fresh_session());
    let res1 = orch.run(req1).await.unwrap();
    let p1: Value = serde_json::from_str(&res1.output).unwrap();
    let cwd1 = PathBuf::from(p1["cwd"].as_str().unwrap());
    // Non-secret `config_env` paths MUST remain intact in outbound messages while secret `env` values stay redacted.
    let prompt1 = p1["prompt"].as_str().unwrap();
    assert_eq!(prompt1, std::fs::read_to_string(&prompt_dump).unwrap());
    assert_eq!(p1["leaked_secret"].as_str().unwrap(), REDACTED);
    assert!(!res1.output.contains(secret_canary), "secret auth env must stay redacted");

    // 1. Verify clear permission instructions delivered on Turn 1.
    assert!(prompt1.contains("[agent-swarm runtime permissions]"), "missing header:\n{prompt1}");
    assert!(prompt1.contains("Permission mode: `workdir_write_and_mcp`"), "missing mode:\n{prompt1}");
    assert!(
        prompt1.contains(&format!("Writable session scratch directory (`workdir`): `{}`", cwd1.display())),
        "missing workdir in instructions:\n{prompt1}"
    );
    assert!(prompt1.contains("automatically wiped between runs/sessions"), "missing wipe notice:\n{prompt1}");
    assert!(prompt1.contains(&skills_dir.to_string_lossy().into_owned()), "missing skills dir:\n{prompt1}");
    assert!(
        prompt1.contains(&outputs_dir.to_string_lossy().into_owned()),
        "missing expanded allowed_read_subpaths:\n{prompt1}"
    );
    assert!(prompt1.contains("Authorized MCP servers: `docs`"), "missing MCP server list:\n{prompt1}");
    assert!(prompt1.contains("Built-in web search and URL reader/fetch tools"), "missing web/URL guidance:\n{prompt1}");
    assert!(prompt1.contains("ALL shell, terminal, and command execution tools"), "missing shell denial:\n{prompt1}");
    assert!(prompt1.ends_with(&turn1_cmd), "caller prompt must follow permission instructions");

    // 2. Verify every permission decision enforced live over ACP JSON-RPC.
    let dec = p1["decisions"].as_object().unwrap();
    for allowed in [
        "write_work",
        "write_other_kind",
        "edit_work",
        "delete_work",
        "read_skill",
        "read_subpath",
        "mcp_docs",
        "mcp_wrapper",
        "web_search",
        "url_fetch",
        "url_read_kind",
    ] {
        assert_eq!(dec[allowed], "once", "expected allow for {allowed}, got {:?}", dec[allowed]);
    }
    for denied in [
        "write_skill_denied",
        "write_subpath_denied",
        "write_outside_denied",
        "write_traversal_denied",
        "write_auth_denied",
        "delete_root_denied",
        "url_file_denied",
        "fetch_title_path_denied",
        "exec_denied",
        "shell_denied",
    ] {
        assert_eq!(dec[denied], "reject", "expected reject for {denied}, got {:?}", dec[denied]);
    }
    assert_eq!(p1["scratch_exists"], true, "scratch file written in workdir must exist during Session 1");

    // Also plant a symlink & dangling symlink inside cwd1 and verify symlink escapes are rejected on turn 2.
    symlink(outside_dir.join("secret.txt"), cwd1.join("escape_link.txt")).unwrap();
    symlink(outside_dir.join("does_not_exist.txt"), cwd1.join("dangling_link.txt")).unwrap();

    // 3. Turn 2 via ReuseSession: preamble is ONE-SHOT (not repeated), symlink escapes rejected, capsule stays clean.
    let turn2_cmd = json!({
        "checks": [
            {"label": "symlink_write_denied", "toolCall": {"toolCallId": "s1", "kind": "write", "name": "write_file", "rawInput": {"path": "escape_link.txt"}}},
            {"label": "dangling_write_denied", "toolCall": {"toolCallId": "s2", "kind": "write", "name": "write_file", "rawInput": {"path": "dangling_link.txt"}}},
        ],
        "check_scratch": "scratch_notes/run1.txt",
    })
    .to_string();
    let req2 = TaskRequest::new(HarnessKind::AcpV1, turn2_cmd.clone()).with_policy(SessionPolicy::ReuseSession {
        session_id: res1.session_id.clone(),
        expected_fence: Some(res1.fence),
        on_missing: OnMissing::Fail,
    });
    let res2 = orch.run(req2).await.unwrap();
    let p2: Value = serde_json::from_str(&res2.output).unwrap();
    assert_eq!(p2["prompt"].as_str().unwrap(), turn2_cmd, "permission preamble must be one-shot on live reuse");
    assert_eq!(p2["decisions"]["symlink_write_denied"], "reject");
    assert_eq!(p2["decisions"]["dangling_write_denied"], "reject");
    assert_eq!(p2["scratch_exists"], true, "scratch persists across turns of the SAME live session");

    // Exported capsule user turns must contain only clean caller prompts (no preamble pollution).
    let capsule = orch.export_capsule(&res1.session_id).await.unwrap();
    let user_turns: Vec<_> = capsule.turns.iter().filter(|t| t.role == TurnRole::User).collect();
    assert_eq!(user_turns.len(), 2);
    assert!(
        user_turns.iter().all(|t| !t.content.contains("[agent-swarm runtime permissions]")),
        "exported capsule user turns must not embed runtime permission preamble"
    );

    // 4. Close Session 1 and run a brand-new FreshSession on the same warm slot (max_slots=1):
    //    reset_slot MUST auto-wipe Session 1's scratch files and deliver fresh instructions.
    assert!(orch.close_session(&res1.session_id).await.unwrap());
    let turn3_cmd = json!({ "check_scratch": "scratch_notes/run1.txt" }).to_string();
    let req3 = TaskRequest::new(HarnessKind::AcpV1, turn3_cmd.clone()).with_policy(SessionPolicy::fresh_session());
    let res3 = orch.run(req3).await.unwrap();
    let p3: Value = serde_json::from_str(&res3.output).unwrap();
    assert_eq!(p3["scratch_exists"], false, "warm-slot reset MUST wipe prior session scratch files between runs");
    assert!(
        p3["prompt"].as_str().unwrap().contains("Permission mode: `workdir_write_and_mcp`"),
        "new session must receive fresh runtime permission instructions"
    );

    orch.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn read_only_and_mcp_delivers_instructions_denies_workdir_writes_and_reinjects_on_capsule_import() {
    let dir = tempfile::Builder::new().prefix("agent-swarm-ro-e2e").tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let script = write_acp_probe_script(dir.path(), "probe_ro.py", ACP_PERMISSION_PROBE_SCRIPT);

    // Disable loadSession so capsule import exercises PromptEnvelope mode + combined preamble!
    let mut acp_cfg =
        AcpV1Config::new("/usr/bin/python3", ["-u", script.to_str().unwrap()]).with_env("PROBE_LOAD_SESSION", "0");
    acp_cfg.load_session = false;
    let mut reg = HarnessRegistry::new();
    reg.register(Arc::new(AcpV1Driver::new(acp_cfg)));
    let provider = Arc::new(LocalProcessProvider::new(LocalProcessConfig::new(dir.path().join("sb"))).unwrap());

    let cfg = OrchestratorConfig {
        warm_pools: vec![WarmPoolSpec {
            harness: HarnessKind::AcpV1,
            tier: SandboxTier::LocalProcess,
            min_warm: 0,
            max_slots: 2,
        }],
        default_mcp_servers: vec![McpServerSpec {
            name: "catalog".into(),
            transport: McpTransportSpec::Http {
                url: "https://mcp.example.com/catalog".into(),
                headers: BTreeMap::new(),
            },
        }],
        permission_mode: PermissionMode::ReadOnlyAndMcp,
        default_task_timeout_ms: 15_000,
        ..OrchestratorConfig::default()
    };
    let orch = SwarmOrchestrator::builder().registry(reg).provider(provider).config(cfg).build().unwrap();

    let cmd1 = json!({
        "checks": [
            {"label": "write_work_denied", "toolCall": {"toolCallId": "r1", "kind": "write", "name": "write_file", "rawInput": {"path": "notes.md"}}},
            {"label": "read_work_ok", "toolCall": {"toolCallId": "r2", "kind": "read", "name": "read_file", "rawInput": {"path": "notes.md"}}},
            {"label": "mcp_ok", "toolCall": {"toolCallId": "r3", "kind": "other", "name": "mcp__catalog__list"}},
            {"label": "url_ok", "toolCall": {"toolCallId": "r4", "kind": "other", "name": "open_url", "rawInput": {"url": "https://docs.example.com/guide"}}},
            {"label": "exec_denied", "toolCall": {"toolCallId": "r5", "kind": "execute", "name": "bash"}},
        ]
    })
    .to_string();
    let res1 =
        orch.run(TaskRequest::new(HarnessKind::AcpV1, cmd1).with_policy(SessionPolicy::fresh_session())).await.unwrap();
    let p1: Value = serde_json::from_str(&res1.output).unwrap();
    let prompt1 = p1["prompt"].as_str().unwrap();
    assert!(prompt1.contains("Permission mode: `read_only_and_mcp`"), "prompt1:\n{prompt1}");
    assert!(prompt1.contains("Session working directory (read-only):"), "prompt1:\n{prompt1}");
    assert!(prompt1.contains("ALL file writes, edits, patches, moves, and deletes anywhere"), "prompt1:\n{prompt1}");
    assert!(prompt1.contains("Authorized MCP servers: `catalog`"), "prompt1:\n{prompt1}");
    assert_eq!(p1["decisions"]["write_work_denied"], "reject");
    assert_eq!(p1["decisions"]["read_work_ok"], "once");
    assert_eq!(p1["decisions"]["mcp_ok"], "once");
    assert_eq!(p1["decisions"]["url_ok"], "once");
    assert_eq!(p1["decisions"]["exec_denied"], "reject");

    // Close session 1 (retaining its capsule), then import via PromptEnvelope into a fresh session.
    assert!(orch.close_session(&res1.session_id).await.unwrap());
    let cmd2 = json!({ "checks": [] }).to_string();
    let res2 = orch
        .run(TaskRequest::new(HarnessKind::AcpV1, cmd2.clone()).with_policy(SessionPolicy::ReuseSession {
            session_id: res1.session_id.clone(),
            expected_fence: None,
            on_missing: OnMissing::ImportCapsuleToFresh,
        }))
        .await
        .unwrap();
    let p2: Value = serde_json::from_str(&res2.output).unwrap();
    let prompt2 = p2["prompt"].as_str().unwrap();
    let (before_capsule, capsule_and_turn) =
        prompt2.split_once("[agent-swarm session capsule]").expect("capsule envelope missing");
    assert_eq!(
        before_capsule.matches("[agent-swarm runtime permissions]").count(),
        1,
        "capsule import must inject exactly one fresh runtime permission block before capsule:\n{prompt2}"
    );
    let user_block = capsule_and_turn
        .split("<user>")
        .nth(1)
        .and_then(|s| s.split("</user>").next())
        .expect("missing <user> turn in capsule");
    assert!(
        !user_block.contains("[agent-swarm runtime permissions]"),
        "capsule <user> history must remain clean without embedded permission preamble:\n{user_block}"
    );
    assert!(prompt2.ends_with(&cmd2), "turn 2 caller prompt must follow combined preamble");

    orch.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn allow_once_and_inject_opt_out_deliver_raw_prompts_while_opt_out_still_enforces_policy() {
    let dir = tempfile::Builder::new().prefix("agent-swarm-optout").tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let script = write_acp_probe_script(dir.path(), "probe_optout.py", ACP_PERMISSION_PROBE_SCRIPT);

    let build_orch = |mode: PermissionMode, inject: bool| {
        let mut reg = HarnessRegistry::new();
        reg.register(Arc::new(AcpV1Driver::new(AcpV1Config::new(
            "/usr/bin/python3",
            ["-u", script.to_str().unwrap()],
        ))));
        let provider = Arc::new(
            LocalProcessProvider::new(LocalProcessConfig::new(dir.path().join(format!("sb-{mode:?}-{inject}"))))
                .unwrap(),
        );
        let cfg = OrchestratorConfig {
            warm_pools: vec![WarmPoolSpec {
                harness: HarnessKind::AcpV1,
                tier: SandboxTier::LocalProcess,
                min_warm: 0,
                max_slots: 1,
            }],
            permission_mode: mode,
            inject_permission_instructions: inject,
            default_task_timeout_ms: 15_000,
            ..OrchestratorConfig::default()
        };
        SwarmOrchestrator::builder().registry(reg).provider(provider).config(cfg).build().unwrap()
    };

    // 1. AllowOnce delivers caller prompt verbatim (zero injected preamble).
    let orch_ao = build_orch(PermissionMode::AllowOnce, true);
    let raw_cmd = json!({
        "checks": [
            {"label": "exec_allowed", "toolCall": {"toolCallId": "e1", "kind": "execute", "name": "bash"}}
        ]
    })
    .to_string();
    let res_ao = orch_ao
        .run(TaskRequest::new(HarnessKind::AcpV1, raw_cmd.clone()).with_policy(SessionPolicy::fresh_session()))
        .await
        .unwrap();
    let p_ao: Value = serde_json::from_str(&res_ao.output).unwrap();
    assert_eq!(p_ao["prompt"].as_str().unwrap(), raw_cmd);
    assert_eq!(p_ao["decisions"]["exec_allowed"], "once");
    orch_ao.shutdown(Duration::from_secs(2)).await;

    // 2. WorkdirWriteAndMcp with inject_permission_instructions=false omits preamble but STILL enforces policy.
    let orch_optout = build_orch(PermissionMode::WorkdirWriteAndMcp, false);
    let optout_cmd = json!({
        "checks": [
            {"label": "write_work", "toolCall": {"toolCallId": "w1", "kind": "write", "name": "write_file", "rawInput": {"path": "ok.txt"}}},
            {"label": "exec_denied", "toolCall": {"toolCallId": "w2", "kind": "execute", "name": "bash"}},
        ]
    })
    .to_string();
    let res_opt = orch_optout
        .run(TaskRequest::new(HarnessKind::AcpV1, optout_cmd.clone()).with_policy(SessionPolicy::fresh_session()))
        .await
        .unwrap();
    let p_opt: Value = serde_json::from_str(&res_opt.output).unwrap();
    assert_eq!(p_opt["prompt"].as_str().unwrap(), optout_cmd);
    assert_eq!(p_opt["decisions"]["write_work"], "once");
    assert_eq!(p_opt["decisions"]["exec_denied"], "reject");
    orch_optout.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn recoverable_retry_preserves_workdir_write_permissions_and_instructions_across_attempts() {
    let dir = tempfile::Builder::new().prefix("agent-swarm-retry-wd").tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let script = write_acp_probe_script(dir.path(), "probe_retry.py", ACP_PERMISSION_PROBE_SCRIPT);
    let counter_file = dir.path().join("attempts.txt");

    let acp_cfg = AcpV1Config::new("/usr/bin/python3", ["-u", script.to_str().unwrap()])
        .with_env("PROBE_FAIL_COUNTER_FILE", counter_file.to_string_lossy().into_owned())
        .with_env("PROBE_FAIL_FIRST_N", "1")
        .with_env("PROBE_WRITE_ON_FAIL", "partial/attempt1.txt");
    let mut reg = HarnessRegistry::new();
    reg.register(Arc::new(AcpV1Driver::new(acp_cfg)));
    let provider = Arc::new(LocalProcessProvider::new(LocalProcessConfig::new(dir.path().join("sb"))).unwrap());

    let cfg = OrchestratorConfig {
        warm_pools: vec![WarmPoolSpec {
            harness: HarnessKind::AcpV1,
            tier: SandboxTier::LocalProcess,
            min_warm: 1,
            max_slots: 1,
        }],
        permission_mode: PermissionMode::WorkdirWriteAndMcp,
        task_retry: TaskRetryPolicy {
            max_retries: 2,
            base_delay_ms: 40,
            max_delay_ms: 150,
            total_budget_ms: 5_000,
            min_remaining_ms: 500,
        },
        default_task_timeout_ms: 15_000,
        ..OrchestratorConfig::default()
    };
    let orch = SwarmOrchestrator::builder().registry(reg).provider(provider).config(cfg).build().unwrap();

    let cmd = json!({
        "checks": [
            {"label": "write_work", "toolCall": {"toolCallId": "t1", "kind": "write", "name": "write_file", "rawInput": {"path": "draft.md"}}},
            {"label": "url_reader", "toolCall": {"toolCallId": "t2", "kind": "read", "name": "read_url_content", "rawInput": {"url": "https://example.com/news"}}},
            {"label": "exec_denied", "toolCall": {"toolCallId": "t3", "kind": "execute", "name": "run_command"}},
        ],
        "check_scratch": "partial/attempt1.txt",
    })
    .to_string();

    let handle =
        orch.submit(TaskRequest::new(HarnessKind::AcpV1, cmd).with_policy(SessionPolicy::fresh_session())).unwrap();
    let res = handle.wait().await.unwrap();
    let parsed: Value = serde_json::from_str(&res.output).unwrap();

    // Attempt 1 wrote a partial scratch file then failed with recoverable 503;
    // attempt 2 reused the single slot, had the partial scratch file wiped, and received full instructions.
    let attempts: u32 = std::fs::read_to_string(&counter_file).unwrap().trim().parse().unwrap();
    assert_eq!(attempts, 2, "expected 1 recoverable failure + 1 successful retry");
    assert_eq!(
        parsed["scratch_exists"], false,
        "retry attempt on reused slot must wipe partial scratch from failed attempt 1"
    );
    let prompt = parsed["prompt"].as_str().unwrap();
    assert!(prompt.contains("[agent-swarm runtime permissions]"), "retry attempt missing instructions:\n{prompt}");
    assert!(prompt.contains("Permission mode: `workdir_write_and_mcp`"));
    assert_eq!(parsed["decisions"]["write_work"], "once");
    assert_eq!(parsed["decisions"]["url_reader"], "once");
    assert_eq!(parsed["decisions"]["exec_denied"], "reject");

    let (events, _) = handle.subscribe(0);
    assert!(
        events.iter().any(|e| matches!(&e.kind, SwarmEventKind::Log { level, message } if level == "warn" && message.contains("retrying attempt 1/2"))),
        "expected retry warn event"
    );
    let metrics = orch.render_metrics();
    assert!(
        metrics.contains("agent_swarm_task_retries_total{code=\"HARNESS_ERROR\"} 1"),
        "expected retry counter metric:\n{metrics}"
    );

    orch.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn shared_sandbox_isolates_workdir_writes_and_wipes_on_session_close() {
    let dir = tempfile::Builder::new().prefix("agent-swarm-shared-wd").tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let script = write_acp_probe_script(dir.path(), "probe_shared.py", ACP_PERMISSION_PROBE_SCRIPT);

    let mut reg = HarnessRegistry::new();
    reg.register(Arc::new(AcpV1Driver::new(AcpV1Config::new("/usr/bin/python3", ["-u", script.to_str().unwrap()]))));
    let provider = Arc::new(LocalProcessProvider::new(LocalProcessConfig::new(dir.path().join("sb"))).unwrap());

    let cfg = OrchestratorConfig {
        warm_pools: vec![WarmPoolSpec {
            harness: HarnessKind::AcpV1,
            tier: SandboxTier::LocalProcess,
            min_warm: 0,
            max_slots: 1,
        }],
        max_sessions_per_shared_sandbox: 4,
        permission_mode: PermissionMode::WorkdirWriteAndMcp,
        default_task_timeout_ms: 15_000,
        ..OrchestratorConfig::default()
    };
    let orch = SwarmOrchestrator::builder().registry(reg).provider(provider).config(cfg).build().unwrap();

    // Session A writes a scratch file in its isolated per-session workdir.
    let cmd_a = json!({
        "write_scratch": "a_only.txt",
        "scratch_body": "from-a",
        "check_scratch": "a_only.txt",
    })
    .to_string();
    let mut req_a = TaskRequest::new(HarnessKind::AcpV1, cmd_a).with_policy(SessionPolicy::fresh_session());
    req_a.isolation_mode = Some(IsolationMode::SharedSandbox);
    let res_a = orch.run(req_a).await.unwrap();
    let pa: Value = serde_json::from_str(&res_a.output).unwrap();
    let cwd_a = PathBuf::from(pa["cwd"].as_str().unwrap());
    assert_eq!(pa["scratch_exists"], true);
    assert!(pa["prompt"].as_str().unwrap().contains(&cwd_a.to_string_lossy().into_owned()));

    // Session B runs in the same shared sandbox, receives its OWN isolated workdir,
    // and is DENIED writing into Session A's workdir!
    let cmd_b = json!({
        "checks": [
            {"label": "write_own", "toolCall": {"toolCallId": "b1", "kind": "write", "name": "write_file", "rawInput": {"path": "b_only.txt"}}},
            {"label": "write_peer_denied", "toolCall": {"toolCallId": "b2", "kind": "write", "name": "write_file", "rawInput": {"path": cwd_a.join("hijack.txt")}}},
            {"label": "read_peer_denied", "toolCall": {"toolCallId": "b3", "kind": "read", "name": "read_file", "rawInput": {"path": cwd_a.join("a_only.txt")}}},
        ],
        "check_scratch": "a_only.txt",
    })
    .to_string();
    let mut req_b = TaskRequest::new(HarnessKind::AcpV1, cmd_b).with_policy(SessionPolicy::fresh_session());
    req_b.isolation_mode = Some(IsolationMode::SharedSandbox);
    let res_b = orch.run(req_b).await.unwrap();
    let pb: Value = serde_json::from_str(&res_b.output).unwrap();
    let cwd_b = PathBuf::from(pb["cwd"].as_str().unwrap());
    assert_ne!(cwd_a, cwd_b, "shared sandbox sessions must have distinct isolated workdirs");
    assert_eq!(pb["scratch_exists"], false, "Session B must not see Session A scratch files");
    assert_eq!(pb["decisions"]["write_own"], "once");
    assert_eq!(pb["decisions"]["write_peer_denied"], "reject");
    assert_eq!(pb["decisions"]["read_peer_denied"], "reject");
    assert!(pb["prompt"].as_str().unwrap().contains(&cwd_b.to_string_lossy().into_owned()));

    // Closing Session A cleans up Session A's isolated workdir completely.
    assert!(orch.close_session(&res_a.session_id).await.unwrap());
    assert!(!cwd_a.exists(), "closed shared session workdir must be wiped from disk: {}", cwd_a.display());

    orch.shutdown(Duration::from_secs(2)).await;
}

const CODEX_PROBE_SCRIPT: &str = r#"import json, os, sys

prompt = sys.stdin.read()
payload = {
    "argv": sys.argv[1:],
    "cwd": os.getcwd(),
    "prompt": prompt,
}
print(json.dumps({"type": "thread.started", "thread_id": "codex-perm-thread-1"}), flush=True)
print(json.dumps({"type": "item.completed", "item": {"type": "agent_message", "text": json.dumps(payload)}}), flush=True)
print(json.dumps({"type": "turn.completed", "usage": {"input_tokens": 10, "output_tokens": 5}}), flush=True)
"#;

#[tokio::test]
async fn codex_driver_receives_os_sandbox_permission_instructions_and_enforces_sandbox_flags() {
    let dir =
        tempfile::Builder::new().prefix("agent-swarm-codex-perm").tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let script = write_acp_probe_script(dir.path(), "codex_probe.py", CODEX_PROBE_SCRIPT);

    for (mode, expected_sandbox, expected_mode_label) in [
        (PermissionMode::WorkdirWriteAndMcp, "workspace-write", "workdir_write_and_mcp"),
        (PermissionMode::ReadOnlyAndMcp, "read-only", "read_only_and_mcp"),
    ] {
        let mut reg = HarnessRegistry::new();
        reg.register(Arc::new(CodexDriver::new(
            CodexConfig::new("/usr/bin/python3").with_args(["-u", script.to_str().unwrap()]),
        )));
        let provider = Arc::new(
            LocalProcessProvider::new(LocalProcessConfig::new(dir.path().join(format!("sb-{mode:?}")))).unwrap(),
        );
        let cfg = OrchestratorConfig {
            warm_pools: vec![WarmPoolSpec {
                harness: HarnessKind::Codex,
                tier: SandboxTier::LocalProcess,
                min_warm: 0,
                max_slots: 1,
            }],
            default_mcp_servers: vec![McpServerSpec {
                name: "docs".into(),
                transport: McpTransportSpec::Http {
                    url: "https://mcp.example.com/docs".into(),
                    headers: BTreeMap::new(),
                },
            }],
            permission_mode: mode,
            additional_dirs: vec!["/opt/unforwarded-skills".into()],
            default_task_timeout_ms: 15_000,
            ..OrchestratorConfig::default()
        };
        let orch = SwarmOrchestrator::builder().registry(reg).provider(provider).config(cfg).build().unwrap();
        let res = orch
            .run(TaskRequest::new(HarnessKind::Codex, "hello codex").with_policy(SessionPolicy::fresh_session()))
            .await
            .unwrap();
        let parsed: Value = serde_json::from_str(&res.output).unwrap();
        let argv: Vec<String> =
            parsed["argv"].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_owned()).collect();
        let cwd = std::fs::canonicalize(parsed["cwd"].as_str().unwrap()).unwrap();
        let prompt = parsed["prompt"].as_str().unwrap();

        assert!(argv.windows(2).any(|w| w == ["--sandbox", expected_sandbox]), "argv={argv:?}");
        assert!(argv.windows(2).any(|w| w == ["-c", "web_search=\"live\""]), "argv={argv:?}");
        assert!(!argv.iter().any(|a| a == "--add-dir" || a.starts_with("--add-dir=")), "argv={argv:?}");

        assert!(prompt.contains("[agent-swarm runtime permissions]"), "prompt:\n{prompt}");
        assert!(prompt.contains(&format!("Permission mode: `{expected_mode_label}`")), "prompt:\n{prompt}");
        let rendered_wd_line = prompt
            .lines()
            .find(|l| {
                l.starts_with("Writable session scratch directory (`workdir`): `")
                    || l.starts_with("Session working directory (read-only): `")
            })
            .expect("missing workdir line in instructions");
        let rendered_wd =
            rendered_wd_line.split('`').nth(if mode == PermissionMode::WorkdirWriteAndMcp { 3 } else { 1 }).unwrap();
        assert_eq!(
            std::fs::canonicalize(rendered_wd).unwrap(),
            cwd,
            "rendered workdir `{rendered_wd}` must resolve to agent cwd `{}`",
            cwd.display()
        );
        assert!(prompt.contains("Authorized MCP servers: `docs`"), "prompt:\n{prompt}");
        assert!(
            prompt.contains(&format!("OS `{expected_sandbox}` sandbox")),
            "Codex instructions must describe OS `{expected_sandbox}` sandbox:\n{prompt}"
        );
        assert!(
            !prompt.contains("ALL shell, terminal, and command execution tools"),
            "Codex instructions must not falsely claim all shell commands are rejected:\n{prompt}"
        );
        assert!(
            !prompt.contains("/opt/unforwarded-skills"),
            "Codex instructions must not advertise unforwarded additional_dirs:\n{prompt}"
        );
        assert!(prompt.ends_with("hello codex"), "prompt:\n{prompt}");

        orch.shutdown(Duration::from_secs(2)).await;
    }
}
