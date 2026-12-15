use agent_swarm_core::SessionId;
use agent_swarm_harnesses::{
    AcpV1Config, AcpV1Driver, AgentHarnessDriver, AllowReadOnlyAndMcpPolicy, PermissionHook, PermissionOption,
    PermissionRequest, SessionContext,
};
use serde_json::json;
use std::fs;
use std::os::unix::fs::symlink;
use std::sync::Arc;
use std::time::Duration;

fn opts() -> Vec<PermissionOption> {
    vec![
        PermissionOption { option_id: "once".into(), kind: "allow_once".into(), name: "Once".into() },
        PermissionOption { option_id: "reject".into(), kind: "reject_once".into(), name: "Reject".into() },
    ]
}

fn mk(tool: &str, raw: serde_json::Value) -> PermissionRequest {
    PermissionRequest { session_id: SessionId::new("s-containment"), tool: tool.into(), raw, options: opts() }
}

#[test]
fn read_policy_contains_paths_defeats_traversal_symlinks_and_sibling_slots() {
    let base = tempfile::tempdir().unwrap();
    let workdir = base.path().join("sandboxes/slot-a/work");
    let shared_docs = base.path().join("shared-docs");
    let own_outputs = base.path().join("slots/slot-a/app-data/outputs");
    let own_creds = base.path().join("slots/slot-a/credentials.json");
    let sibling_slot = base.path().join("slots/slot-b/app-data/outputs/secret.txt");
    let sibling_prefix_trick = base.path().join("shared-docs-evil/secret.txt");
    let outside = base.path().join("outside-secret.txt");

    fs::create_dir_all(&workdir).unwrap();
    fs::create_dir_all(shared_docs.join(".agents/skills/demo")).unwrap();
    fs::create_dir_all(&own_outputs).unwrap();
    fs::create_dir_all(sibling_slot.parent().unwrap()).unwrap();
    fs::create_dir_all(sibling_prefix_trick.parent().unwrap()).unwrap();

    let work_file = workdir.join("notes.txt");
    let skill_file = shared_docs.join(".agents/skills/demo/SKILL.md");
    let own_output_file = own_outputs.join("step1.txt");
    fs::write(&work_file, "ok").unwrap();
    fs::write(&skill_file, "# skill").unwrap();
    fs::write(&own_output_file, "truncated output").unwrap();
    fs::write(&own_creds, "CANARY_SECRET").unwrap();
    fs::write(&sibling_slot, "SIBLING_SECRET").unwrap();
    fs::write(&sibling_prefix_trick, "PREFIX_TRICK_SECRET").unwrap();
    fs::write(&outside, "OUTSIDE_SECRET").unwrap();

    // Symlink escape inside workdir pointing outside, plus dangling symlink pointing outside.
    let escape_link = workdir.join("escape.txt");
    symlink(&outside, &escape_link).unwrap();
    let dangling_escape_link = workdir.join("dangling.txt");
    symlink(base.path().join("nonexistent-secret.txt"), &dangling_escape_link).unwrap();
    // Safe internal symlink inside workdir.
    let safe_link = workdir.join("safe-alias.txt");
    symlink(&work_file, &safe_link).unwrap();

    let policy = AllowReadOnlyAndMcpPolicy::new(["docs"])
        .with_workdir(&workdir)
        .with_allowed_read_roots([&shared_docs, &own_outputs]);

    // Allowed reads inside workdir, shared_docs, own_outputs, and internal symlink.
    assert_eq!(
        policy.decide(&mk("read_file", json!({"kind": "read", "rawInput": {"Path": "notes.txt"}}))).as_deref(),
        Some("once")
    );
    assert_eq!(
        policy.decide(&mk("read_file", json!({"kind": "read", "rawInput": {"Path": work_file}}))).as_deref(),
        Some("once")
    );
    assert_eq!(
        policy.decide(&mk("read_file", json!({"kind": "read", "rawInput": {"Path": safe_link}}))).as_deref(),
        Some("once")
    );
    assert_eq!(
        policy.decide(&mk("read_file", json!({"kind": "read", "rawInput": {"Path": skill_file}}))).as_deref(),
        Some("once")
    );
    assert_eq!(
        policy.decide(&mk("read_file", json!({"kind": "read", "locations": [{"path": own_output_file}]}))).as_deref(),
        Some("once")
    );
    assert_eq!(
        policy
            .decide(&mk(
                "read_file",
                json!({"kind": "read", "rawInput": {"Path": format!("file://{}", own_output_file.display())}})
            ))
            .as_deref(),
        Some("once")
    );
    // Non-existent file strictly inside workdir is allowed (still contained).
    assert_eq!(
        policy.decide(&mk("read_file", json!({"kind": "read", "rawInput": {"Path": "missing-local.txt"}}))).as_deref(),
        Some("once")
    );

    // Blocked escapes: traversal, sibling slots, own slot credentials dir, prefix trick, /etc, /proc, symlinks.
    let blocked_cases = vec![
        (
            "traversal via rawInput",
            mk("read_file", json!({"kind": "read", "rawInput": {"Path": "../../../outside-secret.txt"}})),
        ),
        (
            "traversal via title",
            mk(
                "File ../../../../../../etc/passwd",
                json!({"kind": "read", "title": "File ../../../../../../etc/passwd"}),
            ),
        ),
        ("sibling slot", mk("read_file", json!({"kind": "read", "rawInput": {"Path": sibling_slot}}))),
        ("own slot parent creds", mk("read_file", json!({"kind": "read", "rawInput": {"Path": own_creds}}))),
        ("prefix trick dir", mk("read_file", json!({"kind": "read", "rawInput": {"Path": sibling_prefix_trick}}))),
        ("/etc/passwd", mk("read_file", json!({"kind": "read", "rawInput": {"Path": "/etc/passwd"}}))),
        ("/proc/self/environ", mk("read_file", json!({"kind": "read", "rawInput": {"Path": "/proc/self/environ"}}))),
        ("symlink escape", mk("read_file", json!({"kind": "read", "rawInput": {"Path": escape_link}}))),
        (
            "dangling symlink escape",
            mk("read_file", json!({"kind": "read", "rawInput": {"Path": dangling_escape_link}})),
        ),
        ("file:// escape", mk("read_file", json!({"kind": "read", "rawInput": {"Path": "file:///etc/passwd"}}))),
        (
            "file:// remote host",
            mk("read_file", json!({"kind": "read", "rawInput": {"Path": "file://remote/etc/passwd"}})),
        ),
        (
            "file:// encoded traversal",
            mk(
                "read_file",
                json!({"kind": "read", "rawInput": {"Path": format!("file://{}/%2e%2e/outside-secret.txt", workdir.display())}}),
            ),
        ),
        ("missing path fails closed", mk("read_file", json!({"kind": "read", "title": "read_file"}))),
        ("malformed non-string path", mk("read_file", json!({"kind": "read", "rawInput": {"Path": 123}}))),
        (
            "mixed benign + evil path",
            mk(
                "read_file",
                json!({"kind": "read", "locations": [{"path": work_file}], "rawInput": {"Path": "/etc/passwd"}}),
            ),
        ),
        ("tilde home expansion", mk("read_file", json!({"kind": "read", "rawInput": {"Path": "~/.ssh/id_rsa"}}))),
        (
            "local grep outside root",
            mk(
                "grep_search",
                json!({"kind": "search", "name": "grep_search", "rawInput": {"Query": "secret", "SearchPath": "/etc"}}),
            ),
        ),
        (
            "local find outside root",
            mk(
                "find_by_name",
                json!({"kind": "search", "name": "find_by_name", "args": {"SearchDirectory": sibling_slot.parent().unwrap()}}),
            ),
        ),
        (
            "fetch file:// outside root",
            mk("fetch", json!({"kind": "fetch", "rawInput": {"url": "file:///etc/passwd"}})),
        ),
        (
            "unrecognized read verb with /etc/passwd in title",
            mk("read_file", json!({"kind": "read", "title": "Reading /etc/passwd"})),
        ),
        (
            "unrecognized read verb with multi-word title and no path",
            mk("read_file", json!({"kind": "read", "title": "Reading secret"})),
        ),
        (
            "unrecognized search title with /etc",
            mk("search", json!({"kind": "search", "title": "Search \"x\" in /etc"})),
        ),
        ("find glob with trailing in /etc", mk("find", json!({"kind": "search", "title": "Find *.md in /etc"}))),
        (
            "read title with unquoted whitespace and traversal",
            mk("File /ws/a b/../..", json!({"kind": "read", "title": "File /ws/a b/../.."})),
        ),
        (
            "codebase_search TargetDirectories outside root",
            mk(
                "codebase_search",
                json!({"kind": "search", "name": "codebase_search", "rawInput": {"Query": "token", "TargetDirectories": ["/etc"]}}),
            ),
        ),
        (
            "find_by_name SearchDirectory outside root",
            mk(
                "find_by_name",
                json!({"kind": "search", "name": "find_by_name", "rawInput": {"SearchDirectory": "/etc", "Pattern": "*"}}),
            ),
        ),
        (
            "kind=search with unknown rawInput key",
            mk("search", json!({"kind": "search", "rawInput": {"Query": "x", "UnknownDir": "/etc"}})),
        ),
        (
            "web_search title smuggling file:// URI",
            mk(
                "web_search",
                json!({"kind": "search", "name": "web_search", "title": "file:///etc/passwd", "rawInput": {"query": "x"}}),
            ),
        ),
    ];
    for (label, req) in blocked_cases {
        assert_eq!(policy.decide(&req).as_deref(), Some("reject"), "must block {label}");
    }

    // Local grep strictly inside allowed root succeeds; web search without local path succeeds.
    assert_eq!(
        policy
            .decide(&mk(
                "grep_search",
                json!({"kind": "search", "name": "grep_search", "rawInput": {"Query": "ok", "SearchPath": workdir}})
            ))
            .as_deref(),
        Some("once")
    );
    assert_eq!(
        policy
            .decide(&mk(
                "search_web",
                json!({"kind": "search", "name": "search_web", "rawInput": {"query": "rust acp"}})
            ))
            .as_deref(),
        Some("once")
    );
    // Unscoped local search fails closed while web search remains allowed.
    let unscoped = AllowReadOnlyAndMcpPolicy::new(["docs"]);
    assert_eq!(
        unscoped
            .decide(&mk("grep_search", json!({"kind": "search", "name": "grep_search", "rawInput": {"Query": "x"}})))
            .as_deref(),
        Some("reject")
    );
    assert_eq!(
        unscoped
            .decide(&mk("search_web", json!({"kind": "search", "name": "search_web", "rawInput": {"query": "rust"}})))
            .as_deref(),
        Some("once")
    );
}

#[tokio::test]
async fn acp_driver_scopes_read_policy_with_allowed_read_subpaths_and_counts_only_web_searches() {
    let base = tempfile::tempdir().unwrap();
    let workdir = base.path().join("work");
    let auth_dir = base.path().join("slots/slot-1");
    let outputs_dir = auth_dir.join("state/outputs");
    let sibling_file = base.path().join("slots/slot-2/secret.txt");
    let creds_file = auth_dir.join("credentials.json");
    fs::create_dir_all(&workdir).unwrap();
    fs::create_dir_all(&outputs_dir).unwrap();
    fs::create_dir_all(sibling_file.parent().unwrap()).unwrap();
    fs::write(outputs_dir.join("step1.txt"), "ok").unwrap();
    fs::write(&creds_file, "secret").unwrap();
    fs::write(&sibling_file, "sibling").unwrap();

    let script = base.path().join("acp_policy_probe.py");
    fs::write(
        &script,
        r#"import json, os, sys
sid = "sess-containment"
auth = os.environ["AGENT_AUTH_DIR"]
own_out = os.path.join(auth, "state", "outputs", "step1.txt")
own_cred = os.path.join(auth, "credentials.json")
sibling = os.path.join(os.path.dirname(auth), "slot-2", "secret.txt")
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
                {"optionId": "reject", "name": "Reject", "kind": "reject_once"}
            ]
        }
    })
    for line in sys.stdin:
        msg = json.loads(line)
        if msg.get("id") == out_id:
            return msg["result"]["outcome"].get("optionId", "cancelled")
    return "eof"
for line in sys.stdin:
    msg = json.loads(line)
    m = msg.get("method")
    rid = msg.get("id")
    if m == "initialize":
        send({"jsonrpc": "2.0", "id": rid, "result": {"protocolVersion": 1, "agentCapabilities": {"loadSession": True}}})
    elif m == "session/new":
        send({"jsonrpc": "2.0", "id": rid, "result": {"sessionId": sid}})
    elif m == "session/prompt":
        # Emit 1 local grep_search (kind=search) + 1 real search_web (kind=search): only web search should count!
        send({"jsonrpc": "2.0", "method": "session/update", "params": {"sessionId": sid, "update": {
            "sessionUpdate": "tool_call", "toolCallId": "tc-grep", "title": "grep_search", "name": "grep_search",
            "kind": "search", "status": "completed", "rawInput": {"Query": "needle", "SearchPath": "."}
        }}})
        send({"jsonrpc": "2.0", "method": "session/update", "params": {"sessionId": sid, "update": {
            "sessionUpdate": "tool_call", "toolCallId": "tc-web", "title": "search_web: rust", "name": "search_web",
            "kind": "search", "status": "completed", "rawInput": {"query": "rust"}
        }}})
        d1 = ask({"toolCallId": "p1", "kind": "read", "title": "read_file", "rawInput": {"Path": own_out}})
        d2 = ask({"toolCallId": "p2", "kind": "read", "title": "read_file", "rawInput": {"Path": own_cred}})
        d3 = ask({"toolCallId": "p3", "kind": "read", "title": "read_file", "rawInput": {"Path": sibling}})
        send({"jsonrpc": "2.0", "method": "session/update", "params": {"sessionId": sid, "update": {
            "sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": f"{d1},{d2},{d3}"}
        }}})
        send({"jsonrpc": "2.0", "id": rid, "result": {"stopReason": "end_turn"}})
"#,
    )
    .unwrap();

    let cfg = AcpV1Config::new("/usr/bin/python3", ["-u", script.to_str().unwrap()])
        .with_allowed_read_subpaths(["${AGENT_AUTH_DIR}/state/outputs"])
        .with_cancel_grace(Duration::from_millis(200));
    let mut c = SessionContext::new(SessionId::new("s-acp-scope"), &workdir)
        .with_env("AGENT_AUTH_DIR", auth_dir.to_string_lossy().into_owned());
    c.permission_hook = Arc::new(AllowReadOnlyAndMcpPolicy::new(["docs"]));

    let mut session = AcpV1Driver::new(cfg).start_session(c).await.unwrap();
    let outcome = session.prompt("check").await.unwrap();
    assert_eq!(outcome.text, "once,reject,reject");
    assert_eq!(outcome.tool_calls_count, 2);
    assert_eq!(outcome.web_searches_count, 1, "local grep_search must not be counted as web search");
    session.close().await.unwrap();
}

#[test]
fn allow_read_only_policy_permits_web_search_queries_while_blocking_unsafe_tools() {
    let dir = tempfile::tempdir().unwrap();
    let policy = AllowReadOnlyAndMcpPolicy::new(["docs"]).with_workdir(dir.path());

    // Free-form search queries containing shell-blocklist words ("move", "write") or "|" must pass when verified web search.
    assert_eq!(
        policy
            .decide(&mk(
                "Fed rate move December",
                json!({
                    "kind": "search",
                    "name": "web_search",
                    "title": "Fed rate move December",
                    "rawInput": { "query": "Fed rate move December" }
                })
            ))
            .as_deref(),
        Some("once")
    );
    assert_eq!(
        policy
            .decide(&mk(
                "earnings write-down | guidance",
                json!({
                    "kind": "search",
                    "name": "search_web",
                    "title": "earnings write-down | guidance",
                    "rawInput": { "query": "earnings write-down | guidance" }
                })
            ))
            .as_deref(),
        Some("once")
    );
    assert_eq!(
        policy
            .decide(&mk(
                "web_search: Fed rate move December",
                json!({
                    "kind": "search",
                    "title": "web_search: Fed rate move December",
                    "rawInput": { "query": "Fed rate move December" }
                })
            ))
            .as_deref(),
        Some("once")
    );
    for (tool, title, query) in [
        ("600519.SH", "600519.SH", "600519.SH"),
        ("NC", "NC", "NC"),
        ("node.js", "node.js", "node.js"),
        ("AAPL P/E", "AAPL P/E", "AAPL P/E"),
        ("https://example.com/a", "https://example.com/a", "https://example.com/a"),
    ] {
        assert_eq!(
            policy
                .decide(&mk(
                    tool,
                    json!({
                        "kind": "search",
                        "name": "web_search",
                        "title": title,
                        "rawInput": { "query": query }
                    })
                ))
                .as_deref(),
            Some("once"),
            "must allow verified web search for {title}"
        );
    }
    assert_eq!(
        policy
            .decide(&mk(
                "\"Reg FD filing AAPL\" on Web",
                json!({
                    "kind": "search",
                    "title": "\"Reg FD filing AAPL\" on Web",
                    "rawInput": { "query": "Reg FD filing AAPL" }
                })
            ))
            .as_deref(),
        Some("once")
    );
    assert_eq!(
        policy
            .decide(&mk(
                "\"how to find AAPL CIK\" on Web",
                json!({
                    "kind": "search",
                    "name": "search_web",
                    "title": "\"how to find AAPL CIK\" on Web",
                    "rawInput": { "query": "how to find AAPL CIK" }
                })
            ))
            .as_deref(),
        Some("once")
    );
    assert_eq!(
        policy
            .decide(&mk(
                "\"Reg FD\" on Web",
                json!({
                    "kind": "search",
                    "name": "find_by_name",
                    "title": "\"Reg FD\" on Web",
                    "rawInput": { "query": "Reg FD" }
                })
            ))
            .as_deref(),
        Some("reject")
    );
    assert_eq!(
        policy.decide(&mk("find /etc", json!({ "kind": "search", "title": "find /etc" }))).as_deref(),
        Some("reject")
    );
    assert_eq!(
        policy
            .decide(&mk(
                "600519.SH || whoami",
                json!({
                    "kind": "search",
                    "name": "web_search",
                    "title": "600519.SH || whoami",
                    "rawInput": { "query": "600519.SH || whoami" }
                })
            ))
            .as_deref(),
        Some("reject")
    );

    // Execution tools, disguised shell tool names under kind="search", and outside local grep_search paths stay rejected.
    assert_eq!(
        policy.decide(&mk("sh -c 'rm -rf'", json!({ "kind": "execute", "title": "sh -c 'rm -rf'" }))).as_deref(),
        Some("reject")
    );
    assert_eq!(
        policy
            .decide(&mk(
                "web_search: hello",
                json!({ "kind": "search", "name": "bash", "title": "web_search: hello", "rawInput": { "query": "hello" } })
            ))
            .as_deref(),
        Some("reject")
    );
    assert_eq!(
        policy
            .decide(&mk(
                "grep_search",
                json!({ "kind": "search", "name": "grep_search", "rawInput": { "SearchPath": "/etc/passwd" } })
            ))
            .as_deref(),
        Some("reject")
    );
}
