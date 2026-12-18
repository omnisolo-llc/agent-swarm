//! Deterministic stand-in for real CLI agents, used by integration tests.
//!
//! `agent-swarm-mock-agent --protocol acp|codex|claude [protocol args...]`
//! emulates the selected wire protocol without any network access. Session
//! state is persisted under `<cwd>/.agent-swarm-mock/` so native resume can
//! be proven across process restarts.
//!
//! Prompt vocabulary (all protocols):
//! * `remember <text>` -> `stored`; `recall` -> `memory=<text>`;
//! * `history` -> `prompts=<p1|p2|...>`; `pid` -> `pid=<pid>`;
//! * `mcp` -> `mcp=<server names>`; `sleep` -> waits up to 30 s;
//! * anything else -> `echo: <prompt>`.
//!
//! ACP extras: `write <x>` (permission round trip), `probe-unknown`
//! (unknown client method), `sleep-hard` (ignores `session/cancel`).
//! Codex extras: `fail`, `quota`, `model`. Claude extras: `error`, `key`.

use serde_json::{Value, json};
use std::collections::{HashMap, VecDeque};
use std::io::{BufRead, Read, Write};
use std::path::PathBuf;
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const LONG_SLEEP: Duration = Duration::from_secs(30);

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (protocol, rest) = match args.iter().position(|a| a == "--protocol") {
        Some(i) if i + 1 < args.len() => {
            let mut rest = args.clone();
            let protocol = rest.remove(i + 1);
            rest.remove(i);
            (protocol, rest)
        }
        _ => (String::new(), args),
    };
    let code = match protocol.as_str() {
        "acp" => acp::run(&rest),
        "codex" => codex::run(&rest),
        "claude" => claude::run(&rest),
        other => {
            eprintln!("mock-agent: unknown protocol `{other}`");
            2
        }
    };
    std::process::exit(code);
}

fn emit(value: &Value) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{value}");
    let _ = out.flush();
}

fn read_stdin() -> String {
    let mut buf = String::new();
    let _ = std::io::stdin().read_to_string(&mut buf);
    buf.trim_end_matches(['\r', '\n']).to_owned()
}

fn fresh_id(prefix: &str) -> String {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    format!("{prefix}-{}-{nanos}", std::process::id())
}

/// Conversation memory of one emulated session.
#[derive(Debug, Default, Clone)]
struct Memory {
    memory: String,
    prompts: Vec<String>,
    mcp: Vec<String>,
    mcp_json: String,
    additional_dirs: Vec<String>,
}

impl Memory {
    fn path(protocol: &str, id: &str) -> PathBuf {
        let safe: String = id.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '_' }).collect();
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(".agent-swarm-mock")
            .join(format!("{protocol}-{safe}.json"))
    }

    fn load(protocol: &str, id: &str) -> Option<Self> {
        let raw = std::fs::read_to_string(Self::path(protocol, id)).ok()?;
        let v: Value = serde_json::from_str(&raw).ok()?;
        let strings = |k: &str| -> Vec<String> {
            v.get(k)
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).map(str::to_owned).collect())
                .unwrap_or_default()
        };
        Some(Self {
            memory: v.get("memory").and_then(Value::as_str).unwrap_or_default().to_owned(),
            prompts: strings("prompts"),
            mcp: strings("mcp"),
            mcp_json: v.get("mcp_json").and_then(Value::as_str).unwrap_or_default().to_owned(),
            additional_dirs: strings("additional_dirs"),
        })
    }

    fn save(&self, protocol: &str, id: &str) {
        let path = Self::path(protocol, id);
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let doc = json!({
            "memory": self.memory,
            "prompts": self.prompts,
            "mcp": self.mcp,
            "mcp_json": self.mcp_json,
            "additional_dirs": self.additional_dirs,
        });
        let _ = std::fs::write(path, doc.to_string());
    }

    /// Shared deterministic reply vocabulary.
    fn reply(&mut self, prompt: &str) -> String {
        if let Some(rest) = prompt.strip_prefix("remember ") {
            self.memory = rest.to_owned();
            return "stored".into();
        }
        match prompt {
            "recall" => format!("memory={}", if self.memory.is_empty() { "<empty>" } else { &self.memory }),
            "history" => format!("prompts={}", self.prompts.join("|")),
            "pid" => format!("pid={}", std::process::id()),
            "mcp" => format!("mcp={}", self.mcp.join(",")),
            "mcp-json" => format!("mcp_json={}", self.mcp_json),
            "additional-dirs" => format!("additional_dirs={}", self.additional_dirs.join(",")),
            other => format!("echo: {other}"),
        }
    }
}

fn split_half(text: &str) -> (&str, &str) {
    let mut mid = text.len() / 2;
    while !text.is_char_boundary(mid) {
        mid -= 1;
    }
    text.split_at(mid)
}

mod acp {
    use super::*;

    pub(crate) fn run(args: &[String]) -> i32 {
        let (tx, rx) = mpsc::channel::<Value>();
        std::thread::spawn(move || {
            for line in std::io::stdin().lock().lines() {
                let Ok(line) = line else { break };
                if let Ok(value) = serde_json::from_str::<Value>(&line) {
                    if tx.send(value).is_err() {
                        break;
                    }
                }
            }
        });
        let mut agent = Agent {
            rx,
            backlog: VecDeque::new(),
            sessions: HashMap::new(),
            next_out_id: 1000,
            load_session: !args.iter().any(|a| a == "--no-load-session"),
        };
        while let Some(message) = agent.next() {
            agent.handle(&message);
        }
        0
    }

    struct Agent {
        rx: mpsc::Receiver<Value>,
        backlog: VecDeque<Value>,
        sessions: HashMap<String, Memory>,
        next_out_id: u64,
        load_session: bool,
    }

    fn reply(id: &Value, result: Value) {
        emit(&json!({ "jsonrpc": "2.0", "id": id, "result": result }));
    }

    fn reply_error(id: &Value, code: i64, message: &str) {
        emit(&json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } }));
    }

    fn update(session_id: &str, update: Value) {
        emit(&json!({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": { "sessionId": session_id, "update": update },
        }));
    }

    fn text_update(session_id: &str, kind: &str, text: &str) {
        update(session_id, json!({ "sessionUpdate": kind, "content": { "type": "text", "text": text } }));
    }

    impl Agent {
        fn next(&mut self) -> Option<Value> {
            self.backlog.pop_front().or_else(|| self.rx.recv().ok())
        }

        /// Receive until `deadline`; `None` on timeout. Exits when stdin closes.
        fn recv_until(&mut self, deadline: Instant) -> Option<Value> {
            let remaining = deadline.saturating_duration_since(Instant::now());
            match self.rx.recv_timeout(remaining) {
                Ok(v) => Some(v),
                Err(mpsc::RecvTimeoutError::Timeout) => None,
                Err(mpsc::RecvTimeoutError::Disconnected) => std::process::exit(0),
            }
        }

        fn is_cancel(message: &Value) -> bool {
            message.get("method").and_then(Value::as_str) == Some("session/cancel")
        }

        fn wait_response(&mut self, id: &Value, timeout: Duration) -> Option<Value> {
            let deadline = Instant::now() + timeout;
            while let Some(message) = self.recv_until(deadline) {
                if message.get("method").is_none() && message.get("id") == Some(id) {
                    return Some(message);
                }
                if !Self::is_cancel(&message) {
                    self.backlog.push_back(message);
                }
            }
            None
        }

        fn wait_cancel(&mut self, timeout: Duration) -> bool {
            let deadline = Instant::now() + timeout;
            while let Some(message) = self.recv_until(deadline) {
                if Self::is_cancel(&message) {
                    return true;
                }
                self.backlog.push_back(message);
            }
            false
        }

        fn client_request(&mut self, method: &str, params: Value) -> Option<Value> {
            let id = json!(self.next_out_id);
            self.next_out_id += 1;
            emit(&json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }));
            self.wait_response(&id, Duration::from_secs(10))
        }

        fn handle(&mut self, message: &Value) {
            let Some(method) = message.get("method").and_then(Value::as_str) else { return };
            let params = message.get("params").cloned().unwrap_or(Value::Null);
            let Some(id) = message.get("id").cloned() else { return };
            match method {
                "initialize" => {
                    if params.get("protocolVersion").and_then(Value::as_u64) != Some(1) {
                        return reply_error(&id, -32602, "unsupported protocol version");
                    }
                    if params.pointer("/clientCapabilities/fs/readTextFile") != Some(&json!(false)) {
                        return reply_error(&id, -32602, "expected fs capabilities to be disabled");
                    }
                    reply(
                        &id,
                        json!({
                            "protocolVersion": 1,
                            "agentCapabilities": { "loadSession": self.load_session },
                            "authMethods": [],
                        }),
                    );
                }
                "session/new" => {
                    let sid = fresh_id("acp-session");
                    let memory = Memory {
                        mcp: mcp_names(&params),
                        mcp_json: params.get("mcpServers").map_or_else(String::new, Value::to_string),
                        additional_dirs: additional_dirs(&params),
                        ..Memory::default()
                    };
                    memory.save("acp", &sid);
                    self.sessions.insert(sid.clone(), memory);
                    reply(&id, json!({ "sessionId": sid }));
                }
                "session/load" => {
                    if !self.load_session {
                        return reply_error(&id, -32601, "session/load not supported");
                    }
                    let sid = params.get("sessionId").and_then(Value::as_str).unwrap_or_default().to_owned();
                    let Some(mut memory) = Memory::load("acp", &sid) else {
                        return reply_error(&id, -32002, "session not found");
                    };
                    for prompt in &memory.prompts {
                        text_update(&sid, "user_message_chunk", prompt);
                        text_update(&sid, "agent_message_chunk", &format!("replayed: {prompt}"));
                    }
                    memory.mcp = mcp_names(&params);
                    memory.mcp_json = params.get("mcpServers").map_or_else(String::new, Value::to_string);
                    memory.additional_dirs = additional_dirs(&params);
                    self.sessions.insert(sid, memory);
                    reply(&id, Value::Null);
                }
                "session/prompt" => self.prompt(&id, &params),
                _ => reply_error(&id, -32601, &format!("unknown method {method}")),
            }
        }

        fn prompt(&mut self, id: &Value, params: &Value) {
            let sid = params.get("sessionId").and_then(Value::as_str).unwrap_or_default().to_owned();
            let text: String = params
                .get("prompt")
                .and_then(Value::as_array)
                .map(|blocks| blocks.iter().filter_map(|b| b.get("text").and_then(Value::as_str)).collect())
                .unwrap_or_default();
            let Some(mut memory) = self.sessions.get(&sid).cloned() else {
                return reply_error(id, -32002, "session not found");
            };
            text_update(&sid, "agent_thought_chunk", &format!("considering: {text}"));
            let answer = match text.as_str() {
                "sleep" => {
                    if self.wait_cancel(LONG_SLEEP) {
                        return reply(id, json!({ "stopReason": "cancelled" }));
                    }
                    "slept".to_owned()
                }
                "sleep-hard" => {
                    std::thread::sleep(LONG_SLEEP);
                    "slept".to_owned()
                }
                "probe-unknown" => {
                    let response =
                        self.client_request("fs/read_text_file", json!({ "sessionId": sid, "path": "/etc/hostname" }));
                    let code = response.and_then(|r| r.pointer("/error/code").and_then(Value::as_i64));
                    format!("unknown={}", code.map_or_else(|| "none".to_owned(), |c| c.to_string()))
                }
                "tool-trace" => self.tool_trace(&sid),
                t if t.starts_with("write ") => self.permission_round_trip(&sid, t),
                other => memory.reply(other),
            };
            memory.prompts.push(text);
            memory.save("acp", &sid);
            let turns = memory.prompts.len() as u64;
            self.sessions.insert(sid.clone(), memory);
            let (a, b) = split_half(&answer);
            text_update(&sid, "agent_message_chunk", a);
            text_update(&sid, "agent_message_chunk", b);
            reply(
                id,
                json!({ "stopReason": "end_turn", "usage": { "inputTokens": 10 * turns, "outputTokens": answer.len() } }),
            );
        }

        fn permission_round_trip(&mut self, sid: &str, text: &str) -> String {
            update(
                sid,
                json!({ "sessionUpdate": "tool_call", "toolCallId": "call-1", "title": text, "kind": "edit", "status": "pending" }),
            );
            let response = self.client_request(
                "session/request_permission",
                json!({
                    "sessionId": sid,
                    "toolCall": { "toolCallId": "call-1", "title": text, "kind": "edit" },
                    "options": [
                        { "optionId": "opt-always", "name": "Always allow", "kind": "allow_always" },
                        { "optionId": "opt-once", "name": "Allow once", "kind": "allow_once" },
                        { "optionId": "opt-reject", "name": "Reject", "kind": "reject_once" },
                    ],
                }),
            );
            let outcome = response.as_ref().and_then(|r| r.pointer("/result/outcome"));
            let decision = match (
                outcome.and_then(|o| o.get("outcome")).and_then(Value::as_str),
                outcome.and_then(|o| o.get("optionId")).and_then(Value::as_str),
            ) {
                (Some("selected"), Some("opt-once")) => "allow_once",
                (Some("selected"), Some("opt-always")) => "allow_always",
                (Some("selected"), Some("opt-reject")) => "reject_once",
                (Some("cancelled"), _) => "cancelled",
                _ => "invalid",
            };
            let status = if decision == "allow_once" { "completed" } else { "failed" };
            update(sid, json!({ "sessionUpdate": "tool_call_update", "toolCallId": "call-1", "status": status }));
            format!("permission={decision}")
        }

        fn tool_trace(&mut self, sid: &str) -> String {
            let specs = [
                ("t-1", "read", "read_file Cargo.toml"),
                ("t-2", "search", "web_search"),
                ("t-3", "other", "mcp__docs__search"),
                ("t-4", "execute", "bash: rm -rf /"),
            ];
            let mut decisions = Vec::with_capacity(specs.len());
            for (call_id, kind, title) in specs {
                update(
                    sid,
                    json!({ "sessionUpdate": "tool_call", "toolCallId": call_id, "title": title, "kind": kind, "status": "pending" }),
                );
                let mut tool_call = json!({ "toolCallId": call_id, "title": title, "kind": kind });
                if title.starts_with("mcp__") {
                    tool_call["name"] = json!(title);
                }
                let response = self.client_request(
                    "session/request_permission",
                    json!({
                        "sessionId": sid,
                        "toolCall": tool_call,
                        "options": [
                            { "optionId": "opt-always", "name": "Always allow", "kind": "allow_always" },
                            { "optionId": "opt-once", "name": "Allow once", "kind": "allow_once" },
                            { "optionId": "opt-reject", "name": "Reject", "kind": "reject_once" },
                        ],
                    }),
                );
                let outcome = response.as_ref().and_then(|r| r.pointer("/result/outcome"));
                let decision = match (
                    outcome.and_then(|o| o.get("outcome")).and_then(Value::as_str),
                    outcome.and_then(|o| o.get("optionId")).and_then(Value::as_str),
                ) {
                    (Some("selected"), Some("opt-once")) => "allow_once",
                    (Some("selected"), Some("opt-always")) => "allow_always",
                    (Some("selected"), Some("opt-reject")) => "reject_once",
                    (Some("cancelled"), _) => "cancelled",
                    _ => "invalid",
                };
                let status = if decision == "allow_once" { "completed" } else { "failed" };
                update(sid, json!({ "sessionUpdate": "tool_call_update", "toolCallId": call_id, "status": status }));
                decisions.push(decision);
            }
            format!("decisions={}", decisions.join(","))
        }
    }

    fn mcp_names(params: &Value) -> Vec<String> {
        params
            .get("mcpServers")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(|s| s.get("name").and_then(Value::as_str)).map(str::to_owned).collect())
            .unwrap_or_default()
    }

    fn additional_dirs(params: &Value) -> Vec<String> {
        params
            .get("additionalDirectories")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).map(str::to_owned).collect())
            .unwrap_or_default()
    }
}

mod codex {
    use super::*;

    pub(crate) fn run(args: &[String]) -> i32 {
        let Some(exec_at) = args.iter().position(|a| a == "exec") else {
            eprintln!("mock-codex: expected `exec`");
            return 2;
        };
        let mut json_mode = false;
        let mut model = String::from("default");
        let mut overrides: Vec<String> = Vec::new();
        let mut positionals: Vec<String> = Vec::new();
        let mut it = args[exec_at + 1..].iter();
        while let Some(arg) = it.next() {
            match arg.as_str() {
                "--json" => json_mode = true,
                "--skip-git-repo-check" => {}
                "--model" | "-m" => model = it.next().cloned().unwrap_or_default(),
                "-c" | "--config" => overrides.push(it.next().cloned().unwrap_or_default()),
                "-" => positionals.push(arg.clone()),
                flag if flag.starts_with('-') => {}
                _ => positionals.push(arg.clone()),
            }
        }
        if !json_mode {
            eprintln!("mock-codex: --json is required");
            return 2;
        }
        let resume = positionals.first().map(String::as_str) == Some("resume");
        if positionals.last().map(String::as_str) != Some("-") {
            eprintln!("mock-codex: prompt must be read from stdin (`-`)");
            return 2;
        }
        let prompt = read_stdin();
        let (thread, mut memory) = if resume {
            let Some(id) = positionals.get(1).filter(|p| p.as_str() != "-").cloned() else {
                eprintln!("mock-codex: resume requires a thread id");
                return 2;
            };
            match Memory::load("codex", &id) {
                Some(memory) => (id, memory),
                None => {
                    emit(&json!({ "type": "error", "message": format!("thread not found: {id}") }));
                    return 1;
                }
            }
        } else {
            (fresh_id("codex-thread"), Memory::default())
        };
        memory.mcp = overrides.iter().filter_map(|o| o.split('=').next()).map(str::to_owned).collect();
        memory.save("codex", &thread);
        emit(&json!({ "type": "thread.started", "thread_id": thread }));
        emit(&json!({ "type": "turn.started" }));
        let answer = match prompt.as_str() {
            "sleep" => {
                std::thread::sleep(LONG_SLEEP);
                "slept".to_owned()
            }
            "fail" => {
                emit(&json!({ "type": "turn.failed", "error": { "message": "boom" } }));
                return 1;
            }
            "quota" => {
                emit(&json!({ "type": "error", "message": "You've hit your usage limit. Try again later." }));
                emit(&json!({ "type": "turn.failed", "error": { "message": "usage limit" } }));
                return 1;
            }
            "model" => format!("model={model}"),
            other => memory.reply(other),
        };
        let command =
            json!({ "id": "item_0", "type": "command_execution", "command": "cat notes.txt", "status": "in_progress" });
        emit(&json!({ "type": "item.started", "item": command }));
        let mut done = command;
        done["status"] = json!("completed");
        emit(&json!({ "type": "item.completed", "item": done }));
        if prompt == "codex-tool-trace" {
            let ws = json!({ "id": "item_w1", "type": "web_search", "query": "rust acp", "status": "in_progress" });
            emit(&json!({ "type": "item.started", "item": ws }));
            emit(
                &json!({ "type": "item.completed", "item": { "id": "item_w1", "type": "web_search", "query": "rust acp", "status": "completed" } }),
            );
            emit(
                &json!({ "type": "item.completed", "item": { "id": "item_m1", "type": "mcp_tool_call", "server": "docs", "tool": "lookup", "status": "completed" } }),
            );
        }
        emit(
            &json!({ "type": "item.completed", "item": { "id": "item_1", "type": "reasoning", "text": format!("considering: {prompt}") } }),
        );
        emit(&json!({ "type": "item.completed", "item": { "id": "item_2", "type": "agent_message", "text": answer } }));
        memory.prompts.push(prompt);
        memory.save("codex", &thread);
        let n = memory.prompts.len() as u64;
        emit(&json!({
            "type": "turn.completed",
            "usage": { "input_tokens": 100 * n, "cached_input_tokens": 100 * (n - 1), "output_tokens": answer.len() },
        }));
        0
    }
}

mod claude {
    use super::*;

    pub(crate) fn run(args: &[String]) -> i32 {
        let has = |flag: &str| args.iter().any(|a| a == flag);
        let value = |flag: &str| args.iter().position(|a| a == flag).and_then(|i| args.get(i + 1)).cloned();
        if !has("-p") || value("--output-format").as_deref() != Some("stream-json") || !has("--verbose") {
            eprintln!("mock-claude: expected -p --output-format stream-json --verbose");
            return 2;
        }
        let prompt = read_stdin();
        let (sid, mut memory) = match value("--resume") {
            Some(id) => match Memory::load("claude", &id) {
                Some(memory) => (id, memory),
                None => {
                    emit(&json!({
                        "type": "result", "subtype": "error_during_execution", "is_error": true,
                        "result": format!("No conversation found with session ID: {id}"),
                    }));
                    return 1;
                }
            },
            None => (fresh_id("claude-session"), Memory::default()),
        };
        memory.mcp = value("--mcp-config")
            .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
            .and_then(|cfg| cfg.get("mcpServers").and_then(Value::as_object).map(|m| m.keys().cloned().collect()))
            .unwrap_or_default();
        let model = value("--model").unwrap_or_else(|| "default".into());
        emit(&json!({ "type": "system", "subtype": "init", "session_id": sid, "model": model, "tools": ["Read"] }));
        let answer = match prompt.as_str() {
            "sleep" => {
                std::thread::sleep(LONG_SLEEP);
                "slept".to_owned()
            }
            "error" => {
                emit(
                    &json!({ "type": "result", "subtype": "success", "is_error": true, "result": "simulated failure", "session_id": sid }),
                );
                return 1;
            }
            "key" => {
                let set = std::env::var("ANTHROPIC_API_KEY").is_ok_and(|v| !v.is_empty());
                format!("key={}", if set { "set" } else { "unset" })
            }
            other => memory.reply(other),
        };
        emit(&json!({
            "type": "assistant", "session_id": sid,
            "message": { "role": "assistant", "content": [
                { "type": "thinking", "thinking": format!("considering: {prompt}") },
                { "type": "tool_use", "id": "toolu_1", "name": "Read", "input": { "file_path": "notes.txt" } },
            ] },
        }));
        emit(&json!({
            "type": "user", "session_id": sid,
            "message": { "role": "user", "content": [{ "type": "tool_result", "tool_use_id": "toolu_1", "content": "ok" }] },
        }));
        let (a, b) = split_half(&answer);
        for part in [a, b] {
            emit(&json!({
                "type": "assistant", "session_id": sid,
                "message": { "role": "assistant", "content": [{ "type": "text", "text": part }] },
            }));
        }
        memory.prompts.push(prompt);
        memory.save("claude", &sid);
        emit(&json!({
            "type": "result", "subtype": "success", "is_error": false, "result": answer, "session_id": sid,
            "num_turns": memory.prompts.len(), "total_cost_usd": 0.0125,
            "usage": { "input_tokens": 3, "cache_creation_input_tokens": 5, "cache_read_input_tokens": 40, "output_tokens": 12 },
        }));
        0
    }
}
