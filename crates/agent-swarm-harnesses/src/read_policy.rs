//! Strict path containment helpers for [`crate::driver::AllowReadOnlyAndMcpPolicy`].
//!
//! Normalizes and resolves candidate read/search paths against explicit session
//! allowed roots (`workdir`, `additional_dirs`, and configured read subpaths),
//! failing closed on traversal (`..`), symlink escapes (including dangling
//! symlinks), `file://` URIs pointing outside allowed roots, malformed inputs,
//! and unscoped local reads.

use serde_json::Value;
use std::path::{Component, Path, PathBuf};

const MAX_SYMLINK_HOPS: usize = 16;

const PATH_KEYS: &[&str] = &[
    "path",
    "paths",
    "filepath",
    "file_path",
    "absolutepath",
    "absolute_path",
    "directorypath",
    "directory_path",
    "searchpath",
    "search_path",
    "searchpaths",
    "search_paths",
    "searchdirectory",
    "search_directory",
    "searchdirectories",
    "search_directories",
    "targetpath",
    "target_path",
    "target",
    "file",
    "files",
    "dir",
    "dirs",
    "directory",
    "directories",
    "root",
    "roots",
    "rootdir",
    "root_dir",
    "rootdirs",
    "root_dirs",
    "cwd",
    "workdir",
    "uri",
    "fileuri",
    "file_uri",
    "targetfile",
    "target_file",
    "targetdir",
    "target_dir",
    "targetdirectories",
    "target_directories",
    "source",
    "src",
    "destination",
    "dest",
    "dst",
    "newpath",
    "new_path",
    "oldpath",
    "old_path",
    "outputpath",
    "output_path",
    "filename",
    "file_name",
];

const WRITE_TITLE_VERBS: &[&str] = &[
    "write",
    "write_file",
    "write_to_file",
    "edit",
    "edit_file",
    "replace_file_content",
    "multi_replace_file_content",
    "patch",
    "apply_patch",
    "delete",
    "delete_file",
    "remove",
    "create",
    "create_file",
];

const READ_TITLE_VERBS: &[&str] = &[
    "read_file",
    "read",
    "view_file",
    "view",
    "file",
    "open",
    "cat",
    "list_dir",
    "list_directory",
    "find_by_name",
    "grep_search",
    "grep",
    "find",
    "glob",
    "ls",
];

const LOCAL_SEARCH_TOKENS: &[&str] = &[
    "grep",
    "grep_search",
    "ripgrep",
    "rg",
    "find_by_name",
    "find_files",
    "file_search",
    "code_search",
    "codebase_search",
    "search_in_file",
    "search_files",
    "find",
    "glob",
    "list_dir",
    "list_directory",
    "view_file_outline",
    "view_code_item",
    "ls",
    "fd",
];

const WEB_SEARCH_QUERY_ALLOWLIST_KEYS: &[&str] = &[
    "query",
    "q",
    "search_query",
    "queries",
    "domain",
    "domains",
    "max_results",
    "maxresults",
    "num_results",
    "numresults",
    "recency",
    "time_range",
    "timerange",
    "language",
    "locale",
    "country",
    "safe_search",
    "safesearch",
    "wait_for_previous_tools",
    "waitforprevioustools",
];

const WEB_FETCH_TOOL_NAMES: &[&str] =
    &["read_url_content", "read_url", "web_fetch", "webfetch", "fetch_url", "open_url"];

const WEB_FETCH_ALLOWLIST_KEYS: &[&str] = &[
    "url",
    "urls",
    "uri",
    "max_length",
    "maxlength",
    "max_chars",
    "maxchars",
    "start_index",
    "startindex",
    "timeout",
    "timeout_ms",
    "format",
    "raw",
    "prompt",
    "wait_for_previous_tools",
    "waitforprevioustools",
];

/// Extracted filesystem path candidates from a permission request payload.
#[derive(Debug, Default)]
pub(crate) struct ExtractedPaths {
    pub(crate) paths: Vec<String>,
    pub(crate) malformed: bool,
}

/// Normalize an allowed root directory (relative roots are resolved against `workdir` if provided).
pub(crate) fn normalize_root(raw: &Path, workdir: Option<&Path>) -> Option<PathBuf> {
    let raw_str = raw.to_str()?;
    if raw_str.trim().is_empty() || raw_str.bytes().any(|b| b == 0 || b.is_ascii_control()) {
        return None;
    }
    let combined = if raw.is_absolute() { raw.to_path_buf() } else { workdir?.join(raw) };
    let lexical = lexical_normalize(&combined)?;
    canonicalize_preserving_tail(&lexical)
}

/// Resolve a candidate path string against `workdir` and verify containment within `allowed_roots`.
pub(crate) fn is_path_within_roots(raw_path: &str, workdir: Option<&Path>, allowed_roots: &[PathBuf]) -> bool {
    if allowed_roots.is_empty() {
        return false;
    }
    let Some(resolved) = resolve_candidate_path(raw_path, workdir) else {
        return false;
    };
    allowed_roots.iter().any(|root| resolved.starts_with(root))
}

/// Resolve a candidate write/edit/delete path against `workdir` and verify strict
/// containment inside `workdir` ONLY (never `additional_dirs` or `allowed_read_roots`).
pub(crate) fn is_path_strictly_within_workdir(raw_path: &str, workdir: &Path, forbid_root_itself: bool) -> bool {
    let Some(resolved) = resolve_candidate_path(raw_path, Some(workdir)) else {
        return false;
    };
    if !resolved.starts_with(workdir) {
        return false;
    }
    if forbid_root_itself && resolved == workdir {
        return false;
    }
    let lower = resolved.to_string_lossy().to_ascii_lowercase();
    !(lower.contains("acp-cli") || lower.contains("oauth_creds.json"))
}

fn resolve_candidate_path(raw: &str, workdir: Option<&Path>) -> Option<PathBuf> {
    let cleaned = parse_raw_path(raw)?;
    let path = Path::new(&cleaned);
    let combined = if path.is_absolute() { path.to_path_buf() } else { workdir?.join(path) };
    let lexical = lexical_normalize(&combined)?;
    canonicalize_preserving_tail(&lexical)
}

fn parse_raw_path(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.bytes().any(|b| b == 0 || b.is_ascii_control()) {
        return None;
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "~" || trimmed.starts_with("~/") || trimmed.starts_with("~\\") {
        return None;
    }
    if trimmed.starts_with("\\\\") {
        return None;
    }
    if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("file://") {
        let rest = &trimmed[7..];
        // Only local absolute `file:///...` URIs are accepted; reject host-bearing `file://host/...`.
        if !rest.starts_with('/') {
            return None;
        }
        return decode_file_uri_path(rest);
    }
    // Reject non-file URI schemes (e.g. `http://`, `ssh://`, `ftp://`) passed into path fields.
    if trimmed.contains("://") {
        return None;
    }
    Some(trimmed.to_owned())
}

fn decode_file_uri_path(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = (bytes[i + 1] as char).to_digit(16)?;
            let lo = (bytes[i + 2] as char).to_digit(16)?;
            let decoded = ((hi << 4) | lo) as u8;
            if decoded == 0 || decoded.is_ascii_control() || matches!(decoded, b'/' | b'\\' | b'.' | b'%') {
                return None;
            }
            out.push(decoded);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn lexical_normalize(path: &Path) -> Option<PathBuf> {
    if !path.is_absolute() {
        return None;
    }
    let mut out = PathBuf::new();
    let mut normal_depth: usize = 0;
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if normal_depth == 0 {
                    return None;
                }
                if !out.pop() {
                    return None;
                }
                normal_depth -= 1;
            }
            Component::Normal(seg) => {
                out.push(seg);
                normal_depth += 1;
            }
        }
    }
    Some(out)
}

/// Resolve symlinks (including dangling symlinks) up to `MAX_SYMLINK_HOPS`,
/// canonicalizing the deepest existing prefix and appending any non-existent tail.
fn canonicalize_preserving_tail(initial: &Path) -> Option<PathBuf> {
    let mut current_target = initial.to_path_buf();
    let mut hops: usize = 0;

    'resolve: loop {
        let components: Vec<Component<'_>> = current_target.components().collect();
        let mut prefix = PathBuf::new();
        for (idx, comp) in components.iter().enumerate() {
            match comp {
                Component::Prefix(p) => {
                    prefix.push(p.as_os_str());
                    continue;
                }
                Component::RootDir => {
                    prefix.push(comp.as_os_str());
                    continue;
                }
                Component::CurDir | Component::ParentDir => return None,
                Component::Normal(seg) => prefix.push(seg),
            }

            match std::fs::symlink_metadata(&prefix) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    hops += 1;
                    if hops > MAX_SYMLINK_HOPS {
                        return None;
                    }
                    let link_target = std::fs::read_link(&prefix).ok()?;
                    let mut rebuilt =
                        if link_target.is_absolute() { link_target } else { prefix.parent()?.join(link_target) };
                    for tail in &components[idx + 1..] {
                        rebuilt.push(tail.as_os_str());
                    }
                    current_target = lexical_normalize(&rebuilt)?;
                    continue 'resolve;
                }
                Ok(_) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    let existing_ancestor = prefix.parent()?;
                    let mut canon = if existing_ancestor.as_os_str().is_empty() {
                        PathBuf::from("/")
                    } else {
                        std::fs::canonicalize(existing_ancestor).ok()?
                    };
                    canon.push(comp.as_os_str());
                    for tail in &components[idx + 1..] {
                        match tail {
                            Component::Normal(s) => canon.push(s),
                            _ => return None,
                        }
                    }
                    return Some(canon);
                }
                Err(_) => return None,
            }
        }
        return std::fs::canonicalize(&prefix).ok();
    }
}

/// Extract all filesystem path arguments from `request.raw` and (when applicable) `title`/`tool`.
pub(crate) fn extract_request_paths(kind: Option<&str>, tool: &str, raw: &Value) -> ExtractedPaths {
    extract_request_paths_inner(kind, tool, raw, false)
}

/// Extract filesystem paths for a verified external web-search request:
/// still inspects structured `locations` / `PATH_KEYS` / `file://` URIs,
/// without treating prose slashes (`AAPL P/E`) or `https://` URLs in titles as local paths.
pub(crate) fn extract_web_search_paths(tool: &str, raw: &Value) -> ExtractedPaths {
    extract_request_paths_inner(Some("search"), tool, raw, true)
}

fn extract_request_paths_inner(
    kind: Option<&str>,
    tool: &str,
    raw: &Value,
    verified_web_search: bool,
) -> ExtractedPaths {
    let mut out = ExtractedPaths::default();

    // 1. Standard ACP `locations` array.
    if let Some(locs) = raw.get("locations")
        && !locs.is_null()
    {
        match locs.as_array() {
            Some(items) => {
                for item in items {
                    extract_location_item(item, &mut out);
                }
            }
            None => out.malformed = true,
        }
    }

    // 2. Structured path keys on `rawInput`, `args`, and top-level `raw`.
    for container in [raw.get("rawInput"), raw.get("args"), Some(raw)].into_iter().flatten() {
        extract_object_path_keys(container, &mut out);
    }

    // 3. Title / tool fallback (required when `kind` is `read` or a file mutation with
    //    no structured paths, and also checked whenever title embeds paths or `file://` URIs).
    let title = raw.get("title").and_then(Value::as_str);
    let is_write_kind = matches!(kind, Some("edit" | "write" | "delete" | "patch" | "remove" | "move"));
    let need_title_fallback = (matches!(kind, Some("read")) || is_write_kind) && out.paths.is_empty();
    for text in [title, Some(tool)].into_iter().flatten() {
        if verified_web_search {
            extract_file_uris_from_text(text, &mut out);
        } else {
            extract_title_path_candidates(text, need_title_fallback, is_write_kind, &mut out);
        }
    }

    out
}

fn extract_location_item(item: &Value, out: &mut ExtractedPaths) {
    match item {
        Value::String(s) => out.paths.push(s.clone()),
        Value::Object(map) => {
            let mut found = false;
            for key in ["path", "uri", "filePath", "file_path", "fileUri", "file_uri"] {
                if let Some(v) = map.get(key)
                    && !v.is_null()
                {
                    match v.as_str() {
                        Some(s) => {
                            out.paths.push(s.to_owned());
                            found = true;
                        }
                        None => out.malformed = true,
                    }
                }
            }
            if !found {
                out.malformed = true;
            }
        }
        _ => out.malformed = true,
    }
}

fn extract_object_path_keys(container: &Value, out: &mut ExtractedPaths) {
    let Some(map) = container.as_object() else {
        return;
    };
    for (k, v) in map {
        if v.is_null() {
            continue;
        }
        let kl = k.to_ascii_lowercase();
        if PATH_KEYS.contains(&kl.as_str()) {
            match v {
                Value::String(s) => out.paths.push(s.clone()),
                Value::Array(arr) => {
                    for elem in arr {
                        match elem.as_str() {
                            Some(s) => out.paths.push(s.to_owned()),
                            None => out.malformed = true,
                        }
                    }
                }
                _ => out.malformed = true,
            }
        } else if kl == "url"
            && let Some(s) = v.as_str()
        {
            let trimmed = s.trim();
            if (trimmed.len() >= 5 && trimmed[..5].eq_ignore_ascii_case("file:"))
                || trimmed.starts_with('/')
                || trimmed.starts_with("..")
                || trimmed.starts_with('~')
            {
                out.paths.push(trimmed.to_owned());
            }
        }
    }
}

fn push_unique_path(out: &mut ExtractedPaths, candidate: String) {
    if !candidate.is_empty() && !out.paths.iter().any(|existing| existing == &candidate) {
        out.paths.push(candidate);
    }
}

fn extract_file_uris_from_text(text: &str, out: &mut ExtractedPaths) {
    let lower = text.to_ascii_lowercase();
    let mut search_from = 0;
    while let Some(rel_pos) = lower[search_from..].find("file://") {
        let start = search_from + rel_pos;
        let rest = &text[start..];
        let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        let cleaned = rest[..end].trim_matches(|c| matches!(c, '"' | '\'' | '`' | '(' | ')' | ',' | ';'));
        push_unique_path(out, cleaned.to_owned());
        search_from = start + end.max(7);
    }
}

fn token_looks_like_path(tok: &str) -> bool {
    if tok.is_empty() {
        return false;
    }
    let lower = tok.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return false;
    }
    lower.starts_with("file://")
        || tok.starts_with('/')
        || tok.starts_with('.')
        || tok.starts_with('~')
        || tok.contains('/')
        || tok.contains('\\')
}

fn collect_path_tokens(text: &str, out: &mut ExtractedPaths) {
    for raw_tok in text.split_whitespace() {
        let tok = raw_tok.trim_matches(|c| matches!(c, '"' | '\'' | '`' | '(' | ')' | ',' | ';'));
        if token_looks_like_path(tok) {
            push_unique_path(out, tok.to_owned());
        }
    }
}

fn strip_benign_line_suffix(s: &str) -> &str {
    let Some(idx) = s.rfind(" (line") else {
        return s;
    };
    if !s.ends_with(')') {
        return s;
    }
    let inner = &s[idx + 2..s.len() - 1];
    let rest = if let Some(r) = inner.strip_prefix("lines") {
        r
    } else if let Some(r) = inner.strip_prefix("line") {
        r
    } else {
        return s;
    };
    if rest.chars().all(|c| c.is_ascii_digit() || matches!(c, ' ' | '-' | ',' | ':')) { s[..idx].trim_end() } else { s }
}

fn strip_matching_outer_quotes(s: &str) -> Option<&str> {
    for q in ['"', '\'', '`'] {
        if s.len() >= 2 && s.starts_with(q) && s.ends_with(q) {
            let inner = &s[1..s.len() - 1];
            if !inner.contains(q) {
                return Some(inner);
            }
        }
    }
    None
}

fn extract_title_path_candidates(
    text: &str,
    allow_plain_relative: bool,
    allow_write_verbs: bool,
    out: &mut ExtractedPaths,
) {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return;
    }
    extract_file_uris_from_text(trimmed, out);

    if let Some(rem) = strip_leading_verb(trimmed, allow_write_verbs) {
        let rem_no_line = strip_benign_line_suffix(rem.trim());
        if let Some(single_quoted) = strip_matching_outer_quotes(rem_no_line) {
            if !single_quoted.is_empty() && (token_looks_like_path(single_quoted) || allow_plain_relative) {
                push_unique_path(out, single_quoted.to_owned());
            }
            return;
        }
        if rem_no_line.contains(char::is_whitespace) {
            out.malformed = true;
            collect_path_tokens(rem_no_line, out);
            return;
        }
        let cleaned = rem_no_line.trim_matches(|c| matches!(c, '"' | '\'' | '`' | ',' | ';'));
        if token_looks_like_path(cleaned) || allow_plain_relative {
            push_unique_path(out, cleaned.to_owned());
        }
        return;
    }

    collect_path_tokens(trimmed, out);
    if allow_plain_relative && trimmed.contains(char::is_whitespace) {
        out.malformed = true;
    }
}

fn strip_leading_verb(text: &str, allow_write_verbs: bool) -> Option<&str> {
    let mut parts = text.splitn(2, |c: char| c.is_whitespace() || c == ':');
    let head = parts.next()?.trim().to_ascii_lowercase();
    let rest = parts.next()?.trim();
    let verb_ok =
        READ_TITLE_VERBS.contains(&head.as_str()) || (allow_write_verbs && WRITE_TITLE_VERBS.contains(&head.as_str()));
    if verb_ok && !rest.is_empty() { Some(rest) } else { None }
}

fn is_local_search_structured_id(id: &str) -> bool {
    let lower = id.trim().to_ascii_lowercase();
    if lower.contains("web_search") || lower.contains("search_web") || lower.contains("websearch") {
        return false;
    }
    lower
        .split(|ch: char| ch.is_whitespace() || matches!(ch, ':' | '(' | ')' | '/' | ',' | '='))
        .map(str::trim)
        .filter(|tok| !tok.is_empty())
        .any(|tok| LOCAL_SEARCH_TOKENS.contains(&tok))
}

fn title_starts_with_local_search_verb(title: &str) -> bool {
    let trimmed = title.trim();
    if trimmed.is_empty() || trimmed.starts_with(['"', '\'', '`']) {
        return false;
    }
    let first = trimmed
        .split(|ch: char| ch.is_whitespace() || matches!(ch, ':' | '(' | '/'))
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    !first.is_empty() && LOCAL_SEARCH_TOKENS.contains(&first.as_str())
}

/// Returns `true` if `update` carries any structured local filesystem path fields
/// or embedded `file://` URIs in `title`.
pub(crate) fn payload_has_local_path_args(raw: &Value) -> bool {
    let extracted = extract_web_search_paths("", raw);
    extracted.malformed || !extracted.paths.is_empty()
}

/// Maximum byte length of a `SwarmEventKind::ToolCall` `target` summary.
pub(crate) const MAX_TOOL_TARGET_BYTES: usize = 256;

/// Truncate a string cleanly to `max_bytes` on a UTF-8 character boundary.
pub(crate) fn bounded_target_summary(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.len() <= MAX_TOOL_TARGET_BYTES {
        return Some(trimmed.to_owned());
    }
    let mut end = MAX_TOOL_TARGET_BYTES;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    if end == 0 { None } else { Some(trimmed[..end].to_owned()) }
}

fn input_args_are_query_only(container: &Value, require_query_key: bool) -> bool {
    let Some(map) = container.as_object() else {
        return false;
    };
    let mut has_query = false;
    for (k, v) in map {
        if v.is_null() {
            continue;
        }
        let kl = k.to_ascii_lowercase();
        if !WEB_SEARCH_QUERY_ALLOWLIST_KEYS.contains(&kl.as_str()) {
            return false;
        }
        if matches!(kl.as_str(), "query" | "q" | "search_query" | "queries") {
            has_query = true;
        }
    }
    !require_query_key || has_query
}

/// Returns `true` when an ACP update or permission payload invokes an external web search tool
/// rather than a local filesystem search.
pub(crate) fn is_web_search_tool(acp_kind: Option<&str>, title: &str, update: &Value) -> bool {
    let structured_ids: Vec<&str> =
        [update.get("name").and_then(Value::as_str), update.get("toolName").and_then(Value::as_str)]
            .into_iter()
            .flatten()
            .collect();

    if structured_ids.iter().any(|id| is_local_search_structured_id(id))
        || title_starts_with_local_search_verb(title)
        || payload_has_local_path_args(update)
    {
        return false;
    }

    let arg_containers: Vec<&Value> =
        [update.get("rawInput"), update.get("args")].into_iter().flatten().filter(|v| !v.is_null()).collect();

    let explicit_web = [Some(title)].into_iter().flatten().chain(structured_ids.iter().copied()).any(|c| {
        let lower = c.to_ascii_lowercase();
        lower.contains("web_search")
            || lower.contains("search_web")
            || lower.contains("websearch")
            || lower.contains("web search")
            || lower.contains("internet_search")
    });
    if explicit_web {
        // Even for explicit web-search names, fail closed if structured args contain unknown keys.
        return arg_containers.iter().all(|c| input_args_are_query_only(c, false));
    }

    if acp_kind.is_some_and(|k| k.trim().eq_ignore_ascii_case("search")) && !arg_containers.is_empty() {
        return arg_containers.iter().all(|c| input_args_are_query_only(c, true));
    }

    false
}

fn is_safe_http_url(raw: &str) -> bool {
    agent_swarm_core::validate_web_fetch_url(raw)
}

fn input_args_are_web_fetch_only(container: &Value) -> Option<bool> {
    let map = container.as_object()?;
    let mut has_url = false;
    for (k, v) in map {
        if v.is_null() {
            continue;
        }
        let kl = k.to_ascii_lowercase();
        if !WEB_FETCH_ALLOWLIST_KEYS.contains(&kl.as_str()) {
            return None;
        }
        if matches!(kl.as_str(), "url" | "uri") {
            let s = v.as_str()?;
            if !is_safe_http_url(s) {
                return None;
            }
            has_url = true;
        } else if kl == "urls" {
            let arr = v.as_array()?;
            if arr.is_empty() {
                return None;
            }
            for elem in arr {
                let s = elem.as_str()?;
                if !is_safe_http_url(s) {
                    return None;
                }
            }
            has_url = true;
        }
    }
    Some(has_url)
}

fn split_known_fetch_verb_prefix(tok: &str) -> Option<(&str, &str)> {
    let (head, rest) = tok.split_once(':')?;
    let head_lower = head.trim().to_ascii_lowercase();
    if WEB_FETCH_TOOL_NAMES.contains(&head_lower.as_str()) || head_lower == "fetch" { Some((head, rest)) } else { None }
}

fn has_disallowed_uri_scheme(tok: &str) -> bool {
    let lower = tok.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return false;
    }
    if lower.contains("://") {
        return true;
    }
    matches!(
        lower.split_once(':').map(|(scheme, _)| scheme),
        Some(
            "file"
                | "data"
                | "javascript"
                | "vbscript"
                | "ftp"
                | "ftps"
                | "ssh"
                | "scp"
                | "gopher"
                | "dict"
                | "ldap"
                | "ldaps"
        )
    )
}

/// Inspect a `title` / `tool` string for web-fetch calls.
/// Returns `None` if the text contains any local filesystem path token, disallowed
/// URI scheme, malformed `http(s)://` URL, or control characters.
/// Otherwise returns `Some((starts_with_fetch_verb, has_safe_http_url))`.
fn inspect_fetch_text(text: &str) -> Option<(bool, bool)> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Some((false, false));
    }
    if trimmed.chars().any(char::is_control) {
        return None;
    }

    let mut starts_with_fetch_verb = false;
    let mut has_safe_http_url = false;

    for (idx, raw_tok) in trimmed.split_whitespace().enumerate() {
        let cleaned = raw_tok.trim_matches(|c| matches!(c, '"' | '\'' | '`' | '(' | ')' | ',' | ';'));
        if cleaned.is_empty() {
            continue;
        }
        let target = if let Some((_verb, rest)) = split_known_fetch_verb_prefix(cleaned) {
            if idx == 0 {
                let verb_lower = _verb.trim().to_ascii_lowercase();
                if WEB_FETCH_TOOL_NAMES.contains(&verb_lower.as_str()) {
                    starts_with_fetch_verb = true;
                }
            }
            if rest.is_empty() {
                continue;
            }
            rest
        } else {
            if idx == 0 && WEB_FETCH_TOOL_NAMES.contains(&cleaned.to_ascii_lowercase().as_str()) {
                starts_with_fetch_verb = true;
                continue;
            }
            cleaned
        };

        let lower = target.to_ascii_lowercase();
        if lower.starts_with("http://") || lower.starts_with("https://") {
            if !is_safe_http_url(target) {
                return None;
            }
            has_safe_http_url = true;
            continue;
        }
        if has_disallowed_uri_scheme(target) || token_looks_like_path(target) {
            return None;
        }
    }

    Some((starts_with_fetch_verb, has_safe_http_url))
}

/// Returns `true` when an ACP permission payload invokes a built-in external URL reader /
/// web-fetch tool (`read_url_content`, `read_url`, `web_fetch`, `fetch_url`, `open_url`, or
/// `kind: "fetch"`) strictly targeting `http://`/`https://` URLs with zero local paths.
pub(crate) fn is_web_fetch_tool(acp_kind: Option<&str>, tool: &str, title: Option<&str>, update: &Value) -> bool {
    let kind_lower = acp_kind.map(|k| k.trim().to_ascii_lowercase());
    let is_fetch_kind = kind_lower.as_deref() == Some("fetch");
    if !matches!(kind_lower.as_deref(), None | Some("fetch" | "read" | "other")) {
        return false;
    }

    if payload_has_local_path_args(update) {
        return false;
    }

    let mut title_fetch_verb = false;
    let mut text_has_url = false;
    for text in [Some(tool), title].into_iter().flatten() {
        let text_paths = extract_web_search_paths(text, update);
        if text_paths.malformed || !text_paths.paths.is_empty() {
            return false;
        }
        let Some((has_verb, has_url)) = inspect_fetch_text(text) else {
            return false;
        };
        title_fetch_verb |= has_verb;
        text_has_url |= has_url;
    }

    let structured_name = match (update.get("name"), update.get("toolName")) {
        (Some(a), Some(b)) => match (a.as_str(), b.as_str()) {
            (Some(a), Some(b)) if a.trim().eq_ignore_ascii_case(b.trim()) => Some(a.trim().to_ascii_lowercase()),
            _ => return false,
        },
        (Some(a), None) => match a.as_str() {
            Some(s) => Some(s.trim().to_ascii_lowercase()),
            None => return false,
        },
        (None, Some(b)) => match b.as_str() {
            Some(s) => Some(s.trim().to_ascii_lowercase()),
            None => return false,
        },
        (None, None) => None,
    };

    let explicit_fetch_name = structured_name.as_deref().is_some_and(|n| WEB_FETCH_TOOL_NAMES.contains(&n));
    if structured_name.is_some() && !explicit_fetch_name {
        return false;
    }

    let arg_containers: Vec<&Value> =
        [update.get("rawInput"), update.get("args")].into_iter().flatten().filter(|v| !v.is_null()).collect();
    let mut found_url = false;
    for container in &arg_containers {
        let Some(has_url) = input_args_are_web_fetch_only(container) else {
            return false;
        };
        found_url |= has_url;
    }

    if explicit_fetch_name {
        return found_url || (arg_containers.is_empty() && (text_has_url || is_fetch_kind));
    }
    if title_fetch_verb {
        return found_url || (arg_containers.is_empty() && text_has_url);
    }
    if is_fetch_kind {
        return found_url || arg_containers.is_empty();
    }
    false
}
