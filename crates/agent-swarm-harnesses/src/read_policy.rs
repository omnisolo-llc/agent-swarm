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
    "searchdirectory",
    "search_directory",
    "targetpath",
    "target_path",
    "target",
    "file",
    "files",
    "dir",
    "directory",
    "root",
    "rootdir",
    "root_dir",
    "cwd",
    "workdir",
    "uri",
    "fileuri",
    "file_uri",
    "targetfile",
    "target_file",
    "targetdir",
    "target_dir",
    "source",
    "src",
    "filename",
    "file_name",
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
    "find",
    "glob",
    "list_dir",
    "ls",
    "fd",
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

    // 3. Title / tool fallback (required when `kind == "read"` has no structured paths,
    //    and also checked whenever title embeds an explicit path/file URI).
    let title = raw.get("title").and_then(Value::as_str);
    let need_title_fallback = matches!(kind, Some("read")) && out.paths.is_empty();
    for text in [title, Some(tool)].into_iter().flatten() {
        if let Some(candidate) = extract_title_path_candidate(text, need_title_fallback) {
            if !out.paths.iter().any(|existing| existing == &candidate) {
                out.paths.push(candidate);
            }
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

fn extract_title_path_candidate(text: &str, allow_plain_relative: bool) -> Option<String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(pos) = trimmed.to_ascii_lowercase().find("file://") {
        let rest = &trimmed[pos..];
        let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        return Some(rest[..end].trim_matches(|c| matches!(c, '"' | '\'' | '(' | ')')).to_owned());
    }

    // Strip a leading read/search verb if present (e.g. `read_file Cargo.toml`, `File ../../x`).
    let remainder = strip_leading_verb(trimmed).unwrap_or(trimmed).trim();
    if remainder.is_empty() {
        return None;
    }
    let token = remainder.trim_matches(|c| matches!(c, '"' | '\'' | '`'));
    let looks_like_path = token.starts_with('/')
        || token.starts_with('.')
        || token.starts_with('~')
        || token.contains('/')
        || token.contains('\\');

    if looks_like_path {
        // Take the first path-like token if the title has trailing annotations (e.g. "File /a/b (lines 1-10)").
        let first_tok = token.split_whitespace().next().unwrap_or(token);
        return Some(first_tok.trim_matches(|c| matches!(c, '"' | '\'' | '`' | ',' | ';')).to_owned());
    }

    if allow_plain_relative && !token.contains(char::is_whitespace) && strip_leading_verb(trimmed).is_some() {
        return Some(token.to_owned());
    }
    None
}

fn strip_leading_verb(text: &str) -> Option<&str> {
    let mut parts = text.splitn(2, |c: char| c.is_whitespace() || c == ':');
    let head = parts.next()?.trim().to_ascii_lowercase();
    let rest = parts.next()?.trim();
    if READ_TITLE_VERBS.contains(&head.as_str()) && !rest.is_empty() { Some(rest) } else { None }
}

/// Returns `true` if the tool name/title identifies a local filesystem search tool
/// rather than a web search tool.
pub(crate) fn is_local_filesystem_search_tool(candidates: &[&str]) -> bool {
    candidates.iter().any(|c| {
        let lower = c.trim().to_ascii_lowercase();
        if lower.contains("web_search") || lower.contains("search_web") || lower.contains("websearch") {
            return false;
        }
        lower
            .split(|ch: char| ch.is_whitespace() || matches!(ch, ':' | '(' | ')' | '/' | ',' | '='))
            .map(str::trim)
            .filter(|tok| !tok.is_empty())
            .any(|tok| LOCAL_SEARCH_TOKENS.contains(&tok))
    })
}

/// Returns `true` if `update` carries any structured local filesystem path fields.
pub(crate) fn payload_has_local_path_args(raw: &Value) -> bool {
    let extracted = extract_request_paths(None, "", raw);
    extracted.malformed || !extracted.paths.is_empty()
}
