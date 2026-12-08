//! Process launch specifications and sandbox-aware process wrapping.

use crate::error::Result;
use crate::redact::RedactedMap;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;

/// A fully explicit process launch description.
///
/// Launchers MUST start the process with a cleared environment
/// (`env_clear()`) and pass exactly `env` — no host variable leaks through.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ProcessSpec {
    /// Program to execute (absolute path or `PATH`-resolved name).
    pub program: String,
    /// Arguments (excluding argv0).
    pub args: Vec<String>,
    /// Complete environment of the child process. Values are treated as secrets:
    /// redacted from `Debug` and omitted during serialization.
    #[serde(default, skip_serializing)]
    pub env: BTreeMap<String, String>,
    /// Secret/non-baseline environment variables delivered over stdin preamble
    /// instead of host `argv` (used by remote guest execution wrappers).
    #[serde(default, skip_serializing)]
    pub guest_env_stdin: BTreeMap<String, String>,
    /// Working directory.
    pub cwd: Option<PathBuf>,
}

impl fmt::Debug for ProcessSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProcessSpec")
            .field("program", &self.program)
            .field("args", &self.args)
            .field("env", &RedactedMap(&self.env))
            .field("guest_env_stdin", &RedactedMap(&self.guest_env_stdin))
            .field("cwd", &self.cwd)
            .finish()
    }
}

impl ProcessSpec {
    /// Create a spec for `program` with no args and an empty environment.
    pub fn new(program: impl Into<String>) -> Self {
        Self { program: program.into(), ..Default::default() }
    }

    /// Append one argument.
    #[must_use]
    pub fn arg(mut self, arg: impl Into<String>) -> Self {
        self.args.push(arg.into());
        self
    }

    /// Append many arguments.
    #[must_use]
    pub fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.args.extend(args.into_iter().map(Into::into));
        self
    }

    /// Set one environment variable.
    #[must_use]
    pub fn env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.insert(key.into(), value.into());
        self
    }

    /// Set one stdin-delivered guest environment variable (never placed on `argv`).
    #[must_use]
    pub fn with_guest_env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.guest_env_stdin.insert(key.into(), value.into());
        self
    }

    /// Set the working directory.
    #[must_use]
    pub fn cwd(mut self, cwd: impl Into<PathBuf>) -> Self {
        self.cwd = Some(cwd.into());
        self
    }
}

/// Transforms a logical in-sandbox process spec into the host-side spec that
/// actually launches it (e.g. prefixing `bwrap ...` or `docker exec -i ...`,
/// and merging the sandbox's isolated baseline environment).
pub trait ProcessWrapper: Send + Sync + std::fmt::Debug {
    /// Produce the host-executable spec.
    fn wrap(&self, spec: ProcessSpec) -> Result<ProcessSpec>;
}

/// A wrapper that returns the spec unchanged (tests / trusted local use).
#[derive(Debug, Clone, Copy, Default)]
pub struct IdentityWrapper;

impl ProcessWrapper for IdentityWrapper {
    fn wrap(&self, spec: ProcessSpec) -> Result<ProcessSpec> {
        Ok(spec)
    }
}
