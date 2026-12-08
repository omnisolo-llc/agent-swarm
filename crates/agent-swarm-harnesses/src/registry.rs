//! Registry mapping harness kinds to drivers.

use crate::driver::AgentHarnessDriver;
use agent_swarm_core::{HarnessCapabilities, HarnessKind};
use std::collections::BTreeMap;
use std::sync::Arc;

/// Thread-safe-to-share (immutable after build) driver registry.
#[derive(Clone, Default)]
pub struct HarnessRegistry {
    drivers: BTreeMap<HarnessKind, Arc<dyn AgentHarnessDriver>>,
}

impl std::fmt::Debug for HarnessRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.drivers.keys()).finish()
    }
}

impl HarnessRegistry {
    /// Empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Register (or replace) a driver under its own kind.
    pub fn register(&mut self, driver: Arc<dyn AgentHarnessDriver>) -> &mut Self {
        self.drivers.insert(driver.kind(), driver);
        self
    }

    /// Builder-style register.
    #[must_use]
    pub fn with(mut self, driver: Arc<dyn AgentHarnessDriver>) -> Self {
        self.register(driver);
        self
    }

    /// Look up a driver.
    pub fn get(&self, kind: &HarnessKind) -> Option<Arc<dyn AgentHarnessDriver>> {
        self.drivers.get(kind).cloned()
    }

    /// Registered kinds.
    pub fn kinds(&self) -> Vec<HarnessKind> {
        self.drivers.keys().cloned().collect()
    }

    /// Capabilities of a registered kind.
    pub fn capabilities(&self, kind: &HarnessKind) -> Option<HarnessCapabilities> {
        self.drivers.get(kind).map(|d| d.capabilities())
    }
}
