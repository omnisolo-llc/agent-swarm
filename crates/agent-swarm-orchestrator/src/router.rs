//! Caller-controlled session policy routing (pure decision logic).

use agent_swarm_core::{
    FenceToken, IsolationMode, OnMissing, Result, SandboxTier, SessionCapsule, SessionId, SessionPolicy, SwarmError,
    TaskRequest, WorkspaceIsolation,
};

/// What the orchestrator knows about a session id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionLookup {
    /// Session is registered and its agent process is alive.
    Live {
        /// Current fence.
        fence: FenceToken,
    },
    /// Session is unknown or its agent died.
    Missing,
}

/// Concrete routing decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteDecision {
    /// Prompt the existing live session.
    Reuse {
        /// Target session.
        session_id: SessionId,
    },
    /// Start a new session in a pooled (warm) slot.
    Fresh {
        /// Session id to assign.
        session_id: SessionId,
        /// Reuse (after reset) an idle warm slot instead of creating one.
        reuse_warm_sandbox: bool,
        /// Workspace mode.
        workspace_mode: WorkspaceIsolation,
        /// Capsule to import into the new session.
        import: Option<SessionCapsule>,
    },
    /// Start a new isolated session process inside a shared warm sandbox
    /// (`IsolationMode::SharedSandbox`).
    Shared {
        /// Session id to assign.
        session_id: SessionId,
        /// Minimum tier.
        min_tier: SandboxTier,
        /// Workspace mode.
        workspace_mode: WorkspaceIsolation,
        /// Capsule to import into the new session.
        import: Option<SessionCapsule>,
    },
    /// Start a new session in a dedicated cold sandbox.
    Dedicated {
        /// Session id to assign.
        session_id: SessionId,
        /// Minimum tier.
        min_tier: SandboxTier,
        /// Destroy the sandbox when the task ends.
        teardown_on_complete: bool,
        /// Capsule to import into the new session.
        import: Option<SessionCapsule>,
    },
}

/// Pure policy router.
#[derive(Debug, Clone, Copy, Default)]
pub struct SessionPolicyRouter;

impl SessionPolicyRouter {
    /// Decide how to serve `req`.
    ///
    /// * `lookup` reports whether a session is live.
    /// * `stored_capsule` returns the last exported capsule of a session.
    pub fn decide(
        req: &TaskRequest,
        lookup: impl Fn(&SessionId) -> SessionLookup,
        stored_capsule: impl Fn(&SessionId) -> Option<SessionCapsule>,
    ) -> Result<RouteDecision> {
        match &req.policy {
            SessionPolicy::ReuseSession { session_id, expected_fence, on_missing } => match lookup(session_id) {
                SessionLookup::Live { fence } => {
                    if let Some(presented) = expected_fence {
                        if *presented != fence {
                            return Err(SwarmError::StaleFence {
                                session: session_id.clone(),
                                presented: *presented,
                                current: fence,
                            });
                        }
                    }
                    Ok(RouteDecision::Reuse { session_id: session_id.clone() })
                }
                SessionLookup::Missing => match on_missing {
                    OnMissing::Fail => Err(SwarmError::SessionNotFound(session_id.clone())),
                    OnMissing::StartFresh => {
                        if let Some(presented) = expected_fence {
                            let known = req
                                .capsule
                                .as_ref()
                                .map(|c| c.fence)
                                .or_else(|| stored_capsule(session_id).map(|c| c.fence));
                            match known {
                                Some(current) if current != *presented => {
                                    return Err(SwarmError::StaleFence {
                                        session: session_id.clone(),
                                        presented: *presented,
                                        current,
                                    });
                                }
                                None => {
                                    return Err(SwarmError::StaleFence {
                                        session: session_id.clone(),
                                        presented: *presented,
                                        current: FenceToken::ZERO,
                                    });
                                }
                                Some(_) => {}
                            }
                        }
                        Ok(Self::route_for_mode(
                            req,
                            session_id.clone(),
                            true,
                            WorkspaceIsolation::CleanScratch,
                            req.capsule.clone(),
                        ))
                    }
                    OnMissing::ImportCapsuleToFresh => {
                        let capsule = req
                            .capsule
                            .clone()
                            .or_else(|| stored_capsule(session_id))
                            .ok_or_else(|| SwarmError::SessionNotFound(session_id.clone()))?;
                        if let Some(presented) = expected_fence {
                            if *presented != capsule.fence {
                                return Err(SwarmError::StaleFence {
                                    session: session_id.clone(),
                                    presented: *presented,
                                    current: capsule.fence,
                                });
                            }
                        }
                        Ok(Self::route_for_mode(
                            req,
                            session_id.clone(),
                            true,
                            WorkspaceIsolation::CleanScratch,
                            Some(capsule),
                        ))
                    }
                },
            },
            SessionPolicy::FreshSession { reuse_warm_sandbox, workspace_mode } => Ok(Self::route_for_mode(
                req,
                SessionId::random(),
                *reuse_warm_sandbox,
                *workspace_mode,
                req.capsule.clone(),
            )),
            SessionPolicy::FreshSandbox { teardown_on_complete, .. } => Ok(RouteDecision::Dedicated {
                session_id: SessionId::random(),
                min_tier: req.effective_min_tier(),
                teardown_on_complete: *teardown_on_complete,
                import: req.capsule.clone(),
            }),
        }
    }

    fn route_for_mode(
        req: &TaskRequest,
        session_id: SessionId,
        reuse_warm_sandbox: bool,
        workspace_mode: WorkspaceIsolation,
        import: Option<SessionCapsule>,
    ) -> RouteDecision {
        match req.isolation_mode {
            Some(IsolationMode::PerSessionMicroVm) => RouteDecision::Dedicated {
                session_id,
                min_tier: req.effective_min_tier(),
                teardown_on_complete: true,
                import,
            },
            Some(IsolationMode::SharedSandbox) => {
                RouteDecision::Shared { session_id, min_tier: req.effective_min_tier(), workspace_mode, import }
            }
            None => RouteDecision::Fresh { session_id, reuse_warm_sandbox, workspace_mode, import },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_swarm_core::HarnessKind;

    fn req(policy: SessionPolicy) -> TaskRequest {
        TaskRequest::new(HarnessKind::Codex, "x").with_policy(policy)
    }

    #[test]
    fn reuse_live_and_fence() {
        let r = req(SessionPolicy::reuse("s1"));
        let d = SessionPolicyRouter::decide(&r, |_| SessionLookup::Live { fence: FenceToken(2) }, |_| None).unwrap();
        assert_eq!(d, RouteDecision::Reuse { session_id: "s1".into() });

        let stale = req(SessionPolicy::ReuseSession {
            session_id: "s1".into(),
            expected_fence: Some(FenceToken(1)),
            on_missing: OnMissing::Fail,
        });
        let e = SessionPolicyRouter::decide(&stale, |_| SessionLookup::Live { fence: FenceToken(2) }, |_| None)
            .unwrap_err();
        assert!(matches!(e, SwarmError::StaleFence { .. }));
    }

    #[test]
    fn reuse_missing_variants() {
        let fail = req(SessionPolicy::reuse("gone"));
        assert!(matches!(
            SessionPolicyRouter::decide(&fail, |_| SessionLookup::Missing, |_| None),
            Err(SwarmError::SessionNotFound(_))
        ));

        let import = req(SessionPolicy::ReuseSession {
            session_id: "gone".into(),
            expected_fence: None,
            on_missing: OnMissing::ImportCapsuleToFresh,
        });
        assert!(SessionPolicyRouter::decide(&import, |_| SessionLookup::Missing, |_| None).is_err());
        let cap = SessionCapsule::new("gone".into(), HarnessKind::Codex, FenceToken(1));
        let d = SessionPolicyRouter::decide(&import, |_| SessionLookup::Missing, |_| Some(cap.clone())).unwrap();
        assert!(
            matches!(d, RouteDecision::Fresh { ref session_id, import: Some(_), .. } if session_id.as_str() == "gone")
        );

        let fresh = req(SessionPolicy::ReuseSession {
            session_id: "gone".into(),
            expected_fence: None,
            on_missing: OnMissing::StartFresh,
        });
        let d = SessionPolicyRouter::decide(&fresh, |_| SessionLookup::Missing, |_| Some(cap.clone())).unwrap();
        assert!(matches!(d, RouteDecision::Fresh { import: None, .. }));
    }

    #[test]
    fn fresh_sandbox_respects_multi_tenant_floor() {
        let r = req(SessionPolicy::fresh_sandbox(SandboxTier::LocalProcess)).multi_tenant(true);
        let d = SessionPolicyRouter::decide(&r, |_| SessionLookup::Missing, |_| None).unwrap();
        assert!(matches!(
            d,
            RouteDecision::Dedicated { min_tier: SandboxTier::Container, teardown_on_complete: true, .. }
        ));
    }

    #[test]
    fn reuse_missing_preserves_explicit_isolation_mode() {
        let r_per = req(SessionPolicy::ReuseSession {
            session_id: "gone".into(),
            expected_fence: None,
            on_missing: OnMissing::StartFresh,
        })
        .with_isolation_mode(IsolationMode::PerSessionMicroVm);
        let d = SessionPolicyRouter::decide(&r_per, |_| SessionLookup::Missing, |_| None).unwrap();
        assert!(matches!(
            d,
            RouteDecision::Dedicated { min_tier: SandboxTier::MicroVm, teardown_on_complete: true, .. }
        ));

        let r_shared = req(SessionPolicy::ReuseSession {
            session_id: "gone".into(),
            expected_fence: None,
            on_missing: OnMissing::StartFresh,
        })
        .with_isolation_mode(IsolationMode::SharedSandbox)
        .with_sandbox_tier(SandboxTier::Gvisor);
        let d2 = SessionPolicyRouter::decide(&r_shared, |_| SessionLookup::Missing, |_| None).unwrap();
        assert!(matches!(d2, RouteDecision::Shared { min_tier: SandboxTier::Gvisor, .. }));
    }
}
