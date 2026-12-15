use super::*;
use agent_swarm_core::ResourceLimits;

fn spec(network: NetworkMode) -> SandboxSpec {
    SandboxSpec {
        limits: ResourceLimits { memory_mb: 2048, cpu_millis: 1500, pids: 64 },
        network,
        tenant_id: Some("acme".into()),
        labels: BTreeMap::from([("team".into(), "x".into()), ("agent-swarm.io/sandbox".into(), "spoof".into())]),
        ..SandboxSpec::default()
    }
}

fn proxied() -> NetworkMode {
    NetworkMode::ProxyOnly { proxy_url: "http://sentinel.agent-swarm.svc:3128".into() }
}

#[test]
fn sandbox_manifest_is_hardened() {
    let p = K8sAgentSandboxProvider::new(K8sConfig::default());
    let m = p.sandbox_manifest(&spec(NetworkMode::None), "sbx-1");
    assert_eq!(m["apiVersion"], "agents.x-k8s.io/v1alpha1");
    assert_eq!(m["kind"], "Sandbox");
    assert_eq!(m["metadata"]["labels"][K8S_LABEL_SANDBOX], "sbx-1");
    assert_eq!(m["metadata"]["labels"][K8S_LABEL_TENANT], "acme");
    assert_eq!(m["metadata"]["labels"]["team"], "x");
    let pod = &m["spec"]["podTemplate"]["spec"];
    assert_eq!(pod["runtimeClassName"], "gvisor");
    assert_eq!(pod["automountServiceAccountToken"], false);
    assert_eq!(pod["securityContext"]["runAsNonRoot"], true);
    assert_eq!(pod["securityContext"]["runAsUser"], 65534);
    let c = &pod["containers"][0];
    assert_eq!(c["securityContext"]["readOnlyRootFilesystem"], true);
    assert_eq!(c["securityContext"]["allowPrivilegeEscalation"], false);
    assert_eq!(c["securityContext"]["capabilities"]["drop"], json!(["ALL"]));
    assert_eq!(c["resources"]["limits"]["cpu"], "1500m");
    assert_eq!(c["resources"]["limits"]["memory"], "2048Mi");
    assert_eq!(pod["volumes"][0]["emptyDir"]["medium"], "Memory");
    let kata = K8sAgentSandboxProvider::new(K8sConfig { runtime_class: Some("kata".into()), ..K8sConfig::default() });
    assert_eq!(kata.pod_spec(&spec(NetworkMode::None))["runtimeClassName"], "kata");
}

#[test]
fn extension_manifests_use_extension_api() {
    let p = K8sAgentSandboxProvider::new(K8sConfig::default());
    let t = p.template_manifest("coder", &spec(proxied()));
    assert_eq!(t["apiVersion"], "extensions.agents.x-k8s.io/v1alpha1");
    assert_eq!(t["kind"], "SandboxTemplate");
    assert_eq!(t["spec"]["podTemplate"]["metadata"]["labels"][K8S_LABEL_TEMPLATE], "coder");
    assert!(t["metadata"]["labels"].get(K8S_LABEL_OWNER_PID).is_none());
    let w = p.warm_pool_manifest("coder-pool", "coder", 3);
    assert_eq!((w["kind"].as_str(), w["spec"]["replicas"].as_u64()), (Some("SandboxWarmPool"), Some(3)));
    assert_eq!(w["spec"]["sandboxTemplateRef"]["name"], "coder");
    let c = p.claim_manifest(&spec(proxied()), "sbx-2", "coder");
    assert_eq!(c["kind"], "SandboxClaim");
    assert_eq!(c["apiVersion"], "extensions.agents.x-k8s.io/v1alpha1");
    assert_eq!(c["spec"]["sandboxTemplateRef"]["name"], "coder");
    let bundle = p.template_bundle("coder", &spec(proxied()), 2);
    let kinds: Vec<&str> = bundle["items"].as_array().unwrap().iter().map(|i| i["kind"].as_str().unwrap()).collect();
    assert_eq!(kinds, ["NetworkPolicy", "SandboxTemplate", "SandboxWarmPool"]);
}

#[test]
fn network_policy_allows_only_proxy() {
    let cfg = K8sConfig {
        proxy: Some(K8sProxyTarget {
            pod_selector: BTreeMap::from([("app".into(), "sentinel".into())]),
            namespace_selector: BTreeMap::from([("name".into(), "agent-swarm".into())]),
            port: 3128,
            ..K8sProxyTarget::default()
        }),
        ..K8sConfig::default()
    };
    let p = K8sAgentSandboxProvider::new(cfg);
    let np = p.network_policy_manifest("x", (K8S_LABEL_SANDBOX, "sbx-1"), &proxied()).unwrap();
    assert_eq!(np["spec"]["policyTypes"], json!(["Ingress", "Egress"]));
    assert_eq!(np["spec"]["ingress"], json!([]));
    let rule = &np["spec"]["egress"][0];
    assert_eq!(rule["to"][0]["podSelector"]["matchLabels"]["app"], "sentinel");
    assert_eq!(rule["ports"][0]["port"], 3128);
    assert_eq!(np["spec"]["egress"].as_array().unwrap().len(), 1);
    let none = p.network_policy_manifest("x", (K8S_LABEL_SANDBOX, "sbx-1"), &NetworkMode::None).unwrap();
    assert_eq!(none["spec"]["egress"], json!([]));
    assert!(p.network_policy_manifest("x", (K8S_LABEL_SANDBOX, "s"), &NetworkMode::Host).is_none());
    let unconfigured = K8sAgentSandboxProvider::new(K8sConfig::default());
    let np = unconfigured.network_policy_manifest("x", (K8S_LABEL_SANDBOX, "s"), &proxied()).unwrap();
    assert_eq!(np["spec"]["egress"], json!([]), "proxy-only without a proxy target must deny all egress");
    let bundle = p.direct_bundle(&spec(proxied()), "sbx-1");
    assert_eq!(bundle["items"][0]["metadata"]["name"], "sbx-1-egress");
    assert_eq!(bundle["items"][1]["kind"], "Sandbox");
}

#[test]
fn exec_wrapping_and_helpers() {
    let p = K8sAgentSandboxProvider::new(K8sConfig { context: Some("prod".into()), ..K8sConfig::default() });
    let handle = SandboxHandle {
        id: "sbx-1".into(),
        tier: SandboxTier::K8sSandbox,
        provider: "k8s".into(),
        root: PathBuf::new(),
        home: "/home/agent".into(),
        tmp: "/tmp".into(),
        workdir: "/workspace".into(),
        env: BTreeMap::from([("HOME".into(), "/home/agent".into())]),
        native_id: Some("pod-abc".into()),
        created_at_ms: 0,
    };
    let w = p
        .wrap_process(
            &handle,
            ProcessSpec::new("ls")
                .arg("-la")
                .env("HOME", "/root")
                .env("A", "b")
                .env("SECRET", "sk-canary-k8s-example-00"),
        )
        .unwrap();
    assert_eq!(w.program, "kubectl");
    assert_eq!(w.args[..4], ["--context", "prod", "-n", "agent-swarm"]);
    assert_eq!(w.args[4..10], ["exec", "-i", "pod-abc", "-c", "agent", "--"]);
    assert!(w.args.contains(&"HOME=/home/agent".to_owned()));
    assert!(!w.args.contains(&"HOME=/root".to_owned()));
    assert!(!w.args.contains(&"A=b".to_owned()));
    assert!(!w.args.iter().any(|a| a.contains("sk-canary-k8s-example-00")));
    assert_eq!(w.guest_env_stdin.get("A").map(String::as_str), Some("b"));
    assert_eq!(w.guest_env_stdin.get("SECRET").map(String::as_str), Some("sk-canary-k8s-example-00"));
    assert!(!format!("{w:?}").contains("sk-canary-k8s-example-00"));
    assert_eq!(w.args[w.args.len() - 3..], ["/workspace", "ls", "-la"]);
    assert_eq!(p.delete_args("sbx-1", true)[1], "sandboxclaim/sbx-1");
    assert_eq!(p.delete_args("sbx-1", false)[1..3], ["sandbox/sbx-1", "networkpolicy/sbx-1-egress"]);
    assert!(is_dns_label("sbx-1") && !is_dns_label("Sbx_1") && !is_dns_label("-x"));
    let claim = json!({ "status": { "sandbox": { "Name": "coder-xyz" } } });
    assert_eq!(claim_sandbox_name(&claim).as_deref(), Some("coder-xyz"));
    let rows = parse_owned_objects(
            r#"{"items":[{"kind":"SandboxClaim","metadata":{"name":"sbx-9","labels":{"agent-swarm.io/owner-pid":"77","agent-swarm.io/owner-host":"h"}}}]}"#,
        )
        .unwrap();
    assert_eq!(
        rows[0],
        K8sOwnedObject {
            kind: "sandboxclaim".into(),
            name: "sbx-9".into(),
            owner_pid: Some(77),
            owner_host: "h".into()
        }
    );
}

#[tokio::test]
async fn create_rejects_bad_ids_and_tiers_without_kubectl() {
    let p = K8sAgentSandboxProvider::new(K8sConfig { kubectl: "/nonexistent/kubectl".into(), ..K8sConfig::default() });
    let bad = SandboxSpec { sandbox_id: Some("Bad_ID".into()), ..SandboxSpec::default() };
    assert!(matches!(p.create(&bad).await, Err(SwarmError::InvalidRequest(_))));
    assert!(matches!(p.create(&SandboxSpec::default()).await, Err(SwarmError::Sandbox(_))));
    assert_eq!(p.tier(), SandboxTier::K8sSandbox);
    // Plain runtime_class (None or runc) reports Container tier, not K8sSandbox.
    let plain = K8sAgentSandboxProvider::new(K8sConfig { runtime_class: None, ..K8sConfig::default() });
    assert_eq!(plain.tier(), SandboxTier::Container);
    let runc = K8sAgentSandboxProvider::new(K8sConfig { runtime_class: Some("runc".into()), ..K8sConfig::default() });
    assert_eq!(runc.tier(), SandboxTier::Container);
    // PodList without per-item kind still parses cleanly.
    let rows = parse_owned_objects(
            r#"{"apiVersion":"v1","kind":"PodList","items":[{"metadata":{"name":"sbx-7","labels":{"agent-swarm.io/owner-pid":"99","agent-swarm.io/owner-host":"h"}}}]}"#,
        )
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].kind, "pod");
    assert_eq!(rows[0].name, "sbx-7");
    // Running pod with Ready=False is NOT ready; Succeeded pod fails fast.
    assert_eq!(
        pod_is_ready(&json!({"status":{"phase":"Running","conditions":[{"type":"Ready","status":"False"}]}})),
        Ok(false)
    );
    assert!(pod_is_ready(&json!({"status":{"phase":"Succeeded"}})).is_err());
}
