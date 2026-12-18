//! Typed Kubernetes manifest builders backed by [`k8s_openapi`].

use super::config::{
    K8S_LABEL_CREATED_AT_MS, K8S_LABEL_MANAGED, K8S_LABEL_OWNER_HOST, K8S_LABEL_OWNER_PID, K8S_LABEL_SANDBOX,
    K8S_LABEL_TEMPLATE, K8S_LABEL_TENANT, K8S_LABEL_TTL_S, K8sConfig, is_label_key, is_label_value,
};
use agent_swarm_core::{NetworkMode, SandboxSpec, now_ms};
use k8s_openapi::api::core::v1::{
    Capabilities, Container, EmptyDirVolumeSource, EnvVar, Pod, PodSecurityContext, PodSpec, ResourceRequirements,
    SeccompProfile, SecurityContext, Volume, VolumeMount,
};
use k8s_openapi::api::networking::v1::{
    IPBlock, NetworkPolicy, NetworkPolicyEgressRule, NetworkPolicyPeer, NetworkPolicyPort, NetworkPolicySpec,
};
use k8s_openapi::apimachinery::pkg::api::resource::Quantity;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{LabelSelector, ObjectMeta};
use k8s_openapi::apimachinery::pkg::util::intstr::IntOrString;
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub(super) fn owner_labels(
    cfg: &K8sConfig,
    host: &str,
    id: Option<&str>,
    spec: &SandboxSpec,
) -> BTreeMap<String, String> {
    let mut l = BTreeMap::new();
    for (k, v) in &spec.labels {
        if is_label_key(k) && is_label_value(v) {
            l.insert(k.clone(), v.clone());
        }
    }
    l.insert(K8S_LABEL_MANAGED.into(), "true".into());
    l.insert(K8S_LABEL_OWNER_PID.into(), std::process::id().to_string());
    l.insert(K8S_LABEL_OWNER_HOST.into(), host.to_owned());
    l.insert(K8S_LABEL_CREATED_AT_MS.into(), now_ms().to_string());
    if let Some(ttl) = cfg.pod_ttl_s {
        l.insert(K8S_LABEL_TTL_S.into(), ttl.to_string());
    }
    if let Some(t) = spec.tenant_id.as_deref().filter(|t| is_label_value(t)) {
        l.insert(K8S_LABEL_TENANT.into(), t.to_owned());
    }
    if let Some(id) = id {
        l.insert(K8S_LABEL_SANDBOX.into(), id.to_owned());
    }
    l
}

pub(super) fn build_pod_spec(cfg: &K8sConfig, spec: &SandboxSpec, restart_policy: Option<&str>) -> PodSpec {
    let image = spec.image.clone().unwrap_or_else(|| cfg.default_image.clone());
    let millis = spec.limits.cpu_millis.max(10);
    let mem = spec.limits.memory_mb.max(16);
    let resources_map = BTreeMap::from([
        ("cpu".to_owned(), Quantity(format!("{millis}m"))),
        ("memory".to_owned(), Quantity(format!("{mem}Mi"))),
    ]);
    let scratch = |name: &str| Volume {
        name: name.to_owned(),
        empty_dir: Some(EmptyDirVolumeSource {
            medium: Some("Memory".into()),
            size_limit: Some(Quantity(format!("{}Mi", cfg.scratch_mb))),
        }),
        ..Default::default()
    };
    let ev = |name: &str, value: String| EnvVar { name: name.to_owned(), value: Some(value), ..Default::default() };
    let mut env = vec![ev("HOME", cfg.home.clone()), ev("TMPDIR", cfg.tmp.clone())];
    match &spec.network {
        NetworkMode::ProxyOnly { proxy_url } => {
            for k in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"] {
                env.push(ev(k, proxy_url.clone()));
            }
            env.push(ev("NO_PROXY", String::new()));
            env.push(ev("no_proxy", String::new()));
            env.push(ev("SWARM_EGRESS_REQUIRE_PROXY", "1".into()));
            env.push(ev("SWARM_EGRESS_PROXY", proxy_url.clone()));
        }
        NetworkMode::None => {
            env.push(ev("SWARM_EGRESS_REQUIRE_PROXY", "1".into()));
        }
        NetworkMode::Host => {}
    }
    let uid = i64::from(cfg.run_as);
    PodSpec {
        automount_service_account_token: Some(false),
        enable_service_links: Some(false),
        host_network: Some(false),
        host_pid: Some(false),
        host_ipc: Some(false),
        runtime_class_name: cfg.runtime_class.clone(),
        active_deadline_seconds: cfg.pod_ttl_s.map(|t| i64::try_from(t.max(1)).unwrap_or(i64::MAX)),
        restart_policy: restart_policy.map(str::to_owned),
        security_context: Some(PodSecurityContext {
            run_as_non_root: Some(true),
            run_as_user: Some(uid),
            run_as_group: Some(uid),
            fs_group: Some(uid),
            seccomp_profile: Some(SeccompProfile { type_: "RuntimeDefault".into(), ..Default::default() }),
            ..Default::default()
        }),
        containers: vec![Container {
            name: cfg.container_name.clone(),
            image: Some(image),
            command: Some(vec!["sleep".into(), "infinity".into()]),
            working_dir: Some(cfg.workdir.clone()),
            env: Some(env),
            security_context: Some(SecurityContext {
                run_as_non_root: Some(true),
                privileged: Some(false),
                allow_privilege_escalation: Some(false),
                read_only_root_filesystem: Some(true),
                capabilities: Some(Capabilities { drop: Some(vec!["ALL".into()]), ..Default::default() }),
                ..Default::default()
            }),
            resources: Some(ResourceRequirements {
                limits: Some(resources_map.clone()),
                requests: Some(resources_map),
                ..Default::default()
            }),
            volume_mounts: Some(vec![
                VolumeMount { name: "home".into(), mount_path: cfg.home.clone(), ..Default::default() },
                VolumeMount { name: "tmp".into(), mount_path: cfg.tmp.clone(), ..Default::default() },
                VolumeMount { name: "workspace".into(), mount_path: cfg.workdir.clone(), ..Default::default() },
            ]),
            ..Default::default()
        }],
        volumes: Some(vec![scratch("home"), scratch("tmp"), scratch("workspace")]),
        ..Default::default()
    }
}

pub(super) fn build_pod(cfg: &K8sConfig, host: &str, spec: &SandboxSpec, id: &str) -> Pod {
    Pod {
        metadata: ObjectMeta {
            name: Some(id.to_owned()),
            namespace: Some(cfg.namespace.clone()),
            labels: Some(owner_labels(cfg, host, Some(id), spec)),
            ..Default::default()
        },
        spec: Some(build_pod_spec(cfg, spec, Some("Never"))),
        ..Default::default()
    }
}

pub(super) fn build_network_policy(
    cfg: &K8sConfig,
    name: &str,
    selector: (&str, &str),
    network: &NetworkMode,
) -> Option<NetworkPolicy> {
    let egress = match network {
        NetworkMode::Host => return None,
        NetworkMode::None => Vec::new(),
        NetworkMode::ProxyOnly { .. } => match &cfg.proxy {
            Some(p) if p.port != 0 && (p.cidr.is_some() || !p.pod_selector.is_empty()) => {
                let peer = if let Some(cidr) = &p.cidr {
                    let trimmed = cidr.trim();
                    let valid_cidr = trimmed.split_once('/').is_some_and(|(addr_s, pfx_s)| {
                        if let (Ok(ip), Ok(pfx)) = (addr_s.parse::<std::net::IpAddr>(), pfx_s.parse::<u8>()) {
                            let max = if ip.is_ipv4() { 32 } else { 128 };
                            pfx > 0 && pfx <= max
                        } else {
                            false
                        }
                    });
                    if !valid_cidr {
                        return build_network_policy(cfg, name, selector, &NetworkMode::None);
                    }
                    NetworkPolicyPeer {
                        ip_block: Some(IPBlock { cidr: trimmed.to_owned(), except: None }),
                        ..Default::default()
                    }
                } else {
                    NetworkPolicyPeer {
                        pod_selector: Some(LabelSelector {
                            match_labels: Some(p.pod_selector.clone()),
                            ..Default::default()
                        }),
                        namespace_selector: (!p.namespace_selector.is_empty()).then(|| LabelSelector {
                            match_labels: Some(p.namespace_selector.clone()),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }
                };
                vec![NetworkPolicyEgressRule {
                    to: Some(vec![peer]),
                    ports: Some(vec![NetworkPolicyPort {
                        protocol: Some("TCP".into()),
                        port: Some(IntOrString::Int(i32::from(p.port))),
                        end_port: None,
                    }]),
                }]
            }
            _ => Vec::new(),
        },
    };
    Some(NetworkPolicy {
        metadata: ObjectMeta {
            name: Some(name.to_owned()),
            namespace: Some(cfg.namespace.clone()),
            labels: Some(BTreeMap::from([(K8S_LABEL_MANAGED.into(), "true".into())])),
            ..Default::default()
        },
        spec: Some(NetworkPolicySpec {
            pod_selector: Some(LabelSelector {
                match_labels: Some(BTreeMap::from([(selector.0.into(), selector.1.into())])),
                ..Default::default()
            }),
            policy_types: Some(vec!["Ingress".into(), "Egress".into()]),
            ingress: Some(Vec::new()),
            egress: Some(egress),
        }),
    })
}

pub(super) fn pod_spec_value(cfg: &K8sConfig, spec: &SandboxSpec) -> Value {
    serde_json::to_value(build_pod_spec(cfg, spec, None)).expect("PodSpec serialization is infallible")
}

pub(super) fn pod_manifest_value(cfg: &K8sConfig, host: &str, spec: &SandboxSpec, id: &str) -> Value {
    serde_json::to_value(build_pod(cfg, host, spec, id)).expect("Pod serialization is infallible")
}

pub(super) fn network_policy_value(
    cfg: &K8sConfig,
    name: &str,
    selector: (&str, &str),
    network: &NetworkMode,
) -> Option<Value> {
    build_network_policy(cfg, name, selector, network)
        .map(|np| serde_json::to_value(np).expect("NetworkPolicy serialization is infallible"))
}

pub(super) fn sandbox_manifest_value(cfg: &K8sConfig, host: &str, spec: &SandboxSpec, id: &str) -> Value {
    let labels = owner_labels(cfg, host, Some(id), spec);
    json!({
        "apiVersion": cfg.sandbox_api_version,
        "kind": "Sandbox",
        "metadata": { "name": id, "namespace": cfg.namespace, "labels": labels },
        "spec": { "podTemplate": { "metadata": { "labels": labels }, "spec": pod_spec_value(cfg, spec) } }
    })
}

pub(super) fn template_manifest_value(cfg: &K8sConfig, host: &str, name: &str, spec: &SandboxSpec) -> Value {
    let mut labels = owner_labels(cfg, host, None, spec);
    labels.remove(K8S_LABEL_OWNER_PID);
    labels.remove(K8S_LABEL_OWNER_HOST);
    labels.remove(K8S_LABEL_CREATED_AT_MS);
    labels.insert(K8S_LABEL_TEMPLATE.into(), name.to_owned());
    json!({
        "apiVersion": cfg.extensions_api_version,
        "kind": "SandboxTemplate",
        "metadata": { "name": name, "namespace": cfg.namespace, "labels": labels },
        "spec": { "podTemplate": { "metadata": { "labels": labels }, "spec": pod_spec_value(cfg, spec) } }
    })
}

pub(super) fn warm_pool_manifest_value(cfg: &K8sConfig, name: &str, template: &str, replicas: u32) -> Value {
    json!({
        "apiVersion": cfg.extensions_api_version,
        "kind": "SandboxWarmPool",
        "metadata": { "name": name, "namespace": cfg.namespace, "labels": { K8S_LABEL_MANAGED: "true" } },
        "spec": { "replicas": replicas, "sandboxTemplateRef": { "name": template } }
    })
}

pub(super) fn claim_manifest_value(cfg: &K8sConfig, host: &str, spec: &SandboxSpec, id: &str, template: &str) -> Value {
    json!({
        "apiVersion": cfg.extensions_api_version,
        "kind": "SandboxClaim",
        "metadata": { "name": id, "namespace": cfg.namespace, "labels": owner_labels(cfg, host, Some(id), spec) },
        "spec": { "sandboxTemplateRef": { "name": template } }
    })
}
