//! Guards the declared workspace `rust-version` (MSRV) against the locked
//! dependency graph: every workspace member must declare an MSRV at least as
//! new as the newest `rust-version` of any locked dependency. Otherwise
//! `cargo` happily accepts a toolchain that cannot actually build the
//! workspace (the declared `1.85` drifted below locked deps requiring `1.95`).

use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;

type RustVersion = (u64, u64, u64);

fn parse_rust_version(raw: &str) -> RustVersion {
    let mut parts = raw
        .split('.')
        .map(|part| part.parse::<u64>().unwrap_or_else(|_| panic!("non-numeric rust-version component in {raw:?}")));
    let major = parts.next().unwrap_or_else(|| panic!("empty rust-version {raw:?}"));
    let minor = parts.next().unwrap_or(0);
    let patch = parts.next().unwrap_or(0);
    assert!(parts.next().is_none(), "rust-version {raw:?} has too many components");
    (major, minor, patch)
}

fn locked_metadata() -> Value {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.toml");
    let output = Command::new(cargo)
        .args(["metadata", "--locked", "--format-version", "1", "--manifest-path"])
        .arg(&manifest)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .expect("spawn cargo metadata");
    assert!(output.status.success(), "cargo metadata --locked failed: {}", String::from_utf8_lossy(&output.stderr));
    serde_json::from_slice(&output.stdout).expect("cargo metadata JSON")
}

#[test]
fn parse_rust_version_handles_short_and_full_forms() {
    assert_eq!(parse_rust_version("1.85"), (1, 85, 0));
    assert_eq!(parse_rust_version("1.95.0"), (1, 95, 0));
    assert!(parse_rust_version("1.89") > parse_rust_version("1.88.0"));
    assert!(parse_rust_version("1.95.0") > parse_rust_version("1.85"));
}

#[test]
fn workspace_rust_version_covers_every_locked_dependency() {
    let meta = locked_metadata();
    let workspace: Vec<&str> = meta["workspace_members"]
        .as_array()
        .expect("workspace_members")
        .iter()
        .map(|id| id.as_str().expect("member id"))
        .collect();
    let resolved: Vec<&str> = meta["resolve"]["nodes"]
        .as_array()
        .expect("resolve.nodes")
        .iter()
        .map(|node| node["id"].as_str().expect("node id"))
        .collect();
    let packages = meta["packages"].as_array().expect("packages");

    let mut newest_dep: Option<(RustVersion, String)> = None;
    let mut members: Vec<(String, RustVersion)> = Vec::new();
    for pkg in packages {
        let id = pkg["id"].as_str().expect("package id");
        let name = pkg["name"].as_str().expect("package name");
        let declared = pkg["rust_version"].as_str().map(parse_rust_version);
        if workspace.contains(&id) {
            let declared = declared.unwrap_or_else(|| panic!("workspace member {name} must declare rust-version"));
            members.push((name.to_owned(), declared));
        } else if resolved.contains(&id)
            && let Some(version) = declared
            && newest_dep.as_ref().is_none_or(|(newest, _)| version > *newest)
        {
            let label = format!("{name} {}", pkg["version"].as_str().unwrap_or("?"));
            newest_dep = Some((version, label));
        }
    }

    assert_eq!(members.len(), workspace.len(), "every workspace member is listed in packages");
    let (floor, culprit) = newest_dep.expect("at least one locked dependency declares rust-version");
    let first = members[0].1;
    for (name, declared) in &members {
        assert_eq!(*declared, first, "{name} must inherit the single workspace rust-version");
        assert!(
            *declared >= floor,
            "{name} declares rust-version {declared:?} but locked dependency {culprit} requires {floor:?}"
        );
    }
}
