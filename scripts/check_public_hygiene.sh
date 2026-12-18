#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

python3 - <<'PY'
import json
import os
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path.cwd()

errors = []

def fail(msg: str) -> None:
    errors.append(msg)

# 1. Required governance & Apache-2.0 license files
required_files = [
    "LICENSE",
    "NOTICE",
    "SECURITY.md",
    "TRADEMARKS.md",
    "AGENTS.md",
    "CONTRIBUTING.md",
    "deny.toml",
    "proto/agent_swarm/v1/swarm.proto",
    "sdks/python/LICENSE",
    "sdks/python/NOTICE",
    "sdks/ts/LICENSE",
    "sdks/ts/NOTICE",
    "packages/trajectory-template/LICENSE",
    "packages/trajectory-template/NOTICE",
]
for rel in required_files:
    p = ROOT / rel
    if not p.is_file() or p.stat().st_size == 0:
        fail(f"missing or empty required file: {rel}")

for rel in (
    "LICENSE-MIT",
    "LICENSE-APACHE",
    "sdks/python/LICENSE-MIT",
    "sdks/python/LICENSE-APACHE",
    "sdks/ts/LICENSE-MIT",
    "sdks/ts/LICENSE-APACHE",
):
    if (ROOT / rel).exists():
        fail(f"legacy dual-license file must be removed: {rel}")

# 2. Apache-2.0-only metadata & verbatim LICENSE/NOTICE checks
root_lic = (ROOT / "LICENSE").read_text(encoding="utf-8", errors="replace")
if (
    "Apache License" not in root_lic
    or "Version 2.0, January 2004" not in root_lic
    or "END OF TERMS AND CONDITIONS" not in root_lic
):
    fail("root LICENSE must contain complete verbatim Apache License, Version 2.0 text")
for sdk_lic_rel in ("sdks/python/LICENSE", "sdks/ts/LICENSE", "packages/trajectory-template/LICENSE"):
    sdk_lic_path = ROOT / sdk_lic_rel
    if sdk_lic_path.is_file() and sdk_lic_path.read_text(encoding="utf-8", errors="replace") != root_lic:
        fail(f"{sdk_lic_rel} must match root LICENSE verbatim")

root_notice = (ROOT / "NOTICE").read_text(encoding="utf-8", errors="replace")
if "Apache License, Version 2.0" not in root_notice:
    fail("root NOTICE must reference Apache License, Version 2.0")
if re.search(r"\bMIT\b|dual[- ]licens|LICENSE-MIT|LICENSE-APACHE", root_notice, re.IGNORECASE):
    fail("root NOTICE must be Apache-2.0 only")
for sdk_notice_rel in ("sdks/python/NOTICE", "sdks/ts/NOTICE", "packages/trajectory-template/NOTICE"):
    sdk_notice_path = ROOT / sdk_notice_rel
    if sdk_notice_path.is_file() and sdk_notice_path.read_text(encoding="utf-8", errors="replace") != root_notice:
        fail(f"{sdk_notice_rel} must match root NOTICE verbatim")

cargo_toml = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
if 'license = "Apache-2.0"' not in cargo_toml:
    fail('root Cargo.toml must declare license = "Apache-2.0"')

py_toml = (ROOT / "sdks/python/pyproject.toml").read_text(encoding="utf-8")
if 'license = "Apache-2.0"' not in py_toml:
    fail('sdks/python/pyproject.toml must declare license = "Apache-2.0"')
if 'license-files = ["LICENSE", "NOTICE"]' not in py_toml:
    fail('sdks/python/pyproject.toml must declare license-files = ["LICENSE", "NOTICE"]')

ts_pkg = json.loads((ROOT / "sdks/ts/package.json").read_text(encoding="utf-8"))
if ts_pkg.get("license") != "Apache-2.0":
    fail('sdks/ts/package.json must declare "license": "Apache-2.0"')
ts_files = set(ts_pkg.get("files") or [])
if not {"LICENSE", "NOTICE"}.issubset(ts_files):
    fail('sdks/ts/package.json "files" must include "LICENSE" and "NOTICE"')

ts_lock_path = ROOT / "sdks/ts/package-lock.json"
if ts_lock_path.is_file():
    ts_lock = json.loads(ts_lock_path.read_text(encoding="utf-8"))
    if (ts_lock.get("packages") or {}).get("", {}).get("license") != "Apache-2.0":
        fail('sdks/ts/package-lock.json root package must declare "license": "Apache-2.0"')

# 3. Rust-first + thin Protobuf-only SDK boundary checks
if (ROOT / "sdks/python/native").exists():
    fail("sdks/python/native must be removed; Python SDK must remain a thin Protobuf adapter")

if ts_pkg.get("dependencies"):
    fail(f"sdks/ts/package.json must have zero runtime dependencies, found: {ts_pkg['dependencies']}")

traj_pkg_path = ROOT / "packages/trajectory-template/package.json"
if traj_pkg_path.is_file():
    traj_pkg = json.loads(traj_pkg_path.read_text(encoding="utf-8"))
    if traj_pkg.get("license") != "Apache-2.0":
        fail('packages/trajectory-template/package.json must declare "license": "Apache-2.0"')
    if not {"LICENSE", "NOTICE"}.issubset(set(traj_pkg.get("files") or [])):
        fail('packages/trajectory-template/package.json "files" must include "LICENSE" and "NOTICE"')
    if traj_pkg.get("dependencies"):
        fail(f"packages/trajectory-template must have zero runtime dependencies, found: {traj_pkg['dependencies']}")

import tomllib

py_meta = tomllib.loads(py_toml)
py_deps = py_meta.get("project", {}).get("dependencies") or []
def _dep_name(spec: str) -> str:
    return re.split(r"[\s\[<>=!~;,]", spec.strip(), maxsplit=1)[0].lower()

if len(py_deps) != 1 or _dep_name(py_deps[0]) != "httpx":
    fail(f"sdks/python/pyproject.toml runtime dependencies must contain only httpx, found: {py_deps!r}")

skip_dirs = {".git", ".jj", "node_modules", "dist", ".venv", "target", "__pycache__", ".pytest_cache"}

def walk_files(base: pathlib.Path):
    out = []
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = sorted(d for d in dirnames if d not in skip_dirs)
        for fn in sorted(filenames):
            if fn == ".git":
                continue
            out.append(pathlib.Path(dirpath) / fn)
    return out

for bad_dir in walk_files(ROOT / "sdks"):
    if bad_dir.suffix in {".py", ".ts"}:
        txt = bad_dir.read_text(encoding="utf-8", errors="ignore")
        for forbidden_sdk in (
            "import subprocess",
            "from subprocess",
            "import pty",
            "child_process",
            "LD_PRELOAD",
            "WarmPool",
            "AuthPool",
            "UsageLedger",
            "SentinelProxy",
            "LeakRedactor",
        ):
            if forbidden_sdk in txt:
                fail(f"business/sandbox logic leaked into SDK file {bad_dir.relative_to(ROOT)}: {forbidden_sdk}")

# 4. Protobuf self-containment check (zero external imports)
for proto_file in (ROOT / "proto").rglob("*.proto"):
    for lineno, line in enumerate(proto_file.read_text(encoding="utf-8").splitlines(), 1):
        if re.match(r"^\s*import\s+", line):
            fail(f"external proto import forbidden in {proto_file.relative_to(ROOT)}:{lineno}: {line.strip()}")

# 5. Generic personal-path / dotenv hygiene + optional external blocklist
path_leak_re = re.compile(
    r"(?:/home/(?!agent\b)[A-Za-z0-9_.-]+|/Users/[A-Za-z0-9_.-]+|C:\\+Users\\+[A-Za-z0-9_.-]+)"
)

extra_blocklist_re = None
extra_blocklist_path = os.environ.get("AGENT_SWARM_EXTRA_BLOCKLIST_FILE", "").strip()
if extra_blocklist_path:
    bp = pathlib.Path(extra_blocklist_path)
    if not bp.is_file():
        fail(f"AGENT_SWARM_EXTRA_BLOCKLIST_FILE does not exist or is not a file: {extra_blocklist_path}")
    else:
        patterns = [
            line.strip()
            for line in bp.read_text(encoding="utf-8", errors="replace").splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]
        if patterns:
            extra_blocklist_re = re.compile("|".join(patterns), re.IGNORECASE)

repo_files = walk_files(ROOT)

for path in repo_files:
    rel = path.relative_to(ROOT).as_posix()
    if path.name.startswith(".env") and path.name != ".env.example":
        fail(f"disallowed environment file present: {rel}")
    if rel == "scripts/check_public_hygiene.sh":
        continue
    try:
        raw = path.read_bytes()
    except OSError as exc:
        fail(f"cannot read {rel}: {exc}")
        continue
    if b"\x00" in raw:
        continue
    text = raw.decode("utf-8", errors="replace")
    for lineno, line in enumerate(text.splitlines(), 1):
        pm = path_leak_re.search(line)
        if pm:
            fail(f"personal/host path leak in {rel}:{lineno}: {pm.group(0)!r}")
        if extra_blocklist_re is not None:
            em = extra_blocklist_re.search(line)
            if em:
                fail(f"external blocklist term match in {rel}:{lineno}: {em.group(0)!r}")

# 5b. Reject residual first-party dual-licensing / MIT-license-file references
dual_re = re.compile(r"LICENSE-MIT|LICENSE-APACHE|MIT\s+OR\s+Apache-2\.0|dual[- ]licens", re.IGNORECASE)
for path in repo_files:
    rel = path.relative_to(ROOT).as_posix()
    if rel in {
        "scripts/check_public_hygiene.sh",
        "Cargo.lock",
        "sdks/ts/package-lock.json",
        "packages/trajectory-template/package-lock.json",
    }:
        continue
    try:
        raw = path.read_bytes()
    except OSError:
        continue
    if b"\x00" in raw:
        continue
    text = raw.decode("utf-8", errors="replace")
    for lineno, line in enumerate(text.splitlines(), 1):
        m = dual_re.search(line)
        if m:
            fail(f"residual dual-license or legacy license-file reference in {rel}:{lineno}: {m.group(0)!r}")

# 6. Secret scan (real credentials must never appear in repo)
secret_patterns = [
    re.compile(r"sk-proj-[A-Za-z0-9_-]{16,}"),
    re.compile(r"sk-ant-[A-Za-z0-9_-]{16,}"),
    re.compile(r"sk[-_]live[-_][A-Za-z0-9_-]{16,}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{24,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{22,}"),
    re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}"),
    re.compile(r"AIza[0-9A-Za-z_-]{35}"),
    re.compile(r"xox[baprs]-[0-9A-Za-z-]{16,}"),
    re.compile(r"\bhf_[A-Za-z0-9]{20,}"),
    re.compile(r"glpat-[0-9A-Za-z_-]{20,}"),
    re.compile(r"\bnpm_[A-Za-z0-9]{30,}"),
    re.compile(r"pypi-AgE[A-Za-z0-9_-]{20,}"),
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
]
dummy_markers = ("canary", "example", "not-a-secret", "0123456789", "abcdefghij", "replace_with", "placeholder")
ssh_or_priv_re = re.compile(r"git@github\.com:|git\+ssh://")
for path in repo_files:
    rel = path.relative_to(ROOT).as_posix()
    if rel == "scripts/check_public_hygiene.sh":
        continue
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        continue
    for lineno, line in enumerate(text.splitlines(), 1):
        if ssh_or_priv_re.search(line):
            fail(f"SSH git URL forbidden in public repo {rel}:{lineno}")
        for pat in secret_patterns:
            m = pat.search(line)
            if not m:
                continue
            token = m.group(0)
            if any(marker in token.lower() for marker in dummy_markers):
                continue
            if token.startswith("-----BEGIN") and any(
                k in rel for k in ("redact", "secret_guard", "test")
            ):
                continue
            fail(f"potential secret detected in {rel}:{lineno}: {token[:12]}...")

# 7. Cargo SPDX permissive license check via `cargo metadata`
ALLOWED_LICENSES = {
    "0BSD",
    "Apache-2.0",
    "Apache-2.0 WITH LLVM-exception",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "CC0-1.0",
    "CDLA-Permissive-2.0",
    "ISC",
    "MIT",
    "MIT-0",
    "Unicode-3.0",
    "Unlicense",
    "Zlib",
}

def tokenize_spdx(expr: str):
    expr = expr.replace("/", " OR ")
    return re.findall(r"\(|\)|\bAND\b|\bOR\b|\bWITH\b|[A-Za-z0-9.\-+]+", expr)

def eval_spdx(tokens):
    pos = 0

    def parse_or():
        nonlocal pos
        val = parse_and()
        while pos < len(tokens) and tokens[pos] == "OR":
            pos += 1
            rhs = parse_and()
            val = val or rhs
        return val

    def parse_and():
        nonlocal pos
        val = parse_atom()
        while pos < len(tokens) and tokens[pos] == "AND":
            pos += 1
            rhs = parse_atom()
            val = val and rhs
        return val

    def parse_atom():
        nonlocal pos
        if pos >= len(tokens):
            return False
        tok = tokens[pos]
        if tok == "(":
            pos += 1
            val = parse_or()
            if pos < len(tokens) and tokens[pos] == ")":
                pos += 1
            return val
        pos += 1
        if pos + 1 < len(tokens) and tokens[pos] == "WITH":
            exc = tokens[pos + 1]
            pos += 2
            return f"{tok} WITH {exc}" in ALLOWED_LICENSES
        return tok in ALLOWED_LICENSES

    return parse_or() and pos == len(tokens)

meta_cmd = ["cargo", "metadata", "--format-version", "1", "--locked"]
meta_proc = subprocess.run(meta_cmd, capture_output=True, text=True, check=False)
if meta_proc.returncode != 0:
    fail(f"cargo metadata failed: {meta_proc.stderr.strip()}")
else:
    meta = json.loads(meta_proc.stdout)
    pkg_by_id = {p["id"]: p for p in meta["packages"]}
    resolve_nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    visited = set()
    stack = list(meta["workspace_members"])
    while stack:
        pid = stack.pop()
        if pid in visited:
            continue
        visited.add(pid)
        node = resolve_nodes.get(pid)
        if node:
            stack.extend(node.get("dependencies", []))
    workspace_ids = set(meta.get("workspace_members") or [])
    for pid in sorted(visited):
        pkg = pkg_by_id[pid]
        lic = pkg.get("license")
        if not lic:
            fail(f"crate {pkg['name']} {pkg['version']} is missing SPDX license field")
            continue
        if pid in workspace_ids:
            if lic != "Apache-2.0":
                fail(f"workspace crate {pkg['name']} {pkg['version']} must declare Apache-2.0 only, got {lic!r}")
            continue
        if not eval_spdx(tokenize_spdx(lic)):
            fail(f"crate {pkg['name']} {pkg['version']} uses disallowed license: {lic}")

if errors:
    for err in errors:
        print(f"HYGIENE FAIL: {err}", file=sys.stderr)
    sys.exit(1)

print("HYGIENE OK: zero leaks, zero secrets, Apache-2.0-only first-party licensing, thin SDK boundary, and SPDX permissive deps verified.")
PY
