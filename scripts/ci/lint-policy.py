#!/usr/bin/env python3
# Copyright 2026 Censgate LLC.
# Licensed under the Apache License, Version 2.0. See the LICENSE file
# in the project root for license information.
"""Rust lint policy gate (ENG-266).

  new-code --base REF   fail on the pedantic subset in Cargo.toml
                        `[workspace.metadata.lint-new-code]`, on lines added
                        since REF only (existing findings are reported)
  debt                  print remaining non-test unwrap()/expect() per crate
  self-test             prove the gate: each bad fixture fails, its fix passes

`debt` and `new-code` append Markdown to $GITHUB_STEP_SUMMARY when set.
"""

import argparse
import collections
import json
import os
import re
import subprocess
import sys
import tomllib
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CLIPPY = ["cargo", "clippy", "--workspace", "--all-features", "--message-format=json"]


def run(cmd, **kw):
    return subprocess.run(cmd, cwd=ROOT, text=True, capture_output=True, **kw)


def diagnostics(stdout):
    """Yield (package, lint, file, lines, rendered) for each lint diagnostic."""
    seen = set()
    for raw in stdout.splitlines():
        try:
            msg = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if msg.get("reason") != "compiler-message":
            continue
        diag = msg["message"]
        code = (diag.get("code") or {}).get("code")
        spans = [s for s in diag.get("spans", []) if s.get("is_primary")]
        if not code or not spans:
            continue
        pkg_id, _, frag = msg["package_id"].partition("#")
        pkg = frag.split("@")[0] if "@" in frag else pkg_id.rstrip("/").rsplit("/", 1)[-1]
        span = spans[0]
        key = (
            code,
            span["file_name"],
            span["line_start"],
            span["column_start"],
            span["line_end"],
            span["column_end"],
        )
        if key in seen:
            continue
        seen.add(key)
        lines = range(span["line_start"], span["line_end"] + 1)
        yield pkg, code, span["file_name"], lines, diag.get("rendered", "")


def summary(text):
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(text + "\n")


def added_lines(base):
    """Map file -> set of lines added in the worktree since `base`."""
    out = run(["git", "diff", "-U0", "--no-color", base, "--", "*.rs"])
    if out.returncode != 0:
        sys.exit(f"git diff {base} failed: {out.stderr.strip()}")
    added, current = collections.defaultdict(set), None
    for line in out.stdout.splitlines():
        if line.startswith("+++ "):
            current = None if line == "+++ /dev/null" else line[6:]
        elif line.startswith("@@") and current:
            m = re.search(r"\+(\d+)(?:,(\d+))?", line)
            start, count = int(m.group(1)), int(m.group(2) or "1")
            added[current].update(range(start, start + count))
    untracked = run(["git", "ls-files", "--others", "--exclude-standard", "--", "*.rs"])
    for path in untracked.stdout.split():
        n = len((ROOT / path).read_text(encoding="utf-8").splitlines())
        added[path].update(range(1, n + 1))
    return added


def new_code(base):
    meta = tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]["metadata"]
    lints = meta["lint-new-code"]["lints"]
    flags = [f for lint in lints for f in ("-W", lint)]
    out = run(CLIPPY + ["--all-targets", "--"] + flags)
    if out.returncode != 0:
        sys.stderr.write(out.stdout[-4000:] + out.stderr[-4000:])
        sys.exit("clippy failed before the new-code check could run")
    added = added_lines(base)
    wanted = set(lints)
    debt, fresh = collections.Counter(), []
    for _pkg, code, path, lines, rendered in diagnostics(out.stdout):
        if code not in wanted:
            continue
        if any(line in added.get(path, ()) for line in lines):
            fresh.append((code, path, lines.start, rendered))
        else:
            debt[code] += 1
    rows = "\n".join(f"| `{c}` | {n} |" for c, n in sorted(debt.items()))
    summary(f"### Pedantic subset: existing findings\n\n| Lint | Count |\n| --- | --- |\n{rows}\n")
    for code, path, line, rendered in fresh:
        sys.stderr.write(rendered)
        print(f"new-code finding: {code} {path}:{line}")
    if fresh:
        print(f"new-code: {len(fresh)} pedantic finding(s) on lines added since {base}")
        return 1
    print(f"new-code: no pedantic findings on lines added since {base}")
    return 0


def debt():
    out = run(
        CLIPPY
        + ["--lib", "--bins", "--"]
        + ["--force-warn", "clippy::unwrap_used", "--force-warn", "clippy::expect_used"]
    )
    if out.returncode != 0:
        sys.stderr.write(out.stdout[-4000:] + out.stderr[-4000:])
        sys.exit("clippy failed while counting unwrap/expect")
    meta = json.loads(run(["cargo", "metadata", "--no-deps", "--format-version=1"]).stdout)
    counts = {pkg["name"]: collections.Counter() for pkg in meta["packages"]}
    for pkg, code, _path, _line, _rendered in diagnostics(out.stdout):
        if code in ("clippy::unwrap_used", "clippy::expect_used"):
            counts.setdefault(pkg, collections.Counter())[code.split("::")[1].removesuffix("_used")] += 1
    rows = [
        f"| {pkg} | {c['unwrap']} | {c['expect']} |" for pkg, c in sorted(counts.items())
    ]
    table = "| Crate | unwrap | expect |\n| --- | --- | --- |\n" + "\n".join(rows)
    print(table)
    summary(f"### Remaining non-test unwrap/expect\n\n{table}\n")
    return 0


GATEWAY_HANDLER = """
/// Tenant named by the request headers.
pub fn tenant(headers: &axum::http::HeaderMap) -> &str {
    headers.get("x-tenant").unwrap().to_str().unwrap()
}
"""

GATEWAY_HANDLER_IN_TEST = """
#[cfg(test)]
mod tests {
    fn tenant(headers: &axum::http::HeaderMap) -> &str {
        headers.get("x-tenant").unwrap().to_str().unwrap()
    }

    #[test]
    fn reads_tenant() {
        let mut headers = axum::http::HeaderMap::new();
        headers.insert("x-tenant", "ten_example_one".parse().unwrap());
        assert_eq!(tenant(&headers), "ten_example_one");
    }
}
"""

# (name, crate, gate, expected lint, bad module, fixed module)
CASES = [
    ("gateway handler unwrap", "redact-gateway", "deny", "clippy::unwrap_used",
     GATEWAY_HANDLER, GATEWAY_HANDLER_IN_TEST),
    ("unsafe without allow", "redact-core", "deny", "unsafe_code",
     "/// Zero.\npub fn zero() -> u8 {\n    // SAFETY: reads a local.\n"
     "    unsafe { *(&0u8 as *const u8) }\n}\n",
     "/// Zero.\npub fn zero() -> u8 {\n    0\n}\n"),
    ("undocumented public item", "redact-core", "deny", "missing_docs",
     "pub fn answer() -> u8 {\n    42\n}\n",
     "/// The answer.\npub fn answer() -> u8 {\n    42\n}\n"),
    ("new truncating cast", "redact-core", "new", "clippy::cast_possible_truncation",
     "/// Low 32 bits.\npub fn low(x: u64) -> u32 {\n    x as u32\n}\n",
     "/// Low 32 bits.\npub fn low(x: u64) -> Option<u32> {\n    u32::try_from(x).ok()\n}\n"),
]


def with_fixture(crate, body, check):
    name = f"lint_selftest_{uuid.uuid4().hex[:8]}"
    lib = ROOT / "crates" / crate / "src" / "lib.rs"
    module = lib.parent / f"{name}.rs"
    original = lib.read_text(encoding="utf-8")
    try:
        module.write_text(body.lstrip(), encoding="utf-8")
        lib.write_text(original + f"\n/// Lint self-test fixture.\npub mod {name};\n", encoding="utf-8")
        return check()
    finally:
        lib.write_text(original, encoding="utf-8")
        module.unlink(missing_ok=True)


def deny_check(crate):
    out = run(["cargo", "clippy", "-p", crate, "--all-targets", "--all-features",
               "--message-format=json", "--", "-D", "warnings"])
    return out.returncode, {code for _p, code, *_ in diagnostics(out.stdout)}


def new_check():
    env = {k: v for k, v in os.environ.items() if k != "GITHUB_STEP_SUMMARY"}
    out = run([sys.executable, __file__, "new-code", "--base", "HEAD"], env=env)
    return out.returncode, set(re.findall(r"^new-code finding: (\S+)", out.stdout, re.M))


def self_test():
    status = run(["git", "status", "--porcelain", "--", "*.rs"])
    if status.stdout.strip():
        sys.exit("self-test needs a clean Rust worktree; commit or stash first")
    failures = 0
    for name, crate, gate, lint, bad, good in CASES:
        check = (lambda c=crate: deny_check(c)) if gate == "deny" else new_check
        code, lints = with_fixture(crate, bad, check)
        bad_ok = code != 0 and lint in lints
        code, _ = with_fixture(crate, good, check)
        good_ok = code == 0
        print(f"{'ok  ' if bad_ok else 'FAIL'} {name}: bad fixture fails with {lint}")
        print(f"{'ok  ' if good_ok else 'FAIL'} {name}: fixed fixture passes")
        failures += (not bad_ok) + (not good_ok)
    return 1 if failures else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    nc = sub.add_parser("new-code")
    nc.add_argument("--base", required=True)
    sub.add_parser("debt")
    sub.add_parser("self-test")
    args = parser.parse_args()
    if args.cmd == "new-code":
        return new_code(args.base)
    if args.cmd == "debt":
        return debt()
    return self_test()


if __name__ == "__main__":
    sys.exit(main())
