#!/usr/bin/env python3
"""Merge discipline gate (agent-guardrails O5.a).

One check for every PR, whoever wrote it:

  MD-BRIEF    the PR body carries the brief block (Scope, Tests, Forbidden, Done)
  MD-OUTCOME  `Intent: <intent-id> O<n>` names an intent outcome (checked against
              intents_dir when the repo keeps its intents; form only otherwise)
  MD-SCOPE    every changed file is inside `Scope:` or `Scope exceptions:`
  MD-TRAILER  every commit has an `Agent-Model-Family:` trailer from
              .github/review-policy.json
  MD-SIZE     over max_changed_lines non-generated lines needs a change class
              and a design link (ADR or intent section)
  MD-RISK     a high-risk path needs a change class and a design link
  MD-HOLD     any `hold*` label blocks
  MD-REVIEW   an unresolved REQUEST_CHANGES on the head SHA blocks
  MD-REVIEWER approvals and change requests from the PR author, an authoring
              identity, or a [bot] login not listed in reviewer.apps are findings;
              a review that carries the reviewer marker must be posted by a
              reviewer App. Human (non-[bot]) reviews from accounts on neither
              list are allowed

Policy lives in .github/merge-discipline.json and is read from the base. With
"mode": "report" findings are warnings and the check passes. This file is kept
identical in every censgate repo that runs it; repo differences belong in the
policy file. The public copy is censgate/redact scripts/merge-discipline.py.
This public repository does not require a private tracker-id line in the PR
body or commit messages; those ids must not appear in public history.

    scripts/merge-discipline.py --github-event "$GITHUB_EVENT_PATH" --reviews-file reviews.json
    scripts/merge-discipline.py --base <ref> --head <ref> --body-file pr.md [--label hold] [--reviews-file f]
    scripts/merge-discipline.py --self-test
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
POLICY_PATH = ".github/merge-discipline.json"
FAMILIES_PATH = ".github/review-policy.json"
FIXTURES_DIR = ROOT / "testdata" / "merge-discipline"
POLICY_KEYS = {
    "version",
    "mode",
    "max_changed_lines",
    "change_classes",
    "brief_fields",
    "generated",
    "high_risk",
    "intents_dir",
    "design_paths",
    "external_design_repos",
    "reviewer",
}
REVIEW_STATES = {"APPROVED", "CHANGES_REQUESTED"}
TRAILER_KEY = "Agent-Model-Family"

INTENT_LINE_RE = re.compile(r"(?mi)^[ \t]*Intent:[ \t]*(.+?)[ \t]*$")
OUTCOME_REF_RE = re.compile(r"([a-z0-9]+(?:-[a-z0-9]+)*)(?:\.intent\.md)?\s*[#/ ]\s*(O\d+)(?:\.[a-z])?\b")
CLASS_RE = re.compile(r"(?mi)^[ \t]*Change class:[ \t]*(\S+)[ \t]*$")
DESIGN_RE = re.compile(r"(?mi)^[ \t]*Design:[ \t]*(\S+)")
GITHUB_BLOB_RE = re.compile(r"^https://github\.com/([^/]+/[^/]+)/blob/[^/]+/(.+)$")


def field_re(name: str) -> re.Pattern[str]:
    return re.compile(r"(?mi)^[ \t]*" + re.escape(name) + r":[ \t]*(.*)$")


def glob_re(pattern: str) -> re.Pattern[str]:
    out, i = "", 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out, i = out + "(?:.*/)?", i + 3
        elif pattern.startswith("**", i):
            out, i = out + ".*", i + 2
        elif pattern[i] == "*":
            out, i = out + "[^/]*", i + 1
        elif pattern[i] == "?":
            out, i = out + "[^/]", i + 1
        else:
            out, i = out + re.escape(pattern[i]), i + 1
    return re.compile("^" + out + "$")


def matches_any(path: str, patterns: list[str]) -> bool:
    return any(glob_re(p).match(path) for p in patterns)


def clean_path(token: str) -> str:
    token = token.strip().strip("`")
    return token[2:] if token.startswith("./") else token


def in_scope(path: str, entries: list[str]) -> bool:
    for entry in filter(None, map(clean_path, entries)):
        if entry.endswith("/"):
            if path.startswith(entry):
                return True
        elif path == entry or path.startswith(entry + "/") or glob_re(entry).match(path):
            return True
    return False


def first_token(text: str) -> str:
    parts = text.strip().split()
    return clean_path(parts[0]) if parts else ""


def list_field(body: str, name: str) -> list[str]:
    """Comma-separated inline paths plus following `- path` bullets; text after a path is a note."""
    items: list[str] = []
    lines = body.splitlines()
    pat = field_re(name)
    for i, line in enumerate(lines):
        m = pat.match(line)
        if not m:
            continue
        items.extend(first_token(chunk) for chunk in m.group(1).split(","))
        for nxt in lines[i + 1 :]:
            b = re.match(r"^\s*[-*]\s+(.*)$", nxt)
            if not b:
                break
            items.append(first_token(b.group(1)))
    return [item for item in items if item]


def strip_comments(body: str) -> str:
    return re.sub(r"<!--.*?-->", "", body, flags=re.S)


def git(repo: pathlib.Path, *args: str) -> str:
    return subprocess.run(
        ["git", *args], cwd=repo, check=True, capture_output=True, text=True
    ).stdout


def read_json_at(repo: pathlib.Path, ref: str, rel: str) -> dict:
    return json.loads(git(repo, "show", f"{ref}:{rel}"))


def file_at(repo: pathlib.Path, ref: str, rel: str) -> str | None:
    try:
        return git(repo, "show", f"{ref}:{rel}")
    except subprocess.CalledProcessError:
        return None


def read_policy(repo: pathlib.Path, base_sha: str, head_sha: str, rel: str) -> dict:
    text = file_at(repo, base_sha, rel)
    if text is None:
        text = file_at(repo, head_sha, rel)
    if text is None:
        raise SystemExit(f"{rel} is missing on base and head")
    return json.loads(text)


def heading_anchors(markdown: str) -> set[str]:
    """GitHub-style heading anchors."""
    anchors: set[str] = set()
    for m in re.finditer(r"(?m)^#{1,6}[ \t]+(.+?)[ \t]*#*[ \t]*$", markdown):
        raw = m.group(1).strip()
        plain = re.sub(r"\[\^[^\]]*\]", "", raw)
        plain = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", plain)
        for text in {raw, plain}:
            anchors.add(re.sub(r"[^\w\- ]", "", text.lower()).replace(" ", "-"))
    return anchors


class Finding:
    def __init__(self, rule: str, message: str):
        self.rule, self.message = rule, message

    def __str__(self) -> str:
        return f"[{self.rule}] {self.message}"


def check(
    repo: pathlib.Path,
    base: str,
    head: str,
    body: str,
    labels: list[str],
    reviews: list[dict],
    author: str = "",
    policy_override: dict | None = None,
    repo_slug: str | None = None,
) -> list[Finding]:
    findings: list[Finding] = []
    body = strip_comments(body or "")
    try:
        head_sha = git(repo, "rev-parse", "--verify", f"{head}^{{commit}}").strip()
        base_sha = git(repo, "rev-parse", "--verify", f"{base}^{{commit}}").strip()
        mb = git(repo, "merge-base", base_sha, head_sha).strip()
    except subprocess.CalledProcessError as exc:
        return [Finding("MD-COMPARE", f"comparison ref missing or unrelated: {exc.stderr.strip()}")]

    # Policy comes from the base so a PR cannot loosen the rules it is checked
    # against; the head copy is used only when the base predates the file.
    policy = read_policy(repo, base_sha, head_sha, POLICY_PATH)
    policy.update(policy_override or {})
    intents_dir = policy.get("intents_dir")
    design_res = [re.compile(r) for r in policy["design_paths"]]
    external = {r.lower() for r in policy.get("external_design_repos", [])}
    own = (repo_slug if repo_slug is not None else os.environ.get("GITHUB_REPOSITORY", "")).lower()
    families = set(read_policy(repo, base_sha, head_sha, FAMILIES_PATH)["families"])

    def merged_texts(rel: str) -> list[str]:
        """The document as head and base have it, unless the PR deletes it."""
        head_text, base_text = file_at(repo, head_sha, rel), file_at(repo, base_sha, rel)
        if head_text is None and file_at(repo, mb, rel) is not None:
            return []
        return [t for t in (head_text, base_text) if t is not None]

    # Holds and reviews.
    for label in labels:
        if label.lower().startswith("hold"):
            findings.append(Finding("MD-HOLD", f"label '{label}' holds this PR; remove it to merge"))
    latest: dict[str, dict] = {}
    for review in reviews:
        state = (review.get("state") or "").upper()
        if state not in {"APPROVED", "CHANGES_REQUESTED", "DISMISSED"}:
            continue
        user = (review.get("user") or {}).get("login") or "?"
        latest[user] = review
    for user, review in sorted(latest.items()):
        if review.get("state", "").upper() == "CHANGES_REQUESTED" and review.get("commit_id") == head_sha:
            findings.append(
                Finding("MD-REVIEW", f"{user} requested changes on head {head_sha[:12]}; resolve before merge")
            )
    reviewer = policy.get("reviewer", {})
    reviewer_apps = {a.lower() for a in reviewer.get("apps", [])}
    authoring = {a.lower() for a in reviewer.get("authoring", [])}
    marker = reviewer.get("marker", "")
    for review in reviews:
        login = ((review.get("user") or {}).get("login") or "?").lower()
        state = (review.get("state") or "").upper()
        if login in reviewer_apps:
            continue
        if state in REVIEW_STATES and author and login == author.lower():
            findings.append(Finding("MD-REVIEWER", f"{login} reviewed its own PR; review must come from a reviewer App"))
        elif state in REVIEW_STATES and login in authoring:
            findings.append(
                Finding("MD-REVIEWER", f"{login} is an authoring identity; review must come from a reviewer App")
            )
        elif state in REVIEW_STATES and login.endswith("[bot]"):
            findings.append(
                Finding(
                    "MD-REVIEWER",
                    f"{login} is not a reviewer App; [bot] approvals and change requests must come from reviewer.apps",
                )
            )
        elif marker and marker in (review.get("body") or ""):
            findings.append(
                Finding("MD-REVIEWER", f"{login} posted a '{marker}' review but is not a reviewer App")
            )

    # Brief block.
    for name in policy["brief_fields"]:
        m = field_re(name).search(body)
        if name == "Scope":
            has_value = bool(list_field(body, name))
        else:
            has_value = bool(m and (re.sub(r"[\s,;.\-]", "", m.group(1)) or list_field(body, name)))
        if not has_value:
            findings.append(Finding("MD-BRIEF", f"PR body is missing the brief field '{name}:'"))
    intent_lines = INTENT_LINE_RE.findall(body)
    outcome_refs = [m for line in intent_lines for m in OUTCOME_REF_RE.findall(line)]
    if not outcome_refs:
        findings.append(Finding("MD-OUTCOME", "PR body needs 'Intent: <intent-id> O<n>' naming an intent outcome"))
    for intent_id, outcome in outcome_refs if intents_dir else []:
        rel = f"{intents_dir}/{intent_id}.intent.md"
        texts = merged_texts(rel)
        text = "\n".join(texts) if texts else None
        if text is None:
            findings.append(Finding("MD-OUTCOME", f"intent '{intent_id}' not found under {intents_dir}/"))
        elif not re.search(r"(?m)^### " + re.escape(outcome) + r"\b", text):
            findings.append(Finding("MD-OUTCOME", f"intent '{intent_id}' has no outcome {outcome}"))

    # Changed files.
    numstat = git(repo, "diff", "--no-renames", "--numstat", mb, head_sha)
    changed: list[tuple[str, int]] = []
    for line in numstat.splitlines():
        add, delete, path = line.split("\t", 2)
        lines = 0 if add == "-" else int(add) + int(delete)
        changed.append((path, lines))

    scope = list_field(body, "Scope")
    excepted = list_field(body, "Scope exceptions")
    if scope:
        outside = [p for p, _ in changed if not in_scope(p, scope + excepted)]
        for path in outside:
            findings.append(
                Finding("MD-SCOPE", f"{path} is outside Scope:; widen Scope or list it under 'Scope exceptions:'")
            )

    counted = sum(n for p, n in changed if not matches_any(p, policy["generated"]))
    risky = [p for p, _ in changed if matches_any(p, policy["high_risk"])]
    needs_design = []
    if counted > policy["max_changed_lines"]:
        needs_design.append(("MD-SIZE", f"{counted} changed non-generated lines (> {policy['max_changed_lines']})"))
    if risky:
        shown = ", ".join(risky[:5]) + (" ..." if len(risky) > 5 else "")
        needs_design.append(("MD-RISK", f"high-risk paths changed: {shown}"))
    if needs_design:
        cls = CLASS_RE.search(body)
        design = DESIGN_RE.search(body)
        problems = []
        if not cls:
            problems.append("a 'Change class:' line")
        elif cls.group(1).lower() not in policy["change_classes"]:
            problems.append(f"a valid change class (one of {', '.join(policy['change_classes'])})")
        if not design:
            problems.append("a 'Design:' link to an ADR or intent section")
        else:
            target = design.group(1).strip("`<>")
            blob = GITHUB_BLOB_RE.match(target)
            remote = blob is not None and blob.group(1).lower() in external
            foreign = blob is not None and not remote and blob.group(1).lower() != own
            if blob:
                target = blob.group(2)
            if foreign:
                problems.append(f"a Design link to this repo or one of {sorted(external) or 'no external repos'}")
            elif not any(r.match(target) for r in design_res):
                problems.append("a Design link matching one of " + ", ".join(policy["design_paths"]))
            elif remote:
                pass
            else:
                path, _, anchor = target.partition("#")
                texts = merged_texts(path)
                text = "\n".join(texts) if texts else None
                if text is None:
                    problems.append(f"a Design link that exists ({path} not found)")
                elif anchor and anchor.lower() not in heading_anchors(text):
                    problems.append(f"a Design section that exists (#{anchor} is not a heading in {path})")
        if problems:
            for rule, why in needs_design:
                findings.append(Finding(rule, f"{why} requires " + " and ".join(problems)))

    # Commit trailers.
    log = git(
        repo,
        "log",
        "--no-merges",
        f"--format=%H%x00%(trailers:key={TRAILER_KEY},valueonly,separator=%x2C)%x1e",
        f"{mb}..{head_sha}",
    )
    for record in log.split("\x1e"):
        record = record.strip()
        if not record:
            continue
        sha, _, values = record.partition("\x00")
        vals = [v.strip() for v in values.split(",") if v.strip()]
        if not vals:
            findings.append(Finding("MD-TRAILER", f"commit {sha[:12]} has no '{TRAILER_KEY}:' trailer"))
        for v in vals:
            if v not in families:
                findings.append(
                    Finding("MD-TRAILER", f"commit {sha[:12]} family '{v}' is not in {FAMILIES_PATH}")
                )
    return findings


def run_from_event(
    event_path: str, reviews_file: str | None
) -> tuple[str, str, str, list[str], list[dict], str]:
    event = json.loads(pathlib.Path(event_path).read_text(encoding="utf-8"))
    pr = event["pull_request"]
    labels = [lbl["name"] for lbl in pr.get("labels", [])]
    reviews = json.loads(pathlib.Path(reviews_file).read_text()) if reviews_file else []
    author = (pr.get("user") or {}).get("login") or ""
    return pr["base"]["sha"], pr["head"]["sha"], pr.get("body") or "", labels, reviews, author


# ---------------------------------------------------------------- self-test


def pr_template() -> pathlib.Path:
    for name in ("pull_request_template.md", "PULL_REQUEST_TEMPLATE.md"):
        if (ROOT / ".github" / name).is_file():
            return ROOT / ".github" / name
    raise SystemExit("no .github/pull_request_template.md")


def self_test() -> int:
    cases = json.loads((FIXTURES_DIR / "cases.json").read_text(encoding="utf-8"))
    problems: list[str] = []
    with tempfile.TemporaryDirectory() as tmp:
        repo = pathlib.Path(tmp)

        def sh(*args: str) -> str:
            return git(repo, *args)

        sh("init", "-q", "-b", "main")
        sh("config", "user.email", "fixture@example.com")
        sh("config", "user.name", "fixture")
        sh("config", "commit.gpgsign", "false")
        # Fixtures run against a fixture policy so every repo's copy proves the
        # same behaviour; the repo policy is only checked for shape.
        repo_policy = json.loads((ROOT / POLICY_PATH).read_text(encoding="utf-8"))
        missing = sorted(POLICY_KEYS - repo_policy.keys())
        if missing:
            problems.append(f"self-test: {POLICY_PATH} is missing {', '.join(missing)}")
        if repo_policy.get("mode") not in ("report", "enforce"):
            problems.append(f"self-test: {POLICY_PATH} mode must be 'report' or 'enforce'")
        for src, rel in ((FIXTURES_DIR / "policy.json", POLICY_PATH), (ROOT / FAMILIES_PATH, FAMILIES_PATH)):
            dst = repo / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_text(src.read_text(encoding="utf-8"), encoding="utf-8")
        (repo / "docs/intents").mkdir(parents=True)
        (repo / "docs/intents/example.intent.md").write_text("# Intent\n\n### O1 First\n\n### O2 Second\n")
        (repo / "docs/architecture").mkdir(parents=True)
        (repo / "docs/architecture/adr-0001-example.md").write_text("# ADR\n")
        (repo / "internal/app").mkdir(parents=True)
        (repo / "internal/app/app.go").write_text("package app\n")
        sh("add", ".")
        sh("commit", "-qm", "base\n\nAgent-Model-Family: human")

        for case in cases:
            name = case["name"]
            branch = "case-" + re.sub(r"[^a-z0-9]+", "-", name.lower())
            sh("checkout", "-q", "-b", branch, "main")
            for commit in case.get("commits", [{}]):
                for rel, spec in commit.get("files", {"internal/app/app.go": {"lines": 2}}).items():
                    dst = repo / rel
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    if spec.get("delete"):
                        dst.unlink()
                        continue
                    if "content" in spec:
                        dst.write_text(spec["content"], encoding="utf-8")
                        continue
                    n = spec.get("lines", 1)
                    with dst.open("a", encoding="utf-8") as fh:
                        fh.write("".join(f"// {name} {i}\n" for i in range(n)))
                sh("add", ".")
                msg = "change"
                trailer = commit.get("trailer", "Agent-Model-Family: cognition")
                if trailer:
                    msg += "\n\n" + trailer
                sh("commit", "-qm", msg)
            head = sh("rev-parse", "HEAD").strip()
            body = (FIXTURES_DIR / case["body"] if case["body"] != "@pr-template" else pr_template()).read_text(
                encoding="utf-8"
            )
            reviews = []
            for r in case.get("reviews", []):
                r = dict(r)
                r["commit_id"] = head if r.get("commit_id") == "HEAD" else "0" * 40
                reviews.append(r)
            base = "main"
            if case.get("base_files"):
                base = "base-" + branch
                sh("checkout", "-q", "-b", base, "main")
                for rel, content in case["base_files"].items():
                    dst = repo / rel
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    dst.write_text(content, encoding="utf-8")
                sh("add", ".")
                sh("commit", "-qm", "base moved\n\nAgent-Model-Family: human")
                sh("checkout", "-q", branch)
            findings = check(
                repo,
                base,
                head,
                body,
                case.get("labels", []),
                reviews,
                author=case.get("author", "author-app[bot]"),
                policy_override=case.get("policy"),
                repo_slug="example/platform",
            )
            rules = sorted({f.rule for f in findings})
            want = sorted(case.get("fail", []))
            if rules != want:
                problems.append(
                    f"self-test: {name}: want {want or 'pass'}, got {rules or 'pass'}: "
                    + "; ".join(str(f) for f in findings)
                )
    if problems:
        print("\n".join(problems), file=sys.stderr)
        return 1
    print(f"merge-discipline self-test OK ({len(cases)} cases)")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--github-event")
    parser.add_argument("--base")
    parser.add_argument("--head", default="HEAD")
    parser.add_argument("--body-file")
    parser.add_argument("--label", action="append", default=[])
    parser.add_argument("--reviews-file")
    parser.add_argument("--author", default="", help="PR author login (MD-REVIEWER)")
    parser.add_argument("--json-out", help="write findings, head SHA and run URL as JSON")
    args = parser.parse_args()
    if args.self_test:
        return self_test()
    if args.github_event:
        base, head, body, labels, reviews, author = run_from_event(args.github_event, args.reviews_file)
    else:
        if not args.base or not args.body_file:
            parser.error("--base and --body-file are required without --github-event")
        base, head = args.base, args.head
        body = pathlib.Path(args.body_file).read_text(encoding="utf-8")
        labels = args.label
        reviews = json.loads(pathlib.Path(args.reviews_file).read_text()) if args.reviews_file else []
        author = args.author
    findings = check(ROOT, base, head, body, labels, reviews, author=author)
    base_sha = git(ROOT, "rev-parse", base).strip()
    report_only = read_policy(ROOT, base_sha, git(ROOT, "rev-parse", head).strip(), POLICY_PATH).get("mode") == "report"
    if args.json_out:
        run_url = ""
        if os.environ.get("GITHUB_RUN_ID"):
            run_url = (
                f"{os.environ.get('GITHUB_SERVER_URL', 'https://github.com')}/"
                f"{os.environ.get('GITHUB_REPOSITORY', '')}/actions/runs/{os.environ['GITHUB_RUN_ID']}"
            )
        pathlib.Path(args.json_out).write_text(
            json.dumps(
                {
                    "check": "merge-discipline",
                    "head_sha": git(ROOT, "rev-parse", head).strip(),
                    "base_sha": base_sha,
                    "run_url": run_url,
                    "mode": "report" if report_only else "enforce",
                    "result": "fail" if findings else "pass",
                    "findings": [{"rule": f.rule, "message": f.message} for f in findings],
                },
                indent=2,
            )
            + "\n"
        )
    for f in findings:
        print(f"::{'warning' if report_only else 'error'}::{f}")
    if findings and report_only:
        print("merge-discipline: report-only; findings above do not block.")
        return 0
    if findings:
        print("merge-discipline failed. See .github/pull_request_template.md and .github/merge-discipline.json.", file=sys.stderr)
        return 1
    print("merge-discipline OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
