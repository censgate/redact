#!/usr/bin/env python3
"""Migration safety lint for redact-token-store (ENG-268).

Port of censgate/platform scripts/check-migration-safety.py. Lints migrations a
branch adds under crates/redact-token-store/migrations/. Operators apply
src/schema.sql (the frozen v1 baseline) and then every migration in order, each
with `psql --single-transaction`, so every file runs inside one transaction and
the rules are:

  MIG001  SET LOCAL lock_timeout (non-zero) before the first other statement.
  MIG002  SET LOCAL statement_timeout (non-zero) before the first other statement.
  MIG003  CREATE INDEX on a table this file does not create must be prebuilt
          concurrently: name the index, use IF NOT EXISTS and add
          `-- migration-lint: prebuilt-by <script>` naming a script (path from
          the repo root) that runs CREATE INDEX CONCURRENTLY IF NOT EXISTS <index>.
  MIG004  No CONCURRENTLY inside a migration; Postgres rejects it in a transaction.
  MIG005  ALTER COLUMN ... SET NOT NULL on an existing table needs a
          CHECK (<col> IS NOT NULL) NOT VALID constraint added by an earlier
          migration and validated by this or an earlier one.
  MIG006  ADD COLUMN ... NOT NULL on an existing table needs a DEFAULT.
  MIG007  ADD COLUMN with a volatile DEFAULT on an existing table rewrites it.

Earlier migrations and the baseline supply history (NOT VALID checks). A
fixture's optional schema.sql plays the baseline's part.

    python3 scripts/token-store/check-migration-safety.py --base-ref origin/main
    python3 scripts/token-store/check-migration-safety.py crates/redact-token-store/migrations/000002_x.sql
    python3 scripts/token-store/check-migration-safety.py --self-test
"""
from __future__ import annotations

import argparse
import dataclasses
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
MIGRATIONS = "crates/redact-token-store/migrations"
BASELINE = ROOT / "crates" / "redact-token-store" / "src" / "schema.sql"
FIXTURES = pathlib.Path(__file__).resolve().parent / "testdata" / "migration-safety"

IDENT = r'(?:"[^"]+"|[A-Za-z_][\w$]*)'
QNAME = rf"{IDENT}(?:\s*\.\s*{IDENT})?"
DIRECTIVE_RE = re.compile(r"--\s*migration-lint:\s*prebuilt-by\s+(\S+)")
SET_RE = re.compile(r"^SET\s+(LOCAL\s+|SESSION\s+)?(lock_timeout|statement_timeout)\s*(?:=|TO)\s*(.+)$", re.I | re.S)
CREATE_TABLE_RE = re.compile(
    rf"^CREATE\s+(?:(?:GLOBAL|LOCAL)\s+)?(?:TEMP(?:ORARY)?\s+|UNLOGGED\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?({QNAME})",
    re.I,
)
# Names may be quoted, or shell-escaped quoted (\\"name\\") inside a double-quoted psql -c.
PREBUILD_RE = re.compile(r'CREATE\s+(UNIQUE\s+)?INDEX\s+CONCURRENTLY\s+IF\s+NOT\s+EXISTS\s+(\\?"[^"\\]+\\?"|[A-Za-z_][\w$]*)\s+ON\s', re.I)
PARTITION_BY_RE = re.compile(r"\)\s*PARTITION\s+BY\b", re.I)
CREATE_INDEX_RE = re.compile(
    rf"^CREATE\s+(UNIQUE\s+)?INDEX\s+(CONCURRENTLY\s+)?(IF\s+NOT\s+EXISTS\s+)?(?:({QNAME})\s+)?ON\s+(?:ONLY\s+)?({QNAME})",
    re.I,
)
CONCURRENTLY_RE = re.compile(r"\b(?:INDEX|REINDEX\b.*?)\s+CONCURRENTLY\b|\bREFRESH\s+MATERIALIZED\s+VIEW\s+CONCURRENTLY\b", re.I | re.S)
ALTER_TABLE_RE = re.compile(rf"^ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?({QNAME})\s+(.*)$", re.I | re.S)
ADD_COLUMN_RE = re.compile(rf"^ADD\s+(?:COLUMN\s+)?(?:IF\s+NOT\s+EXISTS\s+)?({IDENT})\s+(.*)$", re.I | re.S)
ADD_CONSTRAINT_KW = re.compile(r"^ADD\s+(?:CONSTRAINT|PRIMARY|UNIQUE|CHECK|FOREIGN|EXCLUDE)\b", re.I)
NOT_NULL_CHECK_RE = re.compile(
    rf"^ADD\s+CONSTRAINT\s+({IDENT})\s+CHECK\s*\(\s*\(?\s*({IDENT})\s+IS\s+NOT\s+NULL\s*\)?\s*\)\s*NOT\s+VALID\s*$",
    re.I,
)
VALIDATE_RE = re.compile(rf"^VALIDATE\s+CONSTRAINT\s+({IDENT})\s*$", re.I)
DROP_CONSTRAINT_RE = re.compile(rf"^DROP\s+CONSTRAINT\s+(?:IF\s+EXISTS\s+)?({IDENT})(?:\s+(?:CASCADE|RESTRICT))?\s*$", re.I)
SET_NOT_NULL_RE = re.compile(rf"^ALTER\s+(?:COLUMN\s+)?({IDENT})\s+SET\s+NOT\s+NULL\s*$", re.I)
VOLATILE_RE = re.compile(
    r"\b(gen_random_uuid|uuid_generate_v[1-4]|random|clock_timestamp|timeofday|nextval|txid_current)\s*\(",
    re.I,
)
ZERO_RE = re.compile(r"^(?:'?\s*0\s*(?:us|ms|s|min|h|d)?\s*'?|DEFAULT|'DEFAULT')$", re.I)
RESET_RE = re.compile(r"^RESET\s+(lock_timeout|statement_timeout|ALL)\s*$", re.I)


@dataclasses.dataclass
class Stmt:
    text: str
    line: int


@dataclasses.dataclass
class Finding:
    rule: str
    path: str
    line: int
    message: str

    def __str__(self) -> str:
        return f"::error file={self.path},line={self.line}::{self.rule} {self.message}"


def norm(name: str) -> str:
    parts = [p.strip().strip('"').lower() for p in name.split(".")]
    if len(parts) == 2 and parts[0] == "public":
        parts = parts[1:]
    return ".".join(parts)


def statements(sql: str) -> list[Stmt]:
    """Split on top-level semicolons, blanking comments and quoted text but keeping line numbers."""
    out: list[str] = []
    i, n = 0, len(sql)
    while i < n:
        c = sql[i]
        if sql.startswith("--", i):
            j = sql.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i))
            i = j
        elif sql.startswith("/*", i):
            j = sql.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append(re.sub(r"[^\n]", " ", sql[i:j]))
            i = j
        elif c == "'":
            j = i + 1
            while j < n:
                if sql[j] == "'" and sql.startswith("''", j):
                    j += 2
                    continue
                if sql[j] == "'":
                    break
                j += 1
            body = sql[i + 1 : j]
            # Keep short literals (timeouts, defaults); blank multi-line ones.
            out.append("'" + (body if "\n" not in body else re.sub(r"[^\n]", " ", body)) + "'")
            i = j + 1
        elif c == "$" and (m := re.match(r"\$[A-Za-z_]*\$", sql[i:])):
            tag = m.group(0)
            j = sql.find(tag, i + len(tag))
            j = n if j < 0 else j + len(tag)
            out.append(re.sub(r"[^\n]", " ", sql[i:j]))
            i = j
        else:
            out.append(c)
            i += 1
    clean = "".join(out)
    stmts: list[Stmt] = []
    start = 0
    for m in re.finditer(r";", clean + ";"):
        chunk = clean[start : m.start()]
        stripped = chunk.strip()
        if stripped:
            lead = len(chunk) - len(chunk.lstrip())
            line = clean.count("\n", 0, start + lead) + 1
            stmts.append(Stmt(re.sub(r"\s+", " ", stripped), line))
        start = m.end()
    return stmts


def split_actions(body: str) -> list[str]:
    parts, depth, cur = [], 0, []
    for ch in body:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur).strip())
    return [p for p in parts if p]


def default_expr(coldef: str) -> str | None:
    m = re.search(r"\bDEFAULT\b(.*)", coldef, re.I | re.S)
    if not m:
        return None
    return re.split(r"\b(?:NOT\s+NULL|NULL|CONSTRAINT|CHECK|REFERENCES|PRIMARY|UNIQUE|GENERATED|COLLATE)\b", m.group(1), flags=re.I)[0]


@dataclasses.dataclass
class History:
    """Tables and NOT VALID NOT NULL checks ((table, constraint) -> column) from the baseline and earlier migrations."""

    not_valid: dict[tuple[str, str], str] = dataclasses.field(default_factory=dict)
    validated: set[tuple[str, str]] = dataclasses.field(default_factory=set)
    tables: set[str] = dataclasses.field(default_factory=set)
    partitioned: set[str] = dataclasses.field(default_factory=set)

    def absorb(self, sql: str) -> None:
        for st in statements(sql):
            if m := CREATE_TABLE_RE.match(st.text):
                self.tables.add(norm(m.group(1)))
                if PARTITION_BY_RE.search(st.text):
                    self.partitioned.add(norm(m.group(1)))
            self.apply(st.text, add_checks=True)

    def apply(self, text: str, add_checks: bool) -> None:
        m = ALTER_TABLE_RE.match(text)
        if not m:
            return
        table = norm(m.group(1))
        # Postgres runs an ALTER TABLE's drops before its adds, whatever the order.
        acts = sorted(split_actions(m.group(2)), key=lambda a: not DROP_CONSTRAINT_RE.match(a))
        for act in acts:
            if c := NOT_NULL_CHECK_RE.match(act):
                key = (table, norm(c.group(1)))
                self.validated.discard(key)
                if add_checks:
                    self.not_valid[key] = norm(c.group(2))
                else:
                    self.not_valid.pop(key, None)
            elif v := VALIDATE_RE.match(act):
                self.validated.add((table, norm(v.group(1))))
            elif d := DROP_CONSTRAINT_RE.match(act):
                key = (table, norm(d.group(1)))
                self.not_valid.pop(key, None)
                self.validated.discard(key)

    def proves_not_null(self, table: str, col: str, dropped: set[str]) -> bool:
        return any(
            t == table and c == col and name not in dropped and (t, name) in self.validated
            for (t, name), c in self.not_valid.items()
        )


def lint(sql: str, path: str, root: pathlib.Path, history: History) -> list[Finding]:
    findings: list[Finding] = []
    stmts = statements(sql)
    prebuild_scripts = DIRECTIVE_RE.findall(sql)

    def bad(rule: str, line: int, msg: str) -> None:
        findings.append(Finding(rule, path, line, msg))

    timeout_rule = {"lock_timeout": "MIG001", "statement_timeout": "MIG002"}
    timeouts: dict[str, int] = {}
    first_other = None
    for st in stmts:
        disabled: list[str] = []
        if m := SET_RE.match(st.text):
            local, key, value = m.group(1), m.group(2).lower(), m.group(3).strip()
            if ZERO_RE.match(value):
                disabled = [key]
            elif first_other is None and (local or "").strip().upper() == "LOCAL":
                timeouts[key] = st.line
        elif m := RESET_RE.match(st.text):
            key = m.group(1).lower()
            disabled = list(timeout_rule) if key == "all" else [key]
        elif first_other is None:
            first_other = st
            continue
        else:
            continue
        for key in disabled:
            if first_other is None:
                timeouts.pop(key, None)
            else:
                bad(timeout_rule[key], st.line, f"{key} must stay non-zero for the whole migration")
    anchor = first_other.line if first_other else 1
    for key, rule in timeout_rule.items():
        if key not in timeouts:
            bad(rule, anchor, f"declare `SET LOCAL {key} = '<n>ms';` (non-zero) before the first statement")

    created: set[str] = set()
    # Checks must come from an earlier migration (a same-file check holds ACCESS
    # EXCLUSIVE through VALIDATE) and be validated by an earlier statement (one
    # ALTER TABLE takes its strongest lock before any subcommand runs).
    state = dataclasses.replace(history, not_valid=dict(history.not_valid), validated=set(history.validated))
    for st in stmts:
        text = st.text
        if m := CREATE_TABLE_RE.match(text):
            # IF NOT EXISTS on a table that already exists is a no-op, not a new table.
            if norm(m.group(1)) not in history.tables:
                created.add(norm(m.group(1)))
            continue
        if CONCURRENTLY_RE.search(text):
            bad("MIG004", st.line, "CONCURRENTLY cannot run inside the migration transaction; prebuild it in an operator script (MIG003)")
            continue
        if m := CREATE_INDEX_RE.match(text):
            unique, ifne, index, table = bool(m.group(1)), m.group(3), m.group(4), norm(m.group(5))
            if table in created:
                continue
            if not index or not ifne:
                bad("MIG003", st.line, f"index on existing table {table} must be named, use IF NOT EXISTS and be prebuilt concurrently")
                continue
            partitioned = table in history.partitioned
            if not prebuilt(index, unique, partitioned, prebuild_scripts, root):
                kind = "UNIQUE " if unique else ""
                how = (
                    f"runs CREATE {kind}INDEX CONCURRENTLY IF NOT EXISTS {norm(index)}_<partition> on every partition "
                    "(the parent cannot be built concurrently; this CREATE INDEX then attaches them)"
                    if partitioned
                    else f"runs CREATE {kind}INDEX CONCURRENTLY IF NOT EXISTS {norm(index)}"
                )
                bad("MIG003", st.line, f"index {norm(index)} on existing table {table}: add `-- migration-lint: prebuilt-by <script>` naming a script that {how}")
            continue
        m = ALTER_TABLE_RE.match(text)
        if not m:
            continue
        table = norm(m.group(1))
        actions = split_actions(m.group(2))
        # Drops run before SET NOT NULL, so a check dropped in this ALTER proves nothing.
        dropped = {norm(d.group(1)) for a in actions if (d := DROP_CONSTRAINT_RE.match(a))}
        for act in actions:
            if table in created:
                continue
            if c := SET_NOT_NULL_RE.match(act):
                col = norm(c.group(1))
                if not state.proves_not_null(table, col, dropped):
                    bad(
                        "MIG005",
                        st.line,
                        f"SET NOT NULL on {table}.{col} scans under ACCESS EXCLUSIVE; first add "
                        f"CHECK ({col} IS NOT NULL) NOT VALID in an earlier migration, then VALIDATE it",
                    )
                continue
            if ADD_CONSTRAINT_KW.match(act):
                continue
            if a := ADD_COLUMN_RE.match(act):
                col, coldef = norm(a.group(1)), a.group(2)
                default = default_expr(coldef)
                if re.search(r"\bNOT\s+NULL\b", coldef, re.I) and default is None:
                    bad("MIG006", st.line, f"ADD COLUMN {table}.{col} NOT NULL needs a constant DEFAULT")
                elif default is not None and VOLATILE_RE.search(default):
                    bad("MIG007", st.line, f"ADD COLUMN {table}.{col} with a volatile DEFAULT rewrites the table; use a constant default and backfill")
        state.apply(text, add_checks=False)
    return findings


def fold(ident: str) -> str:
    """Postgres identifier folding: quoted names keep their case, unquoted ones are lowercased."""
    if '"' in ident:
        return ident.replace("\\", "").strip('"')
    return ident.lower()


def prebuilt(index: str, unique: bool, partitioned: bool, scripts: list[str], root: pathlib.Path) -> bool:
    # IF NOT EXISTS skips on the name alone, so the prebuild must match uniqueness and the folded name.
    # A partitioned parent cannot be built CONCURRENTLY; its partitions are, as <index>_<suffix>.
    want = fold(index)
    for rel in scripts:
        p = (root / rel).resolve()
        if root.resolve() not in p.parents or not p.is_file():
            continue
        for m in PREBUILD_RE.finditer(p.read_text(encoding="utf-8")):
            got = fold(m.group(2))
            if bool(m.group(1)) == unique and (got.startswith(want + "_") if partitioned else got == want):
                return True
    return False


def history_before(mig_dir: pathlib.Path, name: str, baseline: pathlib.Path) -> History:
    h = History()
    if baseline.is_file():
        h.absorb(baseline.read_text(encoding="utf-8"))
    for p in sorted(mig_dir.glob("*.sql")):
        if p.name >= name:
            break
        h.absorb(p.read_text(encoding="utf-8"))
    return h


def lint_file(path: pathlib.Path, root: pathlib.Path, baseline: pathlib.Path) -> list[Finding]:
    rel = path.resolve().relative_to(root.resolve()).as_posix()
    return lint(path.read_text(encoding="utf-8"), rel, root, history_before(path.parent, path.name, baseline))


def added_migrations(base: str) -> list[pathlib.Path]:
    git = lambda *a: subprocess.run(["git", *a], cwd=ROOT, check=True, capture_output=True, text=True).stdout
    mb = git("merge-base", base, "HEAD").strip()
    out = git("diff", "--no-renames", "--name-only", "--diff-filter=A", mb, "HEAD", "--", f"{MIGRATIONS}/")
    return [ROOT / p for p in out.split() if p.endswith(".sql")]


def self_test() -> int:
    cases = sorted(p for p in FIXTURES.iterdir() if p.is_dir()) if FIXTURES.is_dir() else []
    if not any(c.name.startswith("pass-") for c in cases) or not any(c.name.startswith("fail-") for c in cases):
        print(f"self-test: need pass-* and fail-* fixtures under {FIXTURES}", file=sys.stderr)
        return 1
    problems = []
    for case in cases:
        files = sorted((case / "migrations").glob("*.sql"))
        if not files:
            problems.append(f"{case.name}: no migrations/*.sql")
            continue
        got = {f.rule for f in lint_file(files[-1], case, case / "schema.sql")}
        if case.name.startswith("pass-"):
            want: set[str] = set()
        else:
            m = re.match(r"fail-(mig\d{3})-", case.name)
            if not m:
                problems.append(f"{case.name}: fail fixtures are named fail-migNNN-<what>")
                continue
            want = {m.group(1).upper()}
        if got != want:
            problems.append(f"{case.name}: want {sorted(want) or 'pass'}, got {sorted(got) or 'pass'}")
    rules = {re.match(r"fail-(mig\d{3})-", c.name).group(1).upper() for c in cases if re.match(r"fail-(mig\d{3})-", c.name)}
    for rule in (f"MIG00{i}" for i in range(1, 8)):
        if rule not in rules:
            problems.append(f"no fail fixture for {rule}")
    if problems:
        for p in problems:
            print(f"self-test: {p}", file=sys.stderr)
        return 1
    print(f"migration safety self-test OK ({len(cases)} fixtures)")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--base-ref", help="lint migrations added since the merge-base with this ref")
    ap.add_argument("files", nargs="*", type=pathlib.Path)
    args = ap.parse_args()
    if args.self_test:
        return self_test()
    if args.base_ref:
        files = added_migrations(args.base_ref)
    elif args.files:
        files = [f if f.is_absolute() else pathlib.Path.cwd() / f for f in args.files]
    else:
        ap.error("pass --base-ref, files or --self-test")
    findings = [f for path in files for f in lint_file(path, ROOT, BASELINE)]
    for f in findings:
        print(f)
    if findings:
        print("Migration safety lint failed. See crates/redact-token-store/README.md (Schema changes).", file=sys.stderr)
        return 1
    print(f"migrations: safety lint OK ({len(files)} new)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
