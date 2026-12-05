#!/usr/bin/env python3
"""CI check classification and bounded reruns.

Per-repo policy lives in .github/ci-checks.json.

  scripts/ci-checks.py --validate [--root DIR]   every workflow job classified, owned
  scripts/ci-checks.py --self-test               validator and runner fixtures
  scripts/ci-checks.py run --name NAME [--output DIR] -- CMD...

Validation: every job in .github/workflows is listed under `checks` and every
step whose `continue-on-error` is anything other than literal `false` (true,
strings such as `yes`/`on`/`"false"`, or expressions) is listed under
`advisory_steps`, each with an owner. Blocking is the default. A downgrade
(any job classified `advisory` or `internal`) must carry `"class": "policy"`
and a reason; otherwise it fails.

Run: CMD runs once; on failure it gets exactly one rerun, only if the commit,
tracked diff and untracked files are unchanged (checked before and after it).
Fail then pass is reported as flaky (warning annotation, step summary with
first-attempt failure tail, and JSON report) and does not fail the step. A
persistent failure, or a checkout that changed between attempts, fails closed.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
POLICY = '.github/ci-checks.json'
CLASSIFICATIONS = ('blocking', 'advisory', 'internal')


class PolicyError(Exception):
    pass


def check(cond, message):
    if not cond:
        raise PolicyError(message)


def _workflow_loader(yaml):
    """SafeLoader with YAML 1.2 booleans, as GitHub reads workflows (`on`, `off` stay strings)."""
    class Loader(yaml.SafeLoader):
        pass
    Loader.yaml_implicit_resolvers = {
        k: [(tag, rx) for tag, rx in v if tag != 'tag:yaml.org,2002:bool']
        for k, v in yaml.SafeLoader.yaml_implicit_resolvers.items()}
    Loader.add_implicit_resolver('tag:yaml.org,2002:bool', re.compile(r'^(?:true|True|TRUE|false|False|FALSE)$'),
                                 list('tTfF'))
    return Loader


def inventory(root):
    """Return (jobs, advisory_steps) declared under root/.github/workflows."""
    import yaml  # validation only; `run` stays stdlib so it works on every runner

    jobs, steps = set(), set()
    for path in sorted((root / '.github/workflows').glob('*.y*ml')):
        try:
            workflow = yaml.load(path.read_text(), Loader=_workflow_loader(yaml))
        except yaml.YAMLError as err:
            raise PolicyError(f'{path.name}: invalid YAML: {err}') from err
        check(isinstance(workflow, dict) and isinstance(workflow.get('jobs'), dict),
              f'{path.name}: no top-level jobs: block')
        for job, spec in workflow['jobs'].items():
            jobs.add(f'{path.name}/{job}')
            spec = spec or {}
            # Reject any value other than literal False (true, strings like yes/on/"false", expressions).
            check(spec.get('continue-on-error', False) is False,
                  f'{path.name}/{job}: job-level continue-on-error; classify the job in ci-checks.json instead')
            for step in spec.get('steps') or []:
                check(isinstance(step, dict), f'{path.name}/{job}: step entry must be a mapping')
                # Anything other than literal False (true, strings like yes/on/"false", expressions) is flagged.
                if step.get('continue-on-error', False) is not False:
                    label = step.get('id') or step.get('name')
                    check(label, f'{path.name}/{job}: continue-on-error step needs an id or name')
                    steps.add(f'{path.name}/{job}/{label}')
    return jobs, steps


def validate(policy, root=ROOT):
    check(type(policy.get('version')) is int and policy.get('version') == 1, 'ci-checks.json: version must be 1')
    jobs, steps = inventory(root)
    checks = policy.get('checks', {})
    missing = sorted(jobs - set(checks))
    stale = sorted(set(checks) - jobs)
    check(not missing, 'unclassified job(s): ' + ', '.join(missing))
    check(not stale, 'classified job(s) not in any workflow: ' + ', '.join(stale))
    for name, entry in checks.items():
        cls = entry.get('classification')
        check(cls in CLASSIFICATIONS, f'{name}: unknown classification {cls!r}')
        check(entry.get('owner'), f'{name}: owner required')
        if cls != 'blocking':
            check(entry.get('class') == 'policy',
                  f'{name}: downgrade to {cls} needs "class": "policy" (and sensitive-tier verdicts to merge)')
            check(entry.get('reason'), f'{name}: downgrade needs a reason')
    advisory = policy.get('advisory_steps', {})
    check(set(advisory) == steps, 'advisory step drift: workflows have ' + ', '.join(sorted(steps)) +
          '; ci-checks.json has ' + ', '.join(sorted(advisory)))
    for name, entry in advisory.items():
        check(entry.get('classification') == 'non-blocking' and entry.get('owner') and entry.get('reason'),
              f'{name}: advisory steps are non-blocking with an owner and a reason')
    rerun = policy.get('rerun', {})
    check(type(rerun.get('max_reruns')) is int and rerun.get('max_reruns') == 1,
          'rerun.max_reruns must be exactly 1')
    return len(jobs)


def fingerprint(cwd):
    sha = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=cwd, text=True).strip()
    digest = hashlib.sha256(subprocess.check_output(['git', 'diff', 'HEAD', '--'], cwd=cwd))
    untracked = subprocess.check_output(['git', 'ls-files', '-z', '--others', '--exclude-standard'], cwd=cwd)
    for rel in sorted(p for p in untracked.split(b'\0') if p):
        digest.update(rel)
        try:
            digest.update((Path(cwd) / rel.decode()).read_bytes())
        except OSError:
            digest.update(b'unreadable')
    return sha, digest.hexdigest()


def run(name, command, output, cwd='.', env=None):
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    before = fingerprint(cwd)
    attempts, errors = [], []
    for attempt in ('first', 'rerun'):
        if attempt == 'rerun':
            if attempts[-1]['exit'] == 0:
                break
            if fingerprint(cwd) != before:
                errors.append('checkout changed before rerun')
                break
        log = output / f'{attempt}.log'
        with open(log, 'wb') as stream:
            proc = subprocess.run(command, cwd=cwd, env=env, stdout=stream, stderr=subprocess.STDOUT)
        sys.stdout.write(log.read_text(errors='replace'))
        attempts.append(dict(attempt=attempt, exit=proc.returncode, log=log.name))
    if len(attempts) == 2 and fingerprint(cwd) != before:
        errors.append('checkout changed during the rerun')
    first = attempts[0]['exit']
    last = attempts[-1]['exit']
    if errors:
        status = 'error'
    elif first == 0:
        status = 'passed'
    elif len(attempts) == 2 and last == 0:
        status = 'flaky'
    else:
        status = 'failed'
    blocked = status in ('failed', 'error')
    report = dict(check=name, command=command, commit=before[0],
                  pr_head=os.environ.get('GITHUB_PR_HEAD_SHA') or None,
                  checkout_diff_sha256=before[1], status=status, blocked=blocked,
                  attempts=attempts, errors=errors)
    (output / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    if status == 'flaky':
        print(f'::warning title=Flaky check (passed on rerun)::{name} failed on attempt 1 (exit {first}) '
              f'then passed on rerun at {before[0]}; inspect first.log and report.json for nondeterministic regressions')
    for error in errors:
        print(f'::error::{name}: {error}')
    if status == 'failed':
        print(f'::error::{name} failed on first run and on its one rerun at {before[0]}')
    summary = f'### {name}: {status}\n\nCommit: `{before[0]}`\n'
    if report['pr_head']:
        summary += f'PR head: `{report["pr_head"]}`\n'
    summary += '\n'
    if status == 'flaky':
        summary += ('> **Warning: flaky outcome (fail then pass on rerun).** '
                    'In a detector, a fail-then-pass can indicate a nondeterministic regression. '
                    'Review `first.log` and `report.json` in the uploaded artifact.\n\n')
    summary += ''.join(f'- {a["attempt"]}: exit {a["exit"]} (`{a["log"]}`)\n' for a in attempts)
    summary += ''.join(f'- **runner error**: {e}\n' for e in errors)
    if status == 'flaky':
        first_lines = (output / 'first.log').read_text(errors='replace').splitlines()
        if first_lines:
            tail = '\n'.join(first_lines[-40:])
            summary += f'\n<details><summary>First attempt log tail (last {min(len(first_lines), 40)} lines)</summary>\n\n```\n{tail}\n```\n\n</details>\n'
    if os.environ.get('GITHUB_STEP_SUMMARY'):
        with open(os.environ['GITHUB_STEP_SUMMARY'], 'a') as stream:
            stream.write(summary)
    return int(blocked)


def self_test():
    failures = []

    def expect(label, ok):
        print(('ok   ' if ok else 'FAIL ') + label)
        if not ok:
            failures.append(label)

    workflow = 'name: w\non: push\njobs:\n  build:\n    runs-on: x\n    steps:\n      - name: a\n        run: true\n'
    advisory_wf = workflow + '      - name: optional\n        continue-on-error: true\n        run: true\n'
    late_name_wf = workflow + '      - continue-on-error: true\n        run: true\n        name: optional\n'
    explicit_false_wf = workflow + '      - name: strict\n        continue-on-error: false  # stays blocking\n        run: true\n'
    tricky_wf = workflow + ('      -\n        name: soft\n        "continue-on-error": true\n        run: true\n'
                            '      - {name: "inline # soft", continue-on-error: true, run: true}\n'
                            '      - name: strict\n        run: true\n'
                            '        with:\n          continue-on-error: false\n'
                            '    continue-on-error: false\n')
    yaml12_wf = workflow + '  off:\n    runs-on: x\n    steps:\n      - name: Off\n        continue-on-error: true\n        run: true\n'
    step_yes_wf = workflow + '      - name: soft\n        continue-on-error: yes\n        run: true\n'
    step_on_wf = workflow + '      - name: soft\n        continue-on-error: on\n        run: true\n'
    step_str_false_wf = workflow + '      - name: soft\n        continue-on-error: "false"\n        run: true\n'
    step_expr_wf = workflow + '      - name: soft\n        continue-on-error: ${{ inputs.soft }}\n        run: true\n'
    job_level_wf = workflow.replace('    runs-on: x\n', '    runs-on: x\n    continue-on-error: true\n')
    job_level_yes_wf = workflow.replace('    runs-on: x\n', '    runs-on: x\n    continue-on-error: yes\n')
    job_level_on_wf = workflow.replace('    runs-on: x\n', '    runs-on: x\n    continue-on-error: on\n')
    job_level_expr_wf = workflow.replace('    runs-on: x\n', '    runs-on: x\n    continue-on-error: ${{ inputs.soft }}\n')
    owner = {'owner': '@owner'}
    base = {'version': 1, 'rerun': {'max_reruns': 1}, 'advisory_steps': {}}
    cases = [
        ('validate: classified blocking job passes', workflow,
         {**base, 'checks': {'w.yml/build': {'classification': 'blocking', **owner}}}, None),
        ('validate: unclassified job fails', workflow, {**base, 'checks': {}}, 'unclassified'),
        ('validate: stale entry fails', workflow,
         {**base, 'checks': {'w.yml/build': {'classification': 'blocking', **owner},
                             'w.yml/gone': {'classification': 'blocking', **owner}}}, 'not in any workflow'),
        ('validate: missing owner fails', workflow,
         {**base, 'checks': {'w.yml/build': {'classification': 'blocking'}}}, 'owner'),
        ('validate: downgrade without policy class fails', workflow,
         {**base, 'checks': {'w.yml/build': {'classification': 'advisory', 'reason': 'r', **owner}}}, 'policy'),
        ('validate: downgrade with wrong class fails', workflow,
         {**base, 'checks': {'w.yml/build': {'classification': 'internal', 'class': 'compatible',
                                             'reason': 'r', **owner}}}, 'policy'),
        ('validate: policy-class downgrade with reason passes', workflow,
         {**base, 'checks': {'w.yml/build': {'classification': 'advisory', 'class': 'policy',
                                             'reason': 'r', **owner}}}, None),
        ('validate: unknown classification fails', workflow,
         {**base, 'checks': {'w.yml/build': {'classification': 'optional', **owner}}}, 'unknown classification'),
        ('validate: unlisted continue-on-error step fails', advisory_wf,
         {**base, 'checks': {'w.yml/build': {'classification': 'blocking', **owner}}}, 'advisory step drift'),
        ('validate: listed continue-on-error step passes', advisory_wf,
         {**base, 'checks': {'w.yml/build': {'classification': 'blocking', **owner}},
          'advisory_steps': {'w.yml/build/optional': {'classification': 'non-blocking', 'reason': 'r', **owner}}}, None),
        ('validate: name after continue-on-error is the step label', late_name_wf,
         {**base, 'checks': {'w.yml/build': {'classification': 'blocking', **owner}},
          'advisory_steps': {'w.yml/build/optional': {'classification': 'non-blocking', 'reason': 'r', **owner}}}, None),
        ('validate: advisory step without reason fails', advisory_wf,
         {**base, 'checks': {'w.yml/build': {'classification': 'blocking', **owner}},
          'advisory_steps': {'w.yml/build/optional': {'classification': 'non-blocking', **owner}}}, 'reason'),
        ('validate: explicit continue-on-error false stays blocking', explicit_false_wf,
         {**base, 'checks': {'w.yml/build': {'classification': 'blocking', **owner}}}, None),
        ('validate: quoted, inline and bare-dash advisory steps are found', tricky_wf,
         {**base, 'checks': {'w.yml/build': {'classification': 'blocking', **owner}},
          'advisory_steps': {k: {'classification': 'non-blocking', 'reason': 'r', **owner}
                             for k in ('w.yml/build/soft', 'w.yml/build/inline # soft')}}, None),
        ('validate: on/off job and step names stay strings', yaml12_wf,
         {**base, 'checks': {k: {'classification': 'blocking', **owner} for k in ('w.yml/build', 'w.yml/off')},
          'advisory_steps': {'w.yml/off/Off': {'classification': 'non-blocking', 'reason': 'r', **owner}}}, None),
        ('validate: step continue-on-error yes is flagged', step_yes_wf,
         {**base, 'checks': {'w.yml/build': {'classification': 'blocking', **owner}}}, 'advisory step drift'),
        ('validate: step continue-on-error on is flagged', step_on_wf,
         {**base, 'checks': {'w.yml/build': {'classification': 'blocking', **owner}}}, 'advisory step drift'),
        ('validate: step continue-on-error string "false" is flagged', step_str_false_wf,
         {**base, 'checks': {'w.yml/build': {'classification': 'blocking', **owner}}}, 'advisory step drift'),
        ('validate: step continue-on-error expression is flagged', step_expr_wf,
         {**base, 'checks': {'w.yml/build': {'classification': 'blocking', **owner}}}, 'advisory step drift'),
        ('validate: job-level continue-on-error fails', job_level_wf,
         {**base, 'checks': {'w.yml/build': {'classification': 'blocking', **owner}}}, 'job-level'),
        ('validate: job-level continue-on-error yes fails', job_level_yes_wf,
         {**base, 'checks': {'w.yml/build': {'classification': 'blocking', **owner}}}, 'job-level'),
        ('validate: job-level continue-on-error on fails', job_level_on_wf,
         {**base, 'checks': {'w.yml/build': {'classification': 'blocking', **owner}}}, 'job-level'),
        ('validate: job-level continue-on-error expression fails', job_level_expr_wf,
         {**base, 'checks': {'w.yml/build': {'classification': 'blocking', **owner}}}, 'job-level'),
        ('validate: more than one rerun fails', workflow,
         {**base, 'rerun': {'max_reruns': 2}, 'checks': {'w.yml/build': {'classification': 'blocking', **owner}}},
         'max_reruns'),
        ('validate: boolean max_reruns fails', workflow,
         {**base, 'rerun': {'max_reruns': True}, 'checks': {'w.yml/build': {'classification': 'blocking', **owner}}},
         'max_reruns'),
    ]
    with tempfile.TemporaryDirectory() as tmp:
        for label, body, policy, want in cases:
            root = Path(tmp) / str(abs(hash(label)))
            (root / '.github/workflows').mkdir(parents=True)
            (root / '.github/workflows/w.yml').write_text(body)
            try:
                validate(policy, root)
                expect(label, want is None)
            except PolicyError as err:
                expect(label + f' ({err})' if want is None else label, want is not None and want in str(err))

        repo = Path(tmp) / 'repo'
        repo.mkdir()
        git = ['git', '-C', str(repo), '-c', 'user.email=t@example.com', '-c', 'user.name=t']
        subprocess.run(['git', 'init', '-q', str(repo)], check=True)
        (repo / '.gitignore').write_text('state\nout*\n')
        subprocess.run(git + ['add', '.gitignore'], check=True)
        subprocess.run(git + ['commit', '-q', '-m', 'base'], check=True)
        py = sys.executable
        flaky = [py, '-c', 'import os,sys\nif os.path.exists("state"): sys.exit(0)\n'
                 'print("first-attempt-failure-marker"); open("state","w").close(); sys.exit(1)']
        mutate = [py, '-c', 'open("new.txt","w").write("x"); raise SystemExit(1)']
        runs = [
            ('run: pass is not rerun', [py, '-c', 'pass'], 0, 'passed', 1),
            ('run: fail then pass is flaky and non-blocking', flaky, 0, 'flaky', 2),
            ('run: persistent failure fails after one rerun', [py, '-c', 'raise SystemExit(3)'], 1, 'failed', 2),
            ('run: checkout change fails closed without rerun', mutate, 1, 'error', 1),
        ]
        for index, (label, command, want_rc, want_status, want_attempts) in enumerate(runs):
            out = repo / f'out{index}'
            summary_file = Path(tmp) / f'summary{index}.md'
            old_summary = os.environ.get('GITHUB_STEP_SUMMARY')
            os.environ['GITHUB_STEP_SUMMARY'] = str(summary_file)
            try:
                rc = run('fixture', command, out, cwd=repo, env=dict(os.environ))
            finally:
                if old_summary is None:
                    os.environ.pop('GITHUB_STEP_SUMMARY', None)
                else:
                    os.environ['GITHUB_STEP_SUMMARY'] = old_summary
            report = json.loads((out / 'report.json').read_text())
            ok = (rc == want_rc and report['status'] == want_status
                  and len(report['attempts']) == want_attempts)
            if want_status == 'flaky':
                summary_text = summary_file.read_text()
                ok = ok and 'flaky outcome' in summary_text and 'first-attempt-failure-marker' in summary_text
            expect(label, ok)
    if failures:
        print(f'ci-checks self-test failed: {len(failures)} case(s)', file=sys.stderr)
        return 1
    print('ci-checks self-test OK')
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--validate', action='store_true')
    parser.add_argument('--root', type=Path, default=ROOT,
                        help='Repository root for --validate (default: repo containing this script)')
    parser.add_argument('--self-test', action='store_true')
    sub = parser.add_subparsers(dest='cmd')
    runner = sub.add_parser('run')
    runner.add_argument('--name', required=True)
    runner.add_argument('--output', type=Path)
    runner.add_argument('command', nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if args.self_test:
        return self_test()
    if args.validate:
        try:
            root = args.root.resolve()
            count = validate(json.loads((root / POLICY).read_text()), root=root)
        except (PolicyError, OSError, ValueError, KeyError) as err:
            print(f'::error::{POLICY}: {err}')
            return 1
        print(f'{POLICY}: {count} jobs classified OK')
        return 0
    if args.cmd != 'run':
        parser.error('use --validate, --self-test or run')
    command = args.command[1:] if args.command[:1] == ['--'] else args.command
    if not command:
        parser.error('run needs a command after --')
    slug = re.sub(r'[^\w.-]+', '-', args.name)
    output = args.output or Path(os.environ.get('RUNNER_TEMP', tempfile.gettempdir())) / 'ci-checks' / slug
    return run(args.name, command, output)


if __name__ == '__main__':
    sys.exit(main())
