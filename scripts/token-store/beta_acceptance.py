"""Two real gateway processes, synthetic traffic, and a bounded local OTLP sink.

Only invoked inside test-local.py's verified throwaway dependency lifecycle.
No URL/credential CLI, live target support, response logging, or cloud operations.
"""
import base64
import concurrent.futures
from collections import Counter
import hashlib
import http.server
import json
import math
import os
from pathlib import Path
import re
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.request
import uuid


def owns_listener(child, port):
    """Linux-only proof that this child owns the loopback listening socket."""
    if child.poll() is not None:
        return False
    sockets = set()
    for fd in Path(f'/proc/{child.pid}/fd').iterdir():
        try:
            sockets.add(os.readlink(fd))
        except FileNotFoundError:
            pass
    for row in Path(f'/proc/{child.pid}/net/tcp').read_text().splitlines()[1:]:
        fields = row.split()
        if (fields[1] == f'0100007F:{port:04X}' and fields[3] == '0A'
                and f'socket:[{fields[9]}]' in sockets):
            return child.poll() is None
    return False


def exercise(root, work, env, sql, *, greenfield=False):
    processes, logs, secrets, contexts = [], [], [], []
    captured, capture_lock = [], threading.Lock()
    capture_bytes = 0
    capture_overflow = False
    rejected = Counter()

    class Sink(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            nonlocal capture_bytes, capture_overflow
            size = int(self.headers.get('Content-Length', '0'))
            if self.path not in ['/v1/traces', '/v1/metrics'] or not 0 < size <= 4 * 1024 * 1024:
                rejected['path' if self.path not in ['/v1/traces', '/v1/metrics'] else 'size'] += 1
                self.send_error(413)
                return
            body = self.rfile.read(size)
            with capture_lock:
                capture_bytes += len(body)
                if capture_bytes <= 64 * 1024 * 1024:
                    captured.append((self.path, body))
                else:
                    capture_overflow = True
            self.send_response(200)
            self.send_header('Content-Type', 'application/x-protobuf')
            self.send_header('Content-Length', '0')
            self.end_headers()

    sink = http.server.HTTPServer(('127.0.0.1', 0), Sink)
    sink.timeout = 2
    thread = threading.Thread(target=sink.serve_forever, daemon=True)
    thread.start()
    key = base64.b64encode(os.urandom(32)).decode()
    owners = [uuid.uuid4().hex for _ in range(2)]
    secrets.extend([key, *owners])
    keyfile = work / 'beta-root-key'
    keyfile.write_text(key)
    keyfile.chmod(0o600)
    clean = {k: v for k, v in env.items() if not k.startswith(
        ('CENSGATE_', 'VAULT_', 'BAO_', 'OTEL_')) and k.lower() not in
        ['http_proxy', 'https_proxy', 'all_proxy']}
    clean.update(CENSGATE_TOKEN_DEK=key,
                 CENSGATE_API_KEYS=','.join(owners),
                 CENSGATE_DEFAULT_PROFILE='reversible',
                 TOKEN_STORE_ROOT_KEY_FILE=str(keyfile), OTEL_SDK_DISABLED='false',
                 OTEL_TRACES_EXPORTER='otlp', OTEL_METRICS_EXPORTER='otlp',
                 OTEL_LOGS_EXPORTER='none', OTEL_TRACES_SAMPLER='always_on',
                 OTEL_PROPAGATORS='tracecontext', OTEL_BSP_SCHEDULE_DELAY='100',
                 OTEL_METRIC_EXPORT_INTERVAL='200',
                 OTEL_EXPORTER_OTLP_PROTOCOL='http/protobuf',
                 OTEL_EXPORTER_OTLP_ENDPOINT=f'http://127.0.0.1:{sink.server_port}',
                 OTEL_SERVICE_NAME='synthetic-token-store-acceptance', RUST_LOG='info')
    routing = [['fixture-one', 'fixture-two'], [n % 2 for n in range(256)]]
    if not greenfield:
        secrets.append((work / 'token').read_text().strip())
        clean['CENSGATE_VAULT_TOKEN'] = secrets[-1]
    command = ['cargo', 'run', '--quiet', '-p', 'redact-token-store', '--example', 'configuration']
    if greenfield:
        command += ['--', '--greenfield']
    commitment = subprocess.run(
        command,
        cwd=root, env=clean, input=json.dumps(routing), text=True,
        capture_output=True, check=True).stdout.strip()
    assert re.fullmatch('[0-9a-f]{64}', commitment), 'invalid generation commitment'
    config = {'auth': {'mode': 'api_key'}, 'ner': {'required': False},
              'provider': {'base_url': 'http://127.0.0.1:1'},
              'telemetry': {'operations': 'basic', 'filter': 'info', 'genai_attributes': False}}
    if greenfield:
        connections = ['TOKEN_STORE_PG_URL', 'TOKEN_STORE_PG_URL_2']
        config['vault'] = {'backend': 'postgres', 'indexed': {
            'shard_ids': routing[0], 'connection_env': connections, 'ownership': routing[1]}}
        clean = {name: clean[name] for name in [*connections, 'CENSGATE_TOKEN_DEK',
                 'CENSGATE_API_KEYS', 'CENSGATE_DEFAULT_PROFILE']}
        clean['OTEL_SDK_DISABLED'] = 'true'
    else:
        config['vault'] = {'backend': 'vault_kv2', 'address': env['TOKEN_STORE_BAO_ADDR'],
                           'path_prefix': 'synthetic-beta-' + uuid.uuid4().hex, 'ttl_secs': 3600}
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    decisions = 0
    decision_lock = threading.Lock()

    def request(peer, path, body=None, owner=0, method=None, predecessor=None):
        nonlocal decisions
        process, port = peer
        assert process.poll() is None, 'gateway child is not running'
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(f'http://127.0.0.1:{port}{path}', data=data,
                                     headers={'Authorization': 'Bearer ' + owners[owner],
                                              'Content-Type': 'application/json'}, method=method)
        if predecessor is not None:
            req.add_header('X-Predecessor-Authorization', 'Bearer ' + owners[predecessor])
        try:
            response = opener.open(req, timeout=15)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            if path.startswith('/v1/'):
                with decision_lock:
                    decisions += 1
            payload = response.read(1024 * 1024 + 1)
            assert len(payload) <= 1024 * 1024, 'response exceeded fixture budget'
            return response.status, json.loads(payload)

    def stop(peer):
        child = peer[0]
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=15)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
                raise AssertionError('gateway failed to drain before deadline') from None
        assert child.returncode == 0, 'gateway child failed'

    def launch(index):
        with socket.socket() as reserve:
            reserve.bind(('127.0.0.1', 0))
            port = reserve.getsockname()[1]
        path = work / f'beta-gateway-{len(logs)}.log'
        logs.append(path)
        configfile = work / f'beta-config-{len(logs)}.json'
        configfile.write_text(json.dumps(config))
        if greenfield:
            subprocess.run([str(root / 'target/debug/redact-gateway'), '--config', str(configfile),
                            'check-token-store'], cwd=root, env=clean, check=True)
        with path.open('wb') as output:
            child = subprocess.Popen([str(root / 'target/debug/redact-gateway'),
                                      '--config', str(configfile), '--host', '127.0.0.1',
                                      '--port', str(port)], cwd=root,
                                     env=dict(clean, OTEL_RESOURCE_ATTRIBUTES=f'service.instance.id=synthetic-peer-{index}'),
                                     stdout=output, stderr=output)
        processes.append(child)
        peer = (child, port)
        for _ in range(300):
            assert child.poll() is None, 'gateway exited before readiness'
            # Verify the listening inode belongs to the child before any HTTP
            # traffic; an unrelated local listener cannot authorize writes.
            if owns_listener(child, port):
                status, _ = request(peer, '/readyz')
                if status == 200:
                    return peer
            time.sleep(.1)
        raise AssertionError('gateway readiness timed out')

    def context():
        value = 'synthetic-context-' + uuid.uuid4().hex
        contexts.append(value)
        return value

    def red(peer, ctx, value):
        return request(peer, '/v1/redact', {'text': value, 'session_id': ctx})

    def restore(peer, ctx, text, owner=0):
        return request(peer, '/v1/restore', {'text': text, 'session_id': ctx}, owner)

    results = []
    try:
        with socket.socket() as reserve:
            reserve.bind(('127.0.0.1', 0))
            broker_port = reserve.getsockname()[1]
        with (work / 'jetstream.log').open('wb') as output:
            broker = subprocess.Popen(['nats-server', '-js', '-a', '127.0.0.1', '-p', str(broker_port),
                                       '-sd', str(work / 'jetstream')], stdout=output, stderr=output)
        processes.append(broker)
        for _ in range(100):
            if owns_listener(broker, broker_port):
                break
            time.sleep(.1)
        assert owns_listener(broker, broker_port), 'disposable JetStream failed to start'
        url = f'nats://127.0.0.1:{broker_port}'
        subprocess.run(['cargo', 'test', '-p', 'redact-gateway', '--test', 'ledger', '--', '--include-ignored'],
                       cwd=root, env=dict(env, LEDGER_TEST_URL=url), check=True)
        if greenfield:
            subprocess.run(['cargo', 'run', '--quiet', '-p', 'redact-gateway', '--example', 'jetstream',
                            '--', str(broker_port)], cwd=root, env=env, check=True)
        fixture = ['cargo', 'run', '--quiet', '-p', 'redact-gateway', '--example', 'ledger_fixture', '--', str(broker_port)]
        subprocess.run(fixture, cwd=root, env=env, check=True)
        config['audit'] = {'export': 'ledger', 'ledger': {'url': url, 'tenants': ['default']}}
        if greenfield:
            for index, name in enumerate(routing[0]):
                sql(index, f"INSERT INTO redact_tokens_v1.configuration VALUES(true, '{commitment}', '{name}')")
            first, second = launch(0), launch(1)
            ctx = context()
            original = 'predecessor@fixture.invalid'
            status, response = red(first, ctx, original)
            assert status == 200 and re.fullmatch(r'\[EMAIL_ADDRESS_[0-9]+\]', response['text']), 'old token allocation failed'
            label = response['text']

            def expect_restore(peer, owner, expected):
                status, response = restore(peer, ctx, label, owner)
                assert status == 200 and response['text'] == expected, 'greenfield restore mismatch'

            expect_restore(second, 0, original)
            expect_restore(second, 1, label)
            route = '/v1/credentials/predecessors'
            status, response = request(first, route, {}, owner=1, predecessor=0)
            assert status == 200 and response['predecessor_count'] == 1, 'predecessor registration failed'
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
                rotations = list(executor.map(lambda peer: request(peer, route, {}, owner=1, predecessor=0),
                                              [first, second]))
            assert all(status == 200 for status, _ in rotations), 'concurrent registration failed'
            expect_restore(second, 1, label)
            stop(first)
            first = launch(0)
            expect_restore(first, 0, original)
            expect_restore(first, 1, label)
            body = {'vault': {'context_id': ctx}}
            verify = '/v1/vault/context/verify'
            for peer in [first, second]:
                status, result = request(peer, verify, body, owner=1)
                assert status == 200 and result['predecessor_count'] == 1 and result['state'] == 'present'
                assert result['lineage_revision'] == 3, 'concurrent rotation lost an update'
            for change, repair in [
                ('REVOKE UPDATE ON redact_tokens_v1.lineage FROM token_runtime',
                 'GRANT UPDATE ON redact_tokens_v1.lineage TO token_runtime'),
                ('ALTER TABLE redact_tokens_v1.lineage NO FORCE ROW LEVEL SECURITY',
                 'ALTER TABLE redact_tokens_v1.lineage FORCE ROW LEVEL SECURITY'),
                ("UPDATE redact_tokens_v1.configuration SET commitment=repeat('0',64)",
                 f"UPDATE redact_tokens_v1.configuration SET commitment='{commitment}'")
            ]:
                sql(1, change)
                assert request(first, '/readyz')[0] == 503, 'unsafe shard stayed ready'
                sql(1, repair)
                assert request(first, '/readyz')[0] == 200, 'shard failed recovery'
            status, _ = request(second, route, {}, owner=0, predecessor=1)
            assert status == 400, 'reverse edge did not reject a cycle'
            status, _ = request(first, '/v1/vault/context', {'vault': {'context_id': ctx}},
                                owner=1, method='DELETE')
            assert status == 200, 'predecessor context erasure failed'
            expect_restore(second, 0, label)
            expect_restore(second, 1, label)
            assert red(second, ctx, original)[0] == 410, 'erased predecessor context rebound'
            assert request(second, verify, body, owner=1)[1]['verified'] is True
            stop(first)
            config['vault']['ttl_secs'] = 1
            first = launch(0)
            expiring = context()
            status, response = red(first, expiring, original)
            assert status == 200 and response['text'] != original
            expired = response['text']
            time.sleep(1.1)
            assert restore(second, expiring, expired)[1]['text'] == expired
            subject = 'key:' + hashlib.sha256(owners[0].encode()).hexdigest()
            bound = hashlib.sha256((subject + '\0' + expiring).encode()).hexdigest()
            inventory = work / 'inventory.jsonl'
            inventory.write_text(json.dumps({'tenant': 'default', 'context': bound}) + '\n')
            result = subprocess.run([str(root / 'target/debug/redact-gateway'), '--config',
                                     str(work / f'beta-config-{len(logs)}.json'), 'maintain-token-store',
                                     '--inventory', str(inventory), '--checkpoint', str(work / 'cursor')],
                                    cwd=root, env=clean, text=True, capture_output=True, check=True)
            assert json.loads(result.stdout.splitlines()[-1])['cleared'] == 1, 'expiry maintenance skipped active context'
            assert sum(int(sql(index, "SELECT count(*) FROM redact_tokens_v1.entries WHERE sealed=''")
                           ) for index in range(2)) == 1, 'expired reservation lost'
            for index in range(2):
                sql(index, 'UPDATE redact_tokens_v1.lineage SET revision=revision+1')
            status, result = request(first, verify, body, owner=1)
            assert status == 409 and result['error']['type'] == 'token_store_integrity', 'unauthenticated graph accepted'
            for peer in [first, second]:
                assert request(peer, '/readyz')[0] == 200, 'greenfield peer not ready without OpenBao'
                stop(peer)
            subprocess.run([*fixture, str(decisions)], cwd=root, env=env, check=True)
            print('Synthetic Postgres-only acceptance passed (two gateways, no OpenBao)')
            return
        for index, name in enumerate(routing[0]):
            sql(index, f"UPDATE redact_tokens_v1.configuration SET commitment='{commitment}',shard_id='{name}'")
        legacy = launch('legacy')
        migrated = context()
        original = 'migration-canary@fixture.invalid'
        status, response = red(legacy, migrated, original)
        assert status == 200 and response['text'] != original, 'legacy seeding failed'
        legacy_label = response['text']
        stop(legacy)  # Actual local writer barrier before enabling the target.
        config['vault']['indexed'] = {'shard_ids': routing[0],
                                     'connection_env': ['TOKEN_STORE_PG_URL', 'TOKEN_STORE_PG_URL_2'],
                                     'ownership': routing[1], 'legacy_writers_drained': True}
        peers = [launch(0), launch(1)]
        for peer in peers:
            status, response = restore(peer, migrated, legacy_label)
            assert status == 200 and response['text'] == original, 'migration identity mismatch'
        status, response = restore(peers[1], migrated, legacy_label, owner=1)
        assert status == 200 and response['text'] == legacy_label, 'foreign principal restored a value'

        # Concurrent first allocation/retry must converge across independent processes.
        concurrent_ctx = context()
        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as executor:
            allocations = list(executor.map(lambda n: red(peers[n % 2], concurrent_ctx, original), range(32)))
        assert all(s == 200 for s, _ in allocations), 'concurrent allocation HTTP counts: ' + str(Counter(s for s, _ in allocations))
        assert len({v['text'] for _, v in allocations}) == 1, 'peer allocation rebound identity'
        stable = allocations[0][1]['text']
        stop(peers[1])
        peers[1] = launch(1)
        assert restore(peers[1], concurrent_ctx, stable)[1]['text'] == original, 'restart lost identity'

        sizes = [int(x) for x in os.environ.get('TOKEN_STORE_BETA_SIZES', '10,1000').split(',')]
        assert sizes and len(sizes) <= 3 and all(x in [10, 1000, 10000] for x in sizes), 'invalid fixture sizes'
        for size in sizes:
            ctx = context()
            first = 'person00000@fixture.invalid'
            first_label = None
            for start in range(0, size, 100):
                values = [f'person{n:05d}@fixture.invalid' for n in range(start, min(start + 100, size))]
                status, response = red(peers[(start // 100) % 2], ctx, ' '.join(values))
                token_count = len(re.findall(r'\[EMAIL_ADDRESS_[0-9]+\]', response.get('text', '')))
                assert status == 200 and '@fixture.invalid' not in response['text'], (
                    f'context seeding failed: size={size}, offset={start}, status={status}, blocked={response.get("blocked")}, '
                    f'remaining={sum(v in response.get("text", "") for v in values)}, '
                    f'tokens={token_count}')
                assert token_count == len(values), 'fixture mapping count differs from requested context growth'
                if first_label is None:
                    first_label = response['text'].split()[0]
            for concurrency in [1, 8, 32]:
                for operation in ['resolve', 'reuse']:
                    def sample(n):
                        started = time.perf_counter()
                        status, response = (restore(peers[n % 2], ctx, ' '.join([first_label] * 8))
                                            if operation == 'resolve' else red(peers[n % 2], ctx, first))
                        elapsed = (time.perf_counter() - started) * 1000
                        expected = ' '.join([first] * 8) if operation == 'resolve' else first_label
                        assert status == 200 and response['text'] == expected, 'load response invariant failed'
                        return elapsed
                    started = time.perf_counter()
                    with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as executor:
                        times = sorted(executor.map(sample, range(96)))
                    seconds = time.perf_counter() - started
                    results.append({'context_mappings': size, 'concurrency': concurrency,
                                    'operation': operation, 'requests': len(times), 'errors': 0,
                                    'p50_ms': round(times[math.ceil(.5 * len(times)) - 1], 3),
                                    'p95_ms': round(times[math.ceil(.95 * len(times)) - 1], 3),
                                    'p99_ms': round(times[math.ceil(.99 * len(times)) - 1], 3),
                                    'requests_per_second': round(len(times) / seconds, 2)})

        # Logical database outage only, inside this verified disposable cluster.
        sql(0, 'ALTER DATABASE token_shard_fixture ALLOW_CONNECTIONS false; '
               "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname='token_shard_fixture'")
        try:
            assert all(request(peer, '/readyz')[0] == 503 for peer in peers), 'unavailable shard stayed ready'
        finally:
            sql(0, 'ALTER DATABASE token_shard_fixture ALLOW_CONNECTIONS true')
        for peer in peers:
            for _ in range(30):
                if request(peer, '/readyz')[0] == 200:
                    break
                time.sleep(.2)
            else:
                raise AssertionError('shard recovery failed')
            assert restore(peer, migrated, legacy_label)[1]['text'] == original, 'recovery lost identity'
        status, _ = request(peers[0], '/v1/vault/context', {'vault': {'context_id': concurrent_ctx}}, method='DELETE')
        assert status == 200, 'erasure failed'
        assert restore(peers[1], concurrent_ctx, stable)[1]['text'] == stable, 'erased token restored'
        assert red(peers[1], concurrent_ctx, original)[0] == 410, 'retired identity rebound'
        for peer in peers:
            stop(peer)
        assert owns_listener(broker, broker_port), 'disposable JetStream stopped during acceptance'
        subprocess.run([*fixture, str(decisions)], cwd=root, env=env, check=True)
        assert not capture_overflow, 'OTLP capture budget exceeded'
        traces = b''.join(body for path, body in captured if path == '/v1/traces')
        metrics = b''.join(body for path, body in captured if path == '/v1/metrics')
        missing = [marker.decode() for marker in [b'intern', b'resolve', b'postgres_sharded',
                                                  b'synthetic-peer-0', b'synthetic-peer-1'] if marker not in traces]
        assert not missing, ('operation trace markers missing: ' + ','.join(missing) +
                             f'; trace_bytes={len(traces)}, metric_bytes={len(metrics)}, rejects={dict(rejected)}')
        assert b'http.server.request.duration' in metrics, 'HTTP metric export missing'
        output = traces + metrics + b''.join(path.read_bytes() for path in logs)
        assert all(value.encode() not in output for value in [*secrets, *contexts, '@fixture.invalid',
                                                               '[EMAIL_ADDRESS_']), 'sensitive fixture data entered telemetry/logs'
        summary = {'fixture': 'two-process-loopback-debug-regex-only', 'replicas': 2,
                   'logical_databases': 2, 'postgres_servers': 1, 'ner_enabled': False,
                   'postgres_version': sql(0, 'SHOW server_version').strip(),
                   'source_sha256': {p: hashlib.sha256((root / p).read_bytes()).hexdigest() for p in [
                       'scripts/token-store/beta_acceptance.py', 'Cargo.lock',
                       'crates/redact-gateway/Cargo.toml',
                       'crates/redact-core/src/recognizers/pattern.rs',
                       'crates/redact-gateway/src/vault/indexed.rs',
                       'crates/redact-gateway/src/vault/kv2.rs']},
                   'checks': ['legacy-drain', 'identity-import', 'foreign-principal', 'concurrent-reuse',
                              'process-restart', 'logical-shard-outage-recovery', 'retire-no-rebind',
                              'otlp-http-traces-metrics', 'telemetry-canary-exclusion'],
                   'ledger_records': decisions, 'otlp_requests': len(captured), 'otlp_bytes': capture_bytes, 'load': results}
        print('Synthetic two-process acceptance: ' + json.dumps(summary, sort_keys=True))
        if os.environ.get('TOKEN_STORE_BETA_OUTPUT'):
            with open(os.environ['TOKEN_STORE_BETA_OUTPUT'], 'w') as report:
                json.dump(summary, report, indent=2)
                report.write('\n')
    finally:
        for child in processes:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
        sink.shutdown()
        sink.server_close()
        thread.join(timeout=3)
        if not greenfield:
            for index in range(2):
                sql(index, "UPDATE redact_tokens_v1.configuration SET commitment=repeat('a',64),shard_id='synthetic-shard'")
