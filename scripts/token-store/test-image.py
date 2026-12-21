"""Exercise the shipped gateway on a disposable, internal-only Docker network."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import tempfile
import time


ROOT = Path(__file__).resolve().parents[2]
STORE = ROOT / 'crates/redact-token-store'
POSTGRES = 'postgres@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93'
POOL = 'edoburu/pgbouncer@sha256:4a8371e79d6627e74f553d0aaa8e4c5ace20e30034fb296e569b71c89c99e108'
NATS = 'nats@sha256:fa092d225d8f01cf6a2e8dd0cb51f2dc9457a4cabc47996c18eb1c0bd79aa523'
BOX = 'natsio/nats-box@sha256:5162fca0f56ebe6f78e612e1ded143ce978e088393476033020e6251358dba6f'
SUBJECT = 'ledger.default.redact.request.processed'
BROKER = 'broker.example.svc.cluster.local'


def docker(*args, data=None, check=True):
    return subprocess.run(['docker', *args], input=data, text=True, capture_output=True,
                          check=check, timeout=120)


def eventually(probe, description):
    for _ in range(100):
        if probe():
            return
        time.sleep(.25)
    raise RuntimeError(f'timed out: {description}')


def certificates(work):
    def openssl(*args):
        subprocess.run(['openssl', *args], cwd=work, check=True, stderr=subprocess.PIPE)

    for name in ['ca', 'untrusted']:
        openssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                '-subj', f'/CN={name}', '-addext', 'basicConstraints=critical,CA:TRUE',
                '-keyout', f'{name}.key', '-out', f'{name}.crt')
    openssl('req', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=pool',
            '-addext', f'subjectAltName=DNS:pool,DNS:db,DNS:{BROKER}', '-keyout', 'server.key', '-out', 'server.csr')
    openssl('x509', '-req', '-in', 'server.csr', '-CA', 'ca.crt', '-CAkey', 'ca.key',
            '-days', '1', '-copy_extensions', 'copy', '-out', 'server.crt')
    (work / 'server.key').chmod(0o644)


def exercise(work, network, containers, image, commitment, native_tls):
    def start(alias, *args):
        cid = docker('run', '-d', '--network', network, '--network-alias', alias, *args).stdout.strip()
        containers.append(cid)
        return cid

    def mount(name, target=None):
        return f'{work / name}:/run/redact/{target or name}:ro'

    password = secrets.token_hex(24)
    (work / 'users').write_text(f'"token_runtime" "{password}"\n')
    (work / 'pool.ini').write_text('''[databases]
postgres = host=db port=5432 dbname=postgres
[pgbouncer]
listen_addr = 0.0.0.0
listen_port = 6432
unix_socket_dir =
auth_type = scram-sha-256
auth_file = /run/redact/users
pool_mode = transaction
default_pool_size = 1
max_prepared_statements = 200
client_tls_sslmode = require
client_tls_cert_file = /run/redact/server.crt
client_tls_key_file = /run/redact/server.key
server_tls_sslmode = verify-full
server_tls_ca_file = /run/redact/ca.crt
''')
    tls = ['-v', mount('server.key'), '-v', mount('server.crt')]
    db = start('db', *tls, '-e', 'POSTGRES_PASSWORD=' + secrets.token_hex(24),
               '--entrypoint', 'sh', POSTGRES, '-ec',
               'install -m 600 -o postgres /run/redact/server.key /tmp/db.key; '
               'exec docker-entrypoint.sh postgres -c ssl=on -c ssl_key_file=/tmp/db.key '
               '-c ssl_cert_file=/run/redact/server.crt')
    eventually(lambda: docker('exec', db, 'pg_isready', '-h', '127.0.0.1', '-U', 'postgres',
                              check=False).returncode == 0, 'PostgreSQL')

    def sql(statement):
        return docker('exec', '-i', db, 'psql', '-XqAt', '-U', 'postgres', '-v', 'ON_ERROR_STOP=1',
                      data=statement).stdout.strip()

    sql((STORE / 'src/schema.sql').read_text())
    for migration in sorted((STORE / 'migrations').glob('*.sql')):
        sql('BEGIN;\n' + migration.read_text() + '\nCOMMIT;')
    sql(f"""CREATE ROLE token_runtime LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD '{password}';
        SET search_path = redact_tokens_v1;
        GRANT USAGE ON SCHEMA redact_tokens_v1 TO token_runtime;
        GRANT SELECT, INSERT, UPDATE, DELETE ON contexts, entries, aliases TO token_runtime;
        GRANT SELECT, INSERT, UPDATE ON lineage TO token_runtime;
        GRANT SELECT ON configuration TO token_runtime;
        INSERT INTO configuration VALUES (true, '{commitment}', 'primary');""")
    start('pool', '--network-alias', 'mismatch', *tls, '-v', mount('users'), '-v', mount('ca.crt'),
          '-v', mount('pool.ini'), '--entrypoint', 'pgbouncer', POOL, '/run/redact/pool.ini')
    box = start('client', '-v', mount('ca.crt'), '--entrypoint', 'sleep', BOX, 'infinity')
    seed, public = docker('exec', box, 'nk', '-gen', 'user', '-pubout').stdout.split()
    (work / 'user.seed').write_text(seed)
    broker = {'jetstream': {'store_dir': '/tmp/js'},
        'authorization': {'users': [{'user': 'setup', 'password': 'fixture'},
            {'nkey': public, 'permissions': {'publish': [SUBJECT],
                                            'subscribe': ['_INBOX.producer.redact.>']}}]}}
    config = ROOT / 'deploy/kubernetes/postgres/gateway.yaml'
    client_tls = []
    if native_tls:
        broker['tls'] = {'cert_file': '/run/redact/server.crt', 'key_file': '/run/redact/server.key'}
        client_tls = ['--tlsca', '/run/redact/ca.crt']
        document = config.read_text().replace('nats://', 'tls://').replace('mesh_mtls: true', 'ca_file: /run/redact/ca.crt')
        config = work / 'gateway-tls.yaml'
        config.write_text(document)
    (work / 'broker.conf').write_text(json.dumps(broker))
    start(BROKER, *(tls if native_tls else []), '-v', mount('broker.conf'), NATS, '-c', '/run/redact/broker.conf')
    cli = ['exec', box, 'nats', '-s', f'nats://{BROKER}:4222', *client_tls,
           '--user', 'setup', '--password', 'fixture', 'stream']
    eventually(lambda: docker(*cli, 'ls', check=False).returncode == 0, 'JetStream')
    docker(*cli, 'add', 'TEST', '--subjects', SUBJECT, '--storage', 'memory', '--defaults')

    keys = [secrets.token_hex(24) for _ in range(2)]
    gateway = ['-v', f'{config}:/etc/redact/gateway.yaml:ro', '-v', mount('user.seed'),
               '-v', mount('ca.crt'), '-v', mount('untrusted.crt'), '--env-file', str(work / 'env'),
               image, '--config', '/etc/redact/gateway.yaml']
    for host, ca in [('mismatch', 'ca'), ('pool', 'untrusted'), ('pool', 'ca')]:
        (work / 'env').write_text(f'''CENSGATE_API_KEYS={','.join(keys)}
CENSGATE_TOKEN_DEK={(work / 'dek').read_text()}
CENSGATE_DEFAULT_PROFILE=reversible
TOKEN_DB_URL=postgres://token_runtime:{password}@{host}:6432/postgres?sslmode=verify-full&sslrootcert=/run/redact/{ca}.crt
OTEL_TRACES_EXPORTER=none
OTEL_LOGS_EXPORTER=none
OTEL_METRICS_EXPORTER=none
''')
        result = docker('run', '--rm', '--network', network, *gateway, 'check-token-store', check=False)
        if (host, ca) == ('pool', 'ca'):
            assert result.returncode == 0 and 'preflight passed: postgres_sharded' in result.stdout, 'verified TLS preflight'
        else:
            assert result.returncode == 1 and 'token-store generation' in result.stderr, 'bad TLS accepted'
    print('PgBouncer verified TLS: correct CA and name required', flush=True)

    def get(path):
        return docker('exec', box, 'curl', '-fsS', '--max-time', '5', 'http://gateway:8080/' + path,
                      check=False).stdout

    def ready():
        status = json.loads(get('readyz') or '{}')
        return (status.get('token_map') == {'backend': 'postgres_sharded', 'ready': True}
                and status.get('audit') == 'ledger')

    def audit_count(outcome, count):
        def received():
            metrics = get('metrics')
            return re.search(r'^redact_gateway_audit_records_' + outcome + r'\w*(?:\{.*\})? '
                             + str(count) + r'(?:\.0+)?$', metrics, re.M)
        eventually(received, f'{count} JetStream records {outcome}')

    def request(path, body, owner=0, rotate=False, method='POST', expected=200):
        headers = f'Authorization: Bearer {keys[owner]}\nContent-Type: application/json\n'
        if rotate:
            headers += f'X-Predecessor-Authorization: Bearer {keys[0]}\n'
        response = docker('exec', '-i', box, 'curl', '-sS', '--max-time', '15', '-H', '@-',
                          '-X', method, '-d', json.dumps(body), '-w', '%{http_code}',
                          'http://gateway:8080/v1/' + path, data=headers).stdout
        assert int(response[-3:]) == expected, f'{path}: unexpected status {response[-3:]}'
        return json.loads(response[:-3])

    if native_tls:
        config.write_text(document.replace('/run/redact/ca.crt', '/run/redact/untrusted.crt'))
        rejected = start('gateway', *gateway)
        eventually(ready, 'gateway with untrusted broker CA')
        request('redact', {'profile': 'strict', 'text': 'synthetic@example.com'})
        audit_count('dropped', 1)
        assert json.loads(docker(*cli, 'info', 'TEST', '--json').stdout)['state']['messages'] == 0
        docker('rm', '-f', rejected)
        containers.remove(rejected)
        config.write_text(document)
        print('JetStream: untrusted broker CA rejected', flush=True)

    peer = start('gateway', *gateway)
    eventually(ready, 'gateway readiness')
    original = 'synthetic@example.com'
    body = {'session_id': 'test-context', 'text': original}
    label = request('redact', body)['text']
    assert re.fullmatch(r'\[EMAIL_ADDRESS_[0-9]+\]', label), 'tokenization'
    ciphertext = sql('SELECT sealed FROM redact_tokens_v1.entries')
    assert ciphertext and original not in ciphertext, 'token not sealed'
    docker('run', '--rm', '--network', network, *gateway, 'check-token-store')
    assert request('credentials/predecessors', {}, 1, True)['predecessor_count'] == 1
    sealed = bytes.fromhex(sql("SELECT encode(sealed,'hex') FROM redact_tokens_v1.lineage WHERE revision=1"))
    assert len(sealed) > 28 and all(hashlib.sha256(key.encode()).hexdigest().encode() not in sealed for key in keys)
    audit_count('acknowledged', 2)
    docker('rm', '-f', peer)
    containers.remove(peer)
    start('gateway', *gateway)
    eventually(ready, 'gateway restart')
    restore = dict(body, text=label)
    assert request('restore', restore)['text'] == original
    assert request('restore', restore, 1)['text'] == label
    scope = {'vault': {'context_id': body['session_id']}}
    assert request('vault/context/verify', scope, 1)['predecessor_count'] == 1
    request('vault/context', scope, 1, method='DELETE')
    assert sql('SELECT count(*) FROM redact_tokens_v1.entries') == '0', 'erasure left ciphertext'
    assert request('restore', restore)['text'] == label
    request('redact', body, expected=410)
    audit_count('acknowledged', 6)
    assert sql("SELECT count(*) FROM pg_stat_ssl JOIN pg_stat_activity USING(pid) WHERE ssl AND usename='token_runtime'") == '1'
    sql('UPDATE redact_tokens_v1.lineage SET sealed=set_byte(sealed,0,get_byte(sealed,0) # 1)')
    error = request('vault/context/verify', scope, 1, expected=409)
    assert error['error']['type'] == 'token_store_integrity'
    audit_count('acknowledged', 7)
    assert json.loads(docker(*cli, 'info', 'TEST', '--json').stdout)['state']['messages'] == 9
    print('Image: restart, encrypted lineage, erasure, retirement and 9 JetStream acknowledgements passed')


def run(image, native_tls):
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        certificates(work)
        (work / 'dek').write_text(base64.b64encode(os.urandom(32)).decode())
        commitment = subprocess.run(['cargo', 'run', '--locked', '--quiet', '-p', 'redact-token-store',
                                     '--example', 'configuration', '--', '--greenfield'], cwd=ROOT,
            env=dict(os.environ, TOKEN_STORE_ROOT_KEY_FILE=str(work / 'dek')),
            input=json.dumps([['primary'], [0] * 256]), text=True, stdout=subprocess.PIPE, check=True).stdout.strip()
        assert re.fullmatch('[0-9a-f]{64}', commitment)
        network = 'redact-test-' + secrets.token_hex(8)
        containers = []
        docker('network', 'create', '--internal', network)
        try:
            exercise(work, network, containers, image, commitment, native_tls)
        finally:
            if containers:
                docker('rm', '-fv', *containers, check=False)
            docker('network', 'rm', network)


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('this test requires Python assertions')
    image = os.environ['IMAGE']
    docker('image', 'inspect', image)
    for native_tls in (False, True):
        print('JetStream: ' + ('native TLS' if native_tls else 'mesh configuration'), flush=True)
        run(image, native_tls)
