#!/usr/bin/env python3
"""在回环地址模拟发布服务。只在测试子进程中信任临时证书。"""
import collections
import http.server
import json
import os
from pathlib import Path
import ssl
import subprocess
import tempfile
import threading
import time
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parents[1]
TARGETS = {
    'olem_cli': 'update::tests::release_https_recovers',
    'olem_desktop': 'release_api::tests::release_https_recovers',
}
GOOD = b'{"version":"1.2.3"}'


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        query = urlsplit(self.path)
        case = int(parse_qs(query.query)['offset'][0])
        key = (query.path, case)
        self.server.requests[key] += 1
        attempt = self.server.requests[key]
        if self.headers.get('Authorization'):
            self.server.leaked = True
            self.send_error(403)
            return
        status, body = 200, GOOD
        if (case == 2 and attempt == 1) or case == 6:
            status, body = 503, b'not available'
        elif case == 4:
            status = 404
        elif case == 5:
            body = b'x' * (4 * 1024 * 1024 + 128)
        self.send_response(status)
        self.send_header('Content-Length', str(len(body) + (100 if case == 1 else 0)))
        self.end_headers()
        try:
            self.wfile.write(body[:3])
            self.wfile.flush()
            if case == 3 and attempt == 1:
                time.sleep(15)
                return
            time.sleep(0.02)
            self.wfile.write(body[3:])
        except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
            pass


def main():
    command = ['cargo', 'test', '--locked', '--lib', '--no-run', '--message-format=json',
               '-p', 'olem-cli', '-p', 'olem-desktop']
    build = subprocess.run(command, cwd=ROOT, check=True, stdout=subprocess.PIPE)
    targets = {entry['target']['name']: entry['executable']
               for entry in map(json.loads, build.stdout.splitlines())
               if entry.get('executable') and entry.get('profile', {}).get('test')}
    with tempfile.TemporaryDirectory(prefix='olem-release-') as tmp:
        key, pem = [Path(tmp, name) for name in ['key.pem', 'cert.pem']]
        config = Path(tmp, 'openssl.cnf')
        config.write_text('[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=ext\n'
                          '[dn]\nCN=localhost\n[ext]\nsubjectAltName=IP:127.0.0.1\n'
                          'basicConstraints=critical,CA:TRUE\n')
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                        '-keyout', key, '-out', pem, '-days', '1', '-config', config],
                       check=True, stderr=subprocess.PIPE)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(pem, key)
        with http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler) as server:
            server.socket = context.wrap_socket(server.socket, server_side=True)
            server.requests = collections.Counter()
            server.leaked = False
            threading.Thread(target=server.serve_forever, daemon=True).start()
            env = dict(os.environ, CURL_CA_BUNDLE=str(pem), NO_PROXY='*', no_proxy='*',
                       OLEM_TEST_HTTPS_PORT=str(server.server_port), HOME=tmp)
            for name in ['GITHUB_TOKEN', 'GH_TOKEN', 'SSLKEYLOGFILE']:
                env.pop(name, None)
            procs = []
            try:
                for name, test in TARGETS.items():
                    command = [targets[name], '--ignored', '--exact', test, '--nocapture']
                    procs.append(subprocess.Popen(command, cwd=ROOT, env=env))
                results = [proc.wait(timeout=90) for proc in procs]
            finally:
                server.shutdown()
                for proc in procs:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait()
            print(dict(server.requests))
            if server.leaked or any(results):
                raise SystemExit('发布服务故障测试失败')
            expected = {(path, case): count
                        for path in ['/cli', '/api/public/projects/olem/versions']
                        for case, count in enumerate([6, 1, 2, 2, 1, 1, 3])}
            if server.requests != expected:
                raise SystemExit(f'发布服务请求次数与预期不符 {expected}')


if __name__ == '__main__':
    main()
