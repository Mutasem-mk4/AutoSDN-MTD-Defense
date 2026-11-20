"""Loopback-only, stateless HTTP surface for the visual model lab."""
from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx
from pydantic import ValidationError

from visual_lab.engine import ExperimentRequest, evaluate_experiment, topology_document

STATIC_ROOT = Path(__file__).with_name('static')
STATIC_ROUTES = {
    '/': ('index.html', 'text/html; charset=utf-8'),
    '/app.js': ('app.js', 'text/javascript; charset=utf-8'),
    '/network.js': ('network.js', 'text/javascript; charset=utf-8'),
    '/styles.css': ('styles.css', 'text/css; charset=utf-8'),
    '/favicon.svg': ('favicon.svg', 'image/svg+xml'),
    '/live': ('live.html', 'text/html; charset=utf-8'),
    '/live.js': ('live.js', 'text/javascript; charset=utf-8'),
}
MAX_BODY_BYTES = 8192


class LabServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, port: int = 8765, live_controller=None):
        self.live_controller = live_controller
        super().__init__(('127.0.0.1', port), LabHandler)

    def get_request(self):
        connection, address = super().get_request()
        connection.settimeout(5)
        return connection, address


class LabHandler(BaseHTTPRequestHandler):
    server_version = 'AutoSDNVisualLab/1'

    def _local_request(self) -> bool:
        port = self.server.server_port
        hosts = {f'127.0.0.1:{port}', f'localhost:{port}'}
        if port == 80:
            hosts.update({'127.0.0.1', 'localhost'})
        host_headers = self.headers.get_all('Host', [])
        if len(host_headers) != 1 or host_headers[0] not in hosts:
            self._json(403, {'error': 'This lab accepts loopback Host headers only.'})
            return False
        origin = self.headers.get('Origin')
        if ((origin is not None and origin != f'http://{host_headers[0]}')
                or self.headers.get('Sec-Fetch-Site') == 'cross-site'):
            self._json(403, {'error': 'Cross-origin requests are not allowed.'})
            return False
        return True

    def do_GET(self):
        if not self._local_request():
            return
        route = self.path.partition('?')[0]
        if route == '/api/topology':
            self._json(200, topology_document())
        elif route == '/api/live':
            self._live_snapshot()
        elif route in STATIC_ROUTES:
            filename, content_type = STATIC_ROUTES[route]
            self._reply(200, (STATIC_ROOT / filename).read_bytes(), content_type)
        else:
            self._json(404, {'error': 'Unknown lab route.'})

    def _live_snapshot(self):
        if self.server.live_controller is None:
            return self._json(503, {'mode': 'unavailable', 'reason': 'not_configured'})
        try:
            snapshot = self.server.live_controller.snapshot()
        except (httpx.HTTPError, ValueError, TypeError, KeyError, RecursionError):
            return self._json(503, {'mode': 'unavailable', 'reason': 'unverified_or_unreachable'})
        self._json(200, snapshot)

    def do_POST(self):
        try:
            payload = self._read_payload()
            if self._local_request():
                self._post_experiment(payload)
        except ValidationError as failure:
            errors = [{'field': '.'.join(map(str, error['loc'])), 'message': error['msg']}
                      for error in failure.errors()]
            self._json(422, {'error': 'Invalid experiment settings.', 'details': errors})
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
            self._json(400, {'error': 'Malformed or excessively nested UTF-8 JSON.'})
        except TimeoutError:
            self._json(408, {'error': 'Timed out reading the request body.'})
        except ValueError as failure:
            self._json(422, {'error': str(failure)})

    def _post_experiment(self, payload: bytes):
        if self.path != '/api/experiment':
            self._json(404, {'error': 'Unknown lab route.'})
        elif self.headers.get_content_type() != 'application/json':
            self._json(415, {'error': 'Send application/json.'})
        else:
            experiment = ExperimentRequest.model_validate(json.loads(payload.decode('utf-8')))
            self._json(200, evaluate_experiment(experiment))

    def _read_payload(self) -> bytes:
        lengths = self.headers.get_all('Content-Length', [])
        if len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdigit():
            raise ValueError('Exactly one numeric Content-Length is required.')
        length = int(lengths[0])
        if self.headers.get('Transfer-Encoding'):
            raise ValueError('Transfer encoding is not supported.')
        # Consume bounded bodies before sending early rejections. Closing with
        # unread bytes can reset Winsock before the client receives the error.
        payload = self.rfile.read(min(length, MAX_BODY_BYTES + 1))
        if not 0 < length <= MAX_BODY_BYTES:
            raise ValueError(f'JSON body must be 1..{MAX_BODY_BYTES} bytes, without transfer encoding.')
        if len(payload) != length:
            raise ValueError('Incomplete request body.')
        return payload

    def _json(self, status: int, document: dict):
        self._reply(status, json.dumps(document, ensure_ascii=False).encode('utf-8'),
                    'application/json; charset=utf-8')

    def _reply(self, status: int, payload: bytes, content_type: str):
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(payload)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('Content-Security-Policy',
                         "default-src 'self'; script-src 'self'; style-src 'self'; "
                         "connect-src 'self'; img-src 'self' blob:; object-src 'none'; "
                         "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(payload)
