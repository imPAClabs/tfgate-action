"""A local stand-in for the imPAC gate API: token, create, presigned PUT, start and poll.

Standard library only. Binds 127.0.0.1 on a random port and records every request it receives,
so a test can assert both what was sent (the exact uploaded bytes) and that nothing was sent at
all (an input the client must refuse before contacting the server).

`routes` overrides an answer: {(method, path suffix): respond}, where respond(request) returns
(status, payload) and payload is a dict (sent as JSON), bytes (sent as they are) or None. The
request is the recorded one, so an answer can echo what the client sent. A request whose path is
an absolute URL (http_proxy pointed here) is recorded and answered 404 unless a route matches.
"""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

UID = "ev-stub-1"
TOKEN_PATH = "/realms/impac/protocol/openid-connect/token"


def complete(verdict="PASS", exit_code=0, findings=None, sarif_results=None, console="stub console\n"):
    """A COMPLETE poll payload, shaped like the server's."""
    findings = findings or []
    return {
        "uid": UID,
        "status": "COMPLETE",
        "verdict": verdict,
        "exit_code": exit_code,
        "blocked_count": sum(1 for f in findings if f.get("blocking") is True),
        "report": {"findings": findings},
        "sarif": {"version": "2.1.0", "runs": [{"results": sarif_results or []}]},
        "console": console,
    }


class Stub:
    def __init__(self, poll=None, routes=None):
        self.poll = poll if poll is not None else complete()
        self.routes = routes or {}
        self.requests = []
        self.lock = threading.Lock()
        stub = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def _body(self):
                length = int(self.headers.get("Content-Length") or 0)
                return self.rfile.read(length) if length else b""

            def _send(self, code, payload):
                if isinstance(payload, bytes):
                    data = payload
                else:
                    data = b"" if payload is None else json.dumps(payload).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _record(self, body):
                request = {
                    "method": self.command,
                    "path": self.path,
                    "headers": dict(self.headers.items()),
                    "body": body,
                }
                with stub.lock:
                    stub.requests.append(request)
                return request

            def _routed(self, request):
                for (method, suffix), respond in stub.routes.items():
                    if method == self.command and self.path.endswith(suffix):
                        self._send(*respond(request))
                        return True
                return False

            def do_POST(self):
                body = self._body()
                if self._routed(self._record(body)):
                    return
                if self.path == TOKEN_PATH:
                    return self._send(200, {"access_token": "stub-access-token", "expires_in": 300})
                if self.path.endswith("/gate/evaluations"):
                    return self._send(200, {"data": {"uid": UID, "upload_url": stub.url + "/upload/" + UID}})
                if self.path.endswith("/gate/evaluations/" + UID + "/start"):
                    return self._send(200, {"data": {"uid": UID, "status": "REQUESTED"}})
                return self._send(404, {"error": "no such route"})

            def do_PUT(self):
                body = self._body()
                if self._routed(self._record(body)):
                    return
                if self.path == "/upload/" + UID:
                    return self._send(200, None)
                return self._send(404, {"error": "no such route"})

            def do_GET(self):
                if self._routed(self._record(b"")):
                    return
                if self.path.endswith("/gate/evaluations/" + UID):
                    return self._send(200, {"data": stub.poll})
                return self._send(404, {"error": "no such route"})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = "http://127.0.0.1:{0}".format(self.server.server_address[1])
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()

    def find(self, method, suffix):
        return [r for r in self.requests if r["method"] == method and r["path"].endswith(suffix)]

    def create_body(self):
        found = self.find("POST", "/gate/evaluations")
        assert len(found) == 1, found
        return json.loads(found[0]["body"])

    def uploaded(self):
        found = self.find("PUT", "/upload/" + UID)
        assert len(found) == 1, found
        return found[0]["body"]
