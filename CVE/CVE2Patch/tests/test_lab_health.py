"""Test di integrazione del health check del lab, senza Docker."""
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from threading import Thread
import unittest

from lab.health_checks import check_health, local_http

def http_profile(port):
    return {"attempts": 1, "readiness": [
        {"kind": "http", "port": port, "path": "/health", "status": 200,
         "json_fields": {"version": "1.0", "database": "ok"}, "dependencies": {"db": "database"}}
    ]}


@contextmanager
def endpoint(response):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps(response()).encode())

        def log_message(self, *args):
            pass

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever, args=(0.05,), daemon=True)
        thread.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            thread.join()


class FunctionalTests(unittest.TestCase):
    def test_application_reports_dependency_loss(self):
        def application():
            try:
                status = local_http(db, "/health", True)[2]["status"]
            except OSError:
                status = "down"
            return {"version": "1.0", "database": status}

        with endpoint(application) as port:
            profile = http_profile(port)
            with endpoint(lambda: {"status": "ok"}) as db:
                observed = check_health(profile, None)
                self.assertEqual(observed["state"], "ok")
            self.assertEqual(check_health(profile, None)["state"], "failed")
