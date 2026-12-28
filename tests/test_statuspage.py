"""The status page: loopback only, read only, and hardened against the usual web attacks."""

from __future__ import annotations

import http.client
import json
import socket
import unittest
from typing import Any, Dict, Optional, Tuple

from beldex_watchdog.config import StatusPageConfig
from beldex_watchdog.statuspage import StatusServer


class StatusPage(unittest.TestCase):
    def setUp(self) -> None:
        self.status: Dict[str, Any] = {"overall": "healthy", "nodes": [], "generated_at": 1.0}
        self.server = StatusServer(StatusPageConfig(True, "127.0.0.1", 0), lambda: self.status)
        self.port = self.server.start()
        self.addCleanup(self.server.stop)

    def request(self, method: str, path: str, host: Optional[str] = None, body: Optional[bytes] = None) -> Tuple[int, Dict[str, str], bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.putrequest(method, path, skip_host=True)
            conn.putheader("Host", host if host is not None else "127.0.0.1:%d" % self.port)
            if body is not None:
                conn.putheader("Content-Length", str(len(body)))
            conn.endheaders(body)
            response = conn.getresponse()
            return response.status, {k.lower(): v for k, v in response.getheaders()}, response.read()
        finally:
            conn.close()

    def test_it_serves_the_page_and_its_assets(self) -> None:
        for path, content_type in (("/", "text/html"), ("/app.js", "text/javascript"), ("/styles.css", "text/css"),
                                   ("/theme.js", "text/javascript"), ("/favicon.svg", "image/svg+xml")):
            with self.subTest(path=path):
                status, headers, body = self.request("GET", path)
                self.assertEqual(status, 200)
                self.assertTrue(headers["content-type"].startswith(content_type))
                self.assertGreater(len(body), 50)

    def test_the_api_returns_the_status_as_json(self) -> None:
        status, headers, body = self.request("GET", "/api/status")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body), self.status)
        self.assertEqual(headers["cache-control"], "no-store")
        self.assertNotIn("access-control-allow-origin", headers, "no other site may read this")

    def test_every_response_carries_the_security_headers(self) -> None:
        for path in ("/", "/api/status", "/nope", "/healthz"):
            with self.subTest(path=path):
                _, headers, _ = self.request("GET", path)
                csp = headers["content-security-policy"]
                self.assertIn("default-src 'none'", csp)
                self.assertIn("script-src 'self'", csp)
                self.assertIn("frame-ancestors 'none'", csp)
                self.assertNotIn("unsafe-inline", csp)
                self.assertEqual(headers["x-content-type-options"], "nosniff")
                self.assertEqual(headers["x-frame-options"], "DENY")
                self.assertEqual(headers["referrer-policy"], "no-referrer")

    def test_the_page_has_no_inline_script_or_style_and_loads_nothing_from_elsewhere(self) -> None:
        _, _, body = self.request("GET", "/")
        html = body.decode()
        self.assertNotIn("<style", html)
        self.assertNotIn("style=", html)
        self.assertNotIn("onclick", html)
        self.assertNotIn("http://", html.replace("http://www.w3.org/", ""))
        self.assertNotIn("https://", html)
        for tag in html.split("<script")[1:]:
            self.assertIn("src=", tag.split(">")[0], "every script must be a separate file")
        _, _, script = self.request("GET", "/app.js")
        self.assertNotIn("innerHTML", script.decode().split("// Everything shown")[1].split("(function")[1])
        self.assertNotIn("eval(", script.decode())

    def test_it_is_read_only(self) -> None:
        for method in ("POST", "PUT", "DELETE", "PATCH", "OPTIONS"):
            with self.subTest(method=method):
                status, headers, _ = self.request(method, "/api/status", body=b"{}")
                self.assertEqual(status, 405)
                self.assertEqual(headers["allow"], "GET, HEAD")

    def test_head_returns_headers_without_a_body(self) -> None:
        status, headers, body = self.request("HEAD", "/api/status")
        self.assertEqual((status, body), (200, b""))
        self.assertGreater(int(headers["content-length"]), 0)

    def test_requests_for_another_host_name_are_refused(self) -> None:
        # DNS rebinding: a hostile site points its own name at 127.0.0.1 to read local pages.
        for host in ("evil.example:%d" % self.port, "evil.example", "", "127.0.0.1:1", "10.0.0.5:%d" % self.port):
            with self.subTest(host=host):
                status, _, body = self.request("GET", "/api/status", host=host)
                self.assertEqual(status, 403)
                self.assertNotIn(b"overall", body)
        for host in ("127.0.0.1:%d" % self.port, "localhost:%d" % self.port, "LOCALHOST:%d" % self.port):
            with self.subTest(host=host):
                self.assertEqual(self.request("GET", "/api/status", host=host)[0], 200)

    def test_no_request_path_reaches_the_file_system(self) -> None:
        for path in ("/../../etc/passwd", "/..%2f..%2fetc%2fpasswd", "/web/../config.py", "//etc/passwd", "/app.js/../../cli.py",
                     "/static/app.js", "/.git/config", "/%2e%2e/%2e%2e/etc/passwd", "/config.example.ini"):
            with self.subTest(path=path):
                status, _, body = self.request("GET", path)
                self.assertEqual(status, 404)
                self.assertNotIn(b"root:", body)

    def test_the_server_header_does_not_reveal_versions(self) -> None:
        _, headers, _ = self.request("GET", "/")
        self.assertEqual(headers["server"].strip(), "beldex-watchdog")

    def test_healthz_reflects_the_overall_state(self) -> None:
        self.assertEqual(self.request("GET", "/healthz")[0], 200)
        self.status = {"overall": "critical"}
        status, _, body = self.request("GET", "/healthz")
        self.assertEqual((status, body.strip()), (503, b"critical"))

    def test_a_failing_status_function_does_not_leak_details(self) -> None:
        def broken() -> Dict[str, Any]:
            raise RuntimeError("secret internal detail")

        self.server.get_status = broken
        status, _, body = self.request("GET", "/api/status")
        self.assertEqual(status, 500)
        self.assertNotIn(b"secret internal detail", body)

    def test_it_listens_on_loopback_only(self) -> None:
        assert self.server._server is not None
        self.assertEqual(self.server._server.server_address[0], "127.0.0.1")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            try:
                probe.connect(("192.0.2.1", 9))
                own_address = probe.getsockname()[0]
            except OSError:
                self.skipTest("this machine has no other network address to test from")
        if own_address.startswith("127."):
            self.skipTest("this machine has no other network address to test from")
        with self.assertRaises(OSError):
            socket.create_connection((own_address, self.port), timeout=1).close()


if __name__ == "__main__":
    unittest.main()
