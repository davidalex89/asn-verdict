import unittest
import unittest.mock

from asn_verdict import net


class FakeResponse:
    def __init__(self, status, body=b"", location=None):
        self.status = status
        self._body = body
        self._location = location

    def getheader(self, name):
        return self._location if name == "Location" else None

    def read(self, amount=None):
        return self._body if amount is None else self._body[:amount]


def fake_connection(routes, log):
    """routes: {(host, path): FakeResponse}. log collects (host, path, headers)."""

    class FakeConnection:
        def __init__(self, host, port, timeout=None, context=None):
            self.host = host

        def request(self, method, path, headers=None):
            log.append((self.host, path, headers))
            self.path = path

        def getresponse(self):
            return routes[(self.host, self.path)]

        def close(self):
            pass

    return FakeConnection


class GetTests(unittest.TestCase):
    def run_get(self, routes, url, **kwargs):
        log = []
        with unittest.mock.patch.object(net, "_connection_class", fake_connection(routes, log)):
            return net.get(url, **kwargs), log

    def test_refuses_non_https(self):
        for url in ("file:///etc/passwd", "http://example.com/", "ftp://example.com/x", "https:///nohost"):
            with self.assertRaises(net.SourceError, msg=url):
                net.get(url)

    def test_plain_get_sends_only_tool_user_agent(self):
        body, log = self.run_get({("example.com", "/a?b=1"): FakeResponse(200, b"ok")},
                                 "https://example.com/a?b=1")
        self.assertEqual(body, b"ok")
        self.assertEqual(log[0][2]["User-Agent"], net.USER_AGENT)
        self.assertRegex(net.USER_AGENT, r"^asn-verdict/[\d.]+$")

    def test_follows_https_redirect(self):
        routes = {
            ("example.com", "/old"): FakeResponse(301, location="https://www.example.com/new"),
            ("www.example.com", "/new"): FakeResponse(200, b"moved"),
        }
        body, log = self.run_get(routes, "https://example.com/old")
        self.assertEqual(body, b"moved")
        self.assertEqual(len(log), 2)

    def test_relative_redirect(self):
        routes = {
            ("example.com", "/a"): FakeResponse(302, location="/b"),
            ("example.com", "/b"): FakeResponse(200, b"b"),
        }
        self.assertEqual(self.run_get(routes, "https://example.com/a")[0], b"b")

    def test_refuses_redirect_to_http_or_file(self):
        for target in ("http://example.com/x", "file:///etc/passwd"):
            routes = {("example.com", "/a"): FakeResponse(302, location=target)}
            with self.assertRaisesRegex(net.SourceError, "non-https", msg=target):
                self.run_get(routes, "https://example.com/a")

    def test_redirect_loop_stops(self):
        routes = {("example.com", "/a"): FakeResponse(302, location="/a")}
        with self.assertRaisesRegex(net.SourceError, "too many redirects"):
            self.run_get(routes, "https://example.com/a")

    def test_http_error(self):
        routes = {("example.com", "/a"): FakeResponse(429)}
        with self.assertRaisesRegex(net.SourceError, "HTTP 429"):
            self.run_get(routes, "https://example.com/a")

    def test_size_cap(self):
        routes = {("example.com", "/a"): FakeResponse(200, b"x" * 11)}
        with self.assertRaisesRegex(net.SourceError, "exceeded"):
            self.run_get(routes, "https://example.com/a", max_bytes=10)

    def test_network_error_becomes_source_error(self):
        class Broken:
            def __init__(self, *args, **kwargs):
                pass

            def request(self, *args, **kwargs):
                raise OSError("refused")

            def close(self):
                pass

        with unittest.mock.patch.object(net, "_connection_class", Broken):
            with self.assertRaisesRegex(net.SourceError, "could not reach"):
                net.get("https://example.com/")

    def test_get_json(self):
        routes = {("example.com", "/j"): FakeResponse(200, b'{"a": 1}'),
                  ("example.com", "/bad"): FakeResponse(200, b"<html>")}
        log = []
        with unittest.mock.patch.object(net, "_connection_class", fake_connection(routes, log)):
            self.assertEqual(net.get_json("https://example.com/j"), {"a": 1})
            with self.assertRaisesRegex(net.SourceError, "invalid JSON"):
                net.get_json("https://example.com/bad")


if __name__ == "__main__":
    unittest.main()
