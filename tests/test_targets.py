from __future__ import annotations

import unittest

from rulebound.targets import extract_targets, is_hostname, parse_token


def kinds(args, **kw):
    return sorted((t.kind, str(t)) for t in extract_targets(args, **kw))


class HostnameTests(unittest.TestCase):
    def test_real_hostnames(self) -> None:
        for name in ("example.com", "app.staging.example.com", "api.example.io", "x.y.z.dev",
                     "localhost", "srv.internal", "host.example.", "*.example.com"):
            with self.subTest(name=name):
                self.assertTrue(is_hostname(name))

    def test_not_hostnames(self) -> None:
        for name in ("report.txt", "config.json", "script.py", "README.md", "archive.tar.gz",
                     "1.2.3", "v1.2", "os.path", "e.g", "-bad-.com", "a..b", "single", "*.com"):
            with self.subTest(name=name):
                self.assertFalse(is_hostname(name))

    def test_lenient_mode_accepts_single_labels_and_file_like_tlds(self) -> None:
        self.assertTrue(is_hostname("db01", lenient=True))
        self.assertTrue(is_hostname("tools.sh", lenient=True))


class TokenTests(unittest.TestCase):
    def test_ip_and_ports(self) -> None:
        self.assertEqual(parse_token("10.0.0.5").kind, "ip")
        t = parse_token("10.0.0.5:8080")
        self.assertEqual((t.kind, t.host, t.port), ("ip", "10.0.0.5", 8080))
        t = parse_token("[2001:db8::1]:443")
        self.assertEqual((t.kind, t.host, t.port), ("ip", "2001:db8::1", 443))
        self.assertEqual(parse_token("2001:DB8::1").host, "2001:db8::1")

    def test_networks_and_ranges(self) -> None:
        self.assertEqual(parse_token("10.0.0.0/24").kind, "network")
        r = parse_token("10.0.0.1-50")
        self.assertEqual((r.kind, r.host), ("range", "10.0.0.1-10.0.0.50"))
        r = parse_token("192.168.1.*")
        self.assertEqual(r.host, "192.168.1.0-192.168.1.255")

    def test_host_port_and_paths(self) -> None:
        t = parse_token("app.example.com:8443")
        self.assertEqual((t.kind, t.host, t.port), ("host", "app.example.com", 8443))
        t = parse_token("app.example.com/login")
        self.assertEqual((t.kind, t.host, t.path), ("host", "app.example.com", "/login"))
        for path in ("/etc/passwd", "./run.sh", "../x/y.example.com", "~/notes.txt", "C:\\x"):
            with self.subTest(path=path):
                self.assertIsNone(parse_token(path))

    def test_flags_are_ignored(self) -> None:
        self.assertIsNone(parse_token("-sV"))
        self.assertIsNone(parse_token("--rate=100"))

    def test_urls(self) -> None:
        t = parse_token("https://App.Example.com/api/v1?x=1")
        self.assertEqual((t.kind, t.host, t.port, t.scheme, t.path),
                         ("url", "app.example.com", 443, "https", "/api/v1"))
        t = parse_token("http://user:pw@10.0.0.7:8080/")
        self.assertEqual((t.host, t.port), ("10.0.0.7", 8080))
        self.assertIsNone(parse_token("file:///etc/hosts"))

    def test_unparseable_url_is_kept_for_fail_safe_denial(self) -> None:
        t = parse_token("http://example.com:99999/")
        self.assertEqual(t.kind, "url")
        self.assertIsNone(t.host)

    def test_email_vs_user_at_host(self) -> None:
        self.assertIsNone(parse_token("alice@example.org"))
        self.assertEqual(parse_token("alice@example.org", argv=True).host, "example.org")
        self.assertEqual(parse_token("root@10.0.0.9").host, "10.0.0.9")


class ExtractTests(unittest.TestCase):
    def test_nested_json_arguments(self) -> None:
        args = {"request": {"url": "https://app.example.com/api/items", "headers": {"X": "y"}},
                "targets": ["10.20.1.5", "db01"], "note": "see host.staging.example.com:22 now",
                "count": 3, "flags": [True, None]}
        self.assertEqual(kinds(args), [
            ("host", "db01"),
            ("host", "host.staging.example.com:22"),
            ("ip", "10.20.1.5"),
            ("url", "https://app.example.com/api/items"),
        ])

    def test_command_line(self) -> None:
        argv = ["-sV", "-p", "22,80", "--min-rate=100", "10.20.1.0/24", "-oN", "scan.txt"]
        self.assertEqual(kinds(argv, argv=True), [("network", "10.20.1.0/24")])

    def test_urls_inside_free_text_and_dedup(self) -> None:
        text = "fetch https://a.example.com/x, then (https://a.example.com/x) and a.example.com"
        self.assertEqual(kinds(text), [("host", "a.example.com"),
                                       ("url", "https://a.example.com/x")])

    def test_code_like_strings_produce_no_targets(self) -> None:
        self.assertEqual(kinds("import sys; sys.exit(3); print(os.path.join('a', 'b'))"), [])

    def test_no_arguments(self) -> None:
        self.assertEqual(extract_targets(None), [])
        self.assertEqual(extract_targets({}), [])


if __name__ == "__main__":
    unittest.main()
