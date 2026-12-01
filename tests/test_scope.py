from __future__ import annotations

import unittest

from rulebound.scope import Scope, ScopeError
from rulebound.targets import parse_token


def scope(include, exclude=()):
    return Scope(include=include, exclude=exclude)


def ok(s: Scope, token: str) -> bool:
    t = parse_token(token, argv=True)
    assert t is not None, token
    return s.check(t).allowed


def code(s: Scope, token: str) -> str:
    return s.check(parse_token(token, argv=True)).code


class NetworkScopeTests(unittest.TestCase):
    def test_ip_in_cidr(self) -> None:
        s = scope(["10.20.0.0/16"])
        self.assertTrue(ok(s, "10.20.3.4"))
        self.assertTrue(ok(s, "10.20.3.4:8080"))
        self.assertFalse(ok(s, "10.21.0.1"))

    def test_network_targets_must_be_contained(self) -> None:
        s = scope(["10.20.0.0/16"])
        self.assertTrue(ok(s, "10.20.4.0/24"))
        self.assertFalse(ok(s, "10.0.0.0/8"))
        self.assertTrue(ok(s, "10.20.1.1-200"))
        self.assertFalse(ok(s, "10.21.1.1-200"))

    def test_exclusion_on_overlap_wins(self) -> None:
        s = scope(["10.20.0.0/16"], ["10.20.5.10", "10.20.9.0/24"])
        self.assertEqual(code(s, "10.20.5.10"), "excluded")
        self.assertEqual(code(s, "10.20.5.0/24"), "excluded")   # contains an excluded host
        self.assertEqual(code(s, "10.20.5.1-20"), "excluded")
        self.assertEqual(code(s, "10.20.9.77"), "excluded")
        self.assertEqual(code(s, "10.20.5.11"), "in_scope")
        self.assertEqual(code(s, "10.20.8.0/23"), "excluded")  # overlaps 10.20.9.0/24

    def test_ipv6(self) -> None:
        s = scope(["2001:db8::/48"], ["2001:db8:0:ff::/64"])
        self.assertTrue(ok(s, "2001:db8::1"))
        self.assertTrue(ok(s, "[2001:db8::2]:443"))
        self.assertFalse(ok(s, "2001:db9::1"))
        self.assertEqual(code(s, "2001:db8:0:ff::5"), "excluded")
        self.assertFalse(ok(s, "10.0.0.1"))  # v4 never matches a v6 network


class HostScopeTests(unittest.TestCase):
    def test_wildcard_is_subdomains_only(self) -> None:
        s = scope(["*.example.com"])
        self.assertTrue(ok(s, "a.example.com"))
        self.assertTrue(ok(s, "a.b.example.com"))
        self.assertFalse(ok(s, "example.com"))
        self.assertFalse(ok(s, "badexample.com"))
        self.assertFalse(ok(s, "example.com.evil.org"))

    def test_apex_only_if_listed(self) -> None:
        s = scope(["example.com", "*.example.com"])
        self.assertTrue(ok(s, "example.com"))
        self.assertTrue(ok(s, "EXAMPLE.COM."))

    def test_host_with_port(self) -> None:
        s = scope(["lab.example.org:8443"])
        self.assertTrue(ok(s, "lab.example.org:8443"))
        self.assertTrue(ok(s, "https://lab.example.org:8443/x"))
        self.assertFalse(ok(s, "lab.example.org:22"))
        self.assertFalse(ok(s, "lab.example.org"))           # unspecified port
        self.assertFalse(ok(s, "https://lab.example.org/"))  # default port 443

    def test_wildcard_targets(self) -> None:
        s = scope(["*.example.com"], ["db.example.com"])
        self.assertTrue(ok(s, "*.dev.example.com"))
        self.assertEqual(code(s, "*.example.com"), "excluded")  # would include db.example.com
        self.assertFalse(ok(s, "*.example.org"))

    def test_hostnames_are_not_resolved_against_networks(self) -> None:
        s = scope(["10.0.0.0/8"])
        self.assertFalse(ok(s, "intranet.example.com"))


class UrlScopeTests(unittest.TestCase):
    def test_url_prefix(self) -> None:
        s = scope(["https://app.example.com/api/"])
        self.assertTrue(ok(s, "https://app.example.com/api/items?id=1"))
        self.assertTrue(ok(s, "https://app.example.com:443/api/x"))
        self.assertFalse(ok(s, "https://app.example.com/admin"))
        self.assertFalse(ok(s, "http://app.example.com/api/items"))   # scheme differs
        self.assertFalse(ok(s, "https://app.example.com:8443/api/"))  # port differs
        self.assertFalse(ok(s, "app.example.com"))                   # prefix != whole host

    def test_prefix_without_trailing_slash(self) -> None:
        s = scope(["https://app.example.com/api"])
        self.assertTrue(ok(s, "https://app.example.com/api"))
        self.assertTrue(ok(s, "https://app.example.com/api/v2"))
        self.assertFalse(ok(s, "https://app.example.com/apix"))

    def test_url_host_in_scope_via_host_rules(self) -> None:
        s = scope(["*.staging.example.com", "10.20.0.0/16"])
        self.assertTrue(ok(s, "https://web.staging.example.com/anything"))
        self.assertTrue(ok(s, "http://10.20.1.1:8080/"))

    def test_url_exclusion(self) -> None:
        s = scope(["*.staging.example.com"], ["https://web.staging.example.com/admin/"])
        self.assertEqual(code(s, "https://web.staging.example.com/admin/users"), "excluded")
        self.assertEqual(code(s, "https://web.staging.example.com/shop"), "in_scope")

    def test_unparseable_target(self) -> None:
        s = scope(["*.example.com"])
        self.assertEqual(code(s, "http://x.example.com:99999/"), "unparseable")


class RuleParsingTests(unittest.TestCase):
    def test_invalid_entries_are_reported_with_paths(self) -> None:
        with self.assertRaises(ScopeError) as cm:
            Scope(include=["10.0.0.0/8", "not a host!", "*.*.com"], exclude=["300.1.1.1/40x"])
        msg = "\n".join(cm.exception.errors)
        self.assertIn("scope.include[1]", msg)
        self.assertIn("scope.include[2]", msg)
        self.assertIn("scope.exclude[0]", msg)

    def test_ignore_targets(self) -> None:
        s = Scope(include=["*.example.com"], ignore_targets=["self.*"])
        t = parse_token("self.name")
        self.assertIsNotNone(t)
        self.assertEqual(s.check_all([t]), [])


if __name__ == "__main__":
    unittest.main()
