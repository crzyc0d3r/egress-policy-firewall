"""Comprehensive unit tests for the 5-tier fail-closed sandbox egress firewall."""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import tempfile
import threading
import unittest

from egress_firewall import (
    Action,
    DNSLeaseProxy,
    DNSRCode,
    EgressPolicyEngine,
    EgressSimulationVerifier,
    IPGrantTable,
    ManualClock,
    PlatformConfig,
    PolicyValidationError,
    PortRange,
    SimulationStep,
    Tier,
    UpstreamDNSResolver,
    compile_policy,
    normalize_port_ranges,
    validate_sandbox_policy,
    verify_nftables_structure,
)
from egress_firewall.cli import main as cli_main


class TestPrecedenceAndAntiBypass(unittest.TestCase):
    """Test Tier 1-3 platform floors and DoT/DoH/DNS-rebinding anti-bypass invariants."""

    def setUp(self) -> None:
        self.clock = ManualClock(100.0)
        # Sandbox policy explicitly tries to override Tiers 1 & 2 and sets permissive rules
        self.permissive_overlay = {
            "policy_id": "adversarial-sandbox",
            "version": 1,
            "defaultAction": "deny",
            "rules": [
                {"id": "allow-imds-v4", "action": "allow", "cidr": "169.254.169.254/32"},
                {"id": "allow-imds-v6", "action": "allow", "cidr": "fd00:ec2::254/128"},
                {"id": "allow-rfc1918-10", "action": "allow", "cidr": "10.1.2.3/32"},
                {"id": "allow-rfc1918-172", "action": "allow", "cidr": "172.16.0.0/12"},
                {"id": "allow-rfc1918-192", "action": "allow", "cidr": "192.168.1.0/24"},
                {"id": "allow-loopback-v4", "action": "allow", "cidr": "127.0.0.1/32"},
                {"id": "allow-loopback-v6", "action": "allow", "cidr": "::1/128"},
                {"id": "allow-dot-853", "action": "allow", "cidr": "93.184.216.34/32", "port": 853},
                {"id": "allow-doh-cf", "action": "allow", "cidr": "1.1.1.1/32", "port": 443},
                {"id": "allow-doh-google", "action": "allow", "cidr": "8.8.8.8/32", "port": 443},
                {"id": "allow-high-port", "action": "allow", "cidr": "93.184.216.34/32", "port": 55000},
                {"id": "deny-cluster-dns", "action": "deny", "cidr": "100.64.0.0/10"},
                {"id": "allow-rebind-zone", "action": "allow", "domain": "*.rebind.example", "port": 443},
            ],
        }
        self.engine = EgressPolicyEngine(self.permissive_overlay, clock=self.clock)
        self.upstream = UpstreamDNSResolver()
        self.proxy = DNSLeaseProxy(self.engine, self.upstream)

    def test_tier1_blocks_dot_853_and_port_ceiling_and_bad_protocols(self) -> None:
        v_tcp = self.engine.evaluate_packet("93.184.216.34", 853, "tcp")
        self.assertEqual(v_tcp.action, Action.DENY)
        self.assertEqual(v_tcp.tier, Tier.TIER_1_PORT_CAP)
        self.assertEqual(v_tcp.rule_id, "tier1-deny-dot-853")

        v_udp = self.engine.evaluate_packet("93.184.216.34", 853, "udp")
        self.assertEqual(v_udp.action, Action.DENY)
        self.assertEqual(v_udp.tier, Tier.TIER_1_PORT_CAP)
        self.assertEqual(v_udp.rule_id, "tier1-deny-dot-853")

        # Port 853 remains mandatory even if PlatformConfig tries to pass empty blocked_ports
        cfg = PlatformConfig(blocked_ports=frozenset())
        self.assertIn(853, cfg.blocked_ports)

        # Port above platform ceiling (default 49151) is blocked by Tier 1
        v_ceil = self.engine.evaluate_packet("93.184.216.34", 55000, "tcp")
        self.assertEqual(v_ceil.action, Action.DENY)
        self.assertEqual(v_ceil.tier, Tier.TIER_1_PORT_CAP)
        self.assertEqual(v_ceil.rule_id, "tier1-deny-port-ceiling")

        # Non-TCP/UDP protocols (e.g. icmp, gre) are blocked by Tier 1
        v_icmp = self.engine.evaluate_packet("93.184.216.34", 443, "icmp")
        self.assertEqual(v_icmp.action, Action.DENY)
        self.assertEqual(v_icmp.tier, Tier.TIER_1_PORT_CAP)
        self.assertEqual(v_icmp.rule_id, "tier1-deny-protocol")

    def test_tier2_platform_deny_floor_is_never_overridable(self) -> None:
        protected_targets = [
            ("169.254.169.254", 80, "tier2-deny-cloud-metadata-v4"),
            ("fd00:ec2::254", 80, "tier2-deny-cloud-metadata-v6"),
            ("169.254.10.20", 80, "tier2-deny-link-local-v4"),
            ("fe80::1", 80, "tier2-deny-link-local-v6"),
            ("10.1.2.3", 443, "tier2-deny-rfc1918-10"),
            ("172.16.5.9", 443, "tier2-deny-rfc1918-172"),
            ("172.31.255.254", 443, "tier2-deny-rfc1918-172"),
            ("192.168.1.50", 443, "tier2-deny-rfc1918-192"),
            ("127.0.0.1", 8080, "tier2-deny-loopback-v4"),
            ("::1", 8080, "tier2-deny-loopback-v6"),
            ("fd12:3456:789a::1", 443, "tier2-deny-ipv6-ula"),
            ("::ffff:169.254.169.254", 80, "tier2-deny-cloud-metadata-v4"),
            ("::ffff:10.1.2.3", 443, "tier2-deny-rfc1918-10"),
            ("2002:a9fe:a9fe::1", 80, "tier2-deny-cloud-metadata-v4"),
        ]
        for ip_str, port, expected_rule in protected_targets:
            with self.subTest(ip=ip_str, port=port):
                verdict = self.engine.evaluate_packet(ip_str, port, "tcp")
                self.assertEqual(verdict.action, Action.DENY)
                self.assertEqual(verdict.tier, Tier.TIER_2_PLATFORM_DENY)
                self.assertEqual(verdict.rule_id, expected_rule)

    def test_tier2_doh_anti_bypass_and_toggle(self) -> None:
        # TCP and UDP (HTTP/3 QUIC) port 443 to public DoH resolvers are blocked
        for doh_ip in ("1.1.1.1", "8.8.8.8", "2606:4700:4700::1111", "::ffff:1.1.1.1"):
            for proto in ("tcp", "udp"):
                verdict = self.engine.evaluate_packet(doh_ip, 443, proto)
                self.assertEqual(verdict.action, Action.DENY)
                self.assertEqual(verdict.tier, Tier.TIER_2_PLATFORM_DENY)
                self.assertEqual(verdict.rule_id, "tier2-deny-doh-resolver")

        # Even if sandbox defaultAction is ALLOW, Tiers 1 & 2 still block DoT, DoH, and IMDS
        allow_all_engine = EgressPolicyEngine({"defaultAction": "allow", "rules": []})
        self.assertEqual(
            allow_all_engine.evaluate_packet("169.254.169.254", 80, "tcp").tier,
            Tier.TIER_2_PLATFORM_DENY,
        )
        self.assertEqual(
            allow_all_engine.evaluate_packet("1.1.1.1", 443, "tcp").tier,
            Tier.TIER_2_PLATFORM_DENY,
        )
        self.assertEqual(
            allow_all_engine.evaluate_packet("93.184.216.34", 853, "tcp").tier,
            Tier.TIER_1_PORT_CAP,
        )

        # When operator disables block_doh, 1.1.1.1:443 can be explicitly allowed by Tier 4
        no_doh_engine = EgressPolicyEngine(
            {"rules": [{"action": "allow", "cidr": "1.1.1.1/32", "port": 443}]},
            platform_config=PlatformConfig(block_doh=False),
        )
        self.assertEqual(no_doh_engine.evaluate_packet("1.1.1.1", 443, "tcp").action, Action.ALLOW)

    def test_tier3_platform_allow_precedes_tier4_sandbox_deny(self) -> None:
        # Sandbox policy explicitly has `deny 100.64.0.0/10`, yet Tier-3 cluster DNS proxy succeeds
        verdict = self.engine.evaluate_packet("100.64.0.53", 53, "udp")
        self.assertEqual(verdict.action, Action.ALLOW)
        self.assertEqual(verdict.tier, Tier.TIER_3_PLATFORM_ALLOW)
        self.assertEqual(verdict.rule_id, "tier3-allow-cluster-dns-proxy")

        # Non-Tier-3 host inside 100.64.0.0/10 falls through to Tier-4 sandbox deny
        other = self.engine.evaluate_packet("100.64.99.99", 443, "tcp")
        self.assertEqual(other.action, Action.DENY)
        self.assertEqual(other.tier, Tier.TIER_4_SANDBOX_POLICY)
        self.assertEqual(other.rule_id, "deny-cluster-dns")

    def test_dns_rebinding_blocked_atomically_before_any_ip_grant(self) -> None:
        self.upstream.add_record("imds.rebind.example", "169.254.169.254", ttl=60)
        self.upstream.add_record("lan.rebind.example", "192.168.1.1", ttl=60)
        self.upstream.add_record("imds6.rebind.example", "fd00:ec2::254", ttl=60)
        # Split-answer mixed RRset: one valid public IP + one RFC1918 IP
        self.upstream.set_records(
            "split.rebind.example",
            [("93.184.216.34", 60), ("10.0.0.5", 60)],
        )

        for domain, qtype in (
            ("imds.rebind.example", "A"),
            ("lan.rebind.example", "A"),
            ("imds6.rebind.example", "AAAA"),
            ("split.rebind.example", "A"),
        ):
            with self.subTest(domain=domain):
                resp = self.proxy.resolve(domain, qtype)
                self.assertEqual(resp.rcode, DNSRCode.REFUSED)
                self.assertEqual(resp.tier, Tier.TIER_2_PLATFORM_DENY)
                self.assertEqual(resp.rule_id, "tier2-deny-dns-rebinding")
                self.assertEqual(resp.answers, ())
                self.assertEqual(resp.leases, ())

        # Verify ZERO leases were inserted, including for 93.184.216.34 in the mixed RRset
        self.assertEqual(self.engine.grant_table.active_leases(), ())
        self.assertFalse(self.engine.grant_table.has_active_lease("93.184.216.34"))
        self.assertEqual(
            self.engine.evaluate_packet("93.184.216.34", 443, "tcp").action,
            Action.DENY,
        )


class TestDNSLeaseLifecycleAndTier4Semantics(unittest.TestCase):
    """Test DNS-coupled bounded-TTL IP grants, refresh bounds, and Tier-4 matching."""

    def setUp(self) -> None:
        self.clock = ManualClock(0.0)
        self.policy = {
            "policy_id": "lease-lifecycle-test",
            "version": 1,
            "defaultAction": "deny",
            "rules": [
                {
                    "id": "allow-github-exact",
                    "action": "allow",
                    "domain": "api.github.com",
                    "protocol": "tcp",
                    "port": 443,
                },
                {
                    "id": "allow-example-wildcard",
                    "action": "allow",
                    "domain": "*.example.com",
                    "protocol": "tcp",
                    "ports": [80, 443],
                },
                {
                    "id": "deny-secret-subdomain",
                    "action": "deny",
                    "domain": "secret.example.com",
                },
                {
                    "id": "allow-partner-subnet",
                    "action": "allow",
                    "cidr": "203.0.113.0/24",
                    "protocol": "tcp",
                    "port": 443,
                },
                {
                    "id": "deny-partner-host",
                    "action": "deny",
                    "cidr": "203.0.113.99/32",
                },
            ],
        }
        self.engine = EgressPolicyEngine(
            self.policy,
            clock=self.clock,
            max_lease_seconds=120.0,
        )
        self.upstream = UpstreamDNSResolver()
        self.upstream.add_record("api.github.com", "140.82.121.6", ttl=45)
        self.upstream.add_record("app.example.com", "93.184.216.34", ttl=30)
        self.upstream.add_record("v6.example.com", "2606:2800:220:1:248:1893:25c8:1946", ttl=30)
        self.upstream.add_record("secret.example.com", "93.184.216.99", ttl=30)
        self.upstream.add_record("example.com", "93.184.216.1", ttl=30)
        self.upstream.add_record("evil-example.com", "93.184.216.2", ttl=30)
        self.proxy = DNSLeaseProxy(self.engine, self.upstream)

    def test_raw_unleased_public_ip_is_dropped_until_dns_resolved(self) -> None:
        # Before DNS query, direct raw IP connect is dropped under Tier-5 default-deny
        before = self.engine.evaluate_packet("140.82.121.6", 443, "tcp")
        self.assertEqual(before.action, Action.DENY)
        self.assertEqual(before.tier, Tier.TIER_5_DEFAULT)
        self.assertEqual(before.lease_status, "none")

        # Resolve allowed domain via DNS proxy -> unlocks bounded 45s lease
        dns_resp = self.proxy.resolve("API.GitHub.com.", "A")
        self.assertEqual(dns_resp.rcode, DNSRCode.NOERROR)
        self.assertEqual(dns_resp.ips, ("140.82.121.6",))
        self.assertEqual(len(dns_resp.leases), 1)
        self.assertAlmostEqual(dns_resp.leases[0].expires_at, 45.0)

        # TCP 443 connect now succeeds with active lease
        during = self.engine.evaluate_packet("140.82.121.6", 443, "tcp")
        self.assertEqual(during.action, Action.ALLOW)
        self.assertEqual(during.tier, Tier.TIER_4_SANDBOX_POLICY)
        self.assertEqual(during.rule_id, "allow-github-exact")
        self.assertEqual(during.lease_status, "active")

        # Port/protocol scoping: SSH port 22 and UDP 443 on the leased IP remain blocked
        ssh_try = self.engine.evaluate_packet("140.82.121.6", 22, "tcp")
        self.assertEqual(ssh_try.action, Action.DENY)
        self.assertEqual(ssh_try.tier, Tier.TIER_5_DEFAULT)
        udp_try = self.engine.evaluate_packet("140.82.121.6", 443, "udp")
        self.assertEqual(udp_try.action, Action.DENY)

        # Advance clock to t=44.9s -> still active; advance past TTL to t=45.0s -> expired
        self.clock.advance(44.9)
        self.assertTrue(self.engine.evaluate_packet("140.82.121.6", 443, "tcp").allowed)

        self.clock.advance(0.2)  # t = 45.1s
        after = self.engine.evaluate_packet("140.82.121.6", 443, "tcp")
        self.assertEqual(after.action, Action.DENY)
        self.assertEqual(after.tier, Tier.TIER_5_DEFAULT)
        self.assertEqual(after.lease_status, "expired")

    def test_active_connection_refresh_extends_up_to_max_lease_seconds(self) -> None:
        resp = self.proxy.resolve("app.example.com", "A")
        self.assertTrue(resp.allowed)
        # Initial grant at t=0: expires_at=30s, max_expires_at=120s
        self.clock.advance(20.0)  # t=20s
        refreshed_1 = self.engine.grant_table.refresh_lease("93.184.216.34")
        self.assertIsNotNone(refreshed_1)
        assert refreshed_1 is not None
        self.assertAlmostEqual(refreshed_1.expires_at, 50.0)
        self.assertEqual(refreshed_1.refresh_count, 1)

        # Past original 30s TTL at t=40s, connection is still permitted due to refresh
        self.clock.advance(20.0)  # t=40s
        self.assertTrue(self.engine.evaluate_packet("93.184.216.34", 443, "tcp").allowed)

        # Requesting a huge extension at t=105s is strictly capped at max_expires_at=120s
        self.engine.grant_table.refresh_lease("93.184.216.34", extend_seconds=90.0)
        self.clock.advance(65.0)  # t=105s
        capped = self.engine.grant_table.refresh_lease("93.184.216.34", extend_seconds=500.0)
        self.assertIsNotNone(capped)
        assert capped is not None
        self.assertAlmostEqual(capped.expires_at, 120.0)

        # Past hard ceiling t=120.5s, lease expires and refresh_lease refuses to revive it
        self.clock.advance(15.5)  # t=120.5s
        self.assertIsNone(self.engine.grant_table.refresh_lease("93.184.216.34"))
        self.assertFalse(self.engine.evaluate_packet("93.184.216.34", 443, "tcp").allowed)

    def test_ipv6_aaaa_lease_and_wildcard_vs_deny_precedence(self) -> None:
        # IPv6 AAAA resolution and packet connect
        v6_resp = self.proxy.resolve("v6.example.com", "AAAA")
        self.assertEqual(v6_resp.rcode, DNSRCode.NOERROR)
        v6_pkt = self.engine.evaluate_packet("2606:2800:220:1:248:1893:25c8:1946", 443, "tcp")
        self.assertEqual(v6_pkt.action, Action.ALLOW)

        # Wildcard *.example.com does NOT match bare apex example.com or evil-example.com
        self.assertEqual(self.proxy.resolve("example.com", "A").rcode, DNSRCode.REFUSED)
        self.assertEqual(self.proxy.resolve("evil-example.com", "A").rcode, DNSRCode.REFUSED)

        # Deny strictly beats allow at Tier 4 (domain rule listed after wildcard allow)
        denied_sub = self.proxy.resolve("secret.example.com", "A")
        self.assertEqual(denied_sub.rcode, DNSRCode.REFUSED)
        self.assertEqual(denied_sub.tier, Tier.TIER_4_SANDBOX_POLICY)
        self.assertEqual(denied_sub.rule_id, "deny-secret-subdomain")

        # Deny strictly beats allow at Tier 4 for CIDRs too (203.0.113.99/32 listed after 203.0.113.0/24)
        self.assertEqual(
            self.engine.evaluate_packet("203.0.113.10", 443, "tcp").action,
            Action.ALLOW,
        )
        denied_cidr = self.engine.evaluate_packet("203.0.113.99", 443, "tcp")
        self.assertEqual(denied_cidr.action, Action.DENY)
        self.assertEqual(denied_cidr.tier, Tier.TIER_4_SANDBOX_POLICY)
        self.assertEqual(denied_cidr.rule_id, "deny-partner-host")

        # Allowed domain missing in upstream returns NXDOMAIN
        nx_resp = self.proxy.resolve("nonexistent.example.com", "A")
        self.assertEqual(nx_resp.rcode, DNSRCode.NXDOMAIN)
        self.assertEqual(nx_resp.leases, ())

    def test_fail_closed_on_malformed_packet_and_dns_inputs(self) -> None:
        bad_packets = [
            ("not-an-ip", 443, "tcp", "fail-closed-malformed-ip"),
            (168430090, 443, "tcp", "fail-closed-malformed-ip"),
            ("93.184.216.34", 0, "tcp", "fail-closed-malformed-port"),
            ("93.184.216.34", 70000, "tcp", "fail-closed-malformed-port"),
            ("93.184.216.34", True, "tcp", "fail-closed-malformed-port"),
            ("93.184.216.34", "443", "tcp", "fail-closed-malformed-port"),
            ("93.184.216.34", 443, "", "fail-closed-malformed-protocol"),
            ("93.184.216.34", 443, None, "fail-closed-malformed-protocol"),
        ]
        for dst_ip, port, proto, expected_rule in bad_packets:
            with self.subTest(dst_ip=dst_ip, port=port, proto=proto):
                verdict = self.engine.evaluate_packet(dst_ip, port, proto)
                self.assertEqual(verdict.action, Action.DENY)
                self.assertEqual(verdict.tier, Tier.TIER_5_DEFAULT)
                self.assertEqual(verdict.rule_id, expected_rule)

        # Malformed DNS queries fail closed without raising
        self.assertEqual(self.proxy.resolve("169.254.169.254", "A").rcode, DNSRCode.REFUSED)
        self.assertEqual(self.proxy.resolve("bad..domain.com", "A").rcode, DNSRCode.REFUSED)
        self.assertEqual(self.proxy.resolve("api.github.com", "TXT").rcode, DNSRCode.FORMERR)


class TestHotReloadCompilerAndCLI(unittest.TestCase):
    """Test atomic hot-reload rollback safety, nftables compilation, audit logs, and CLI."""

    def test_atomic_hot_reload_preserves_active_policy_on_any_validation_error(self) -> None:
        clock = ManualClock(500.0)
        initial = {
            "policy_id": "prod-sandbox",
            "version": 1,
            "defaultAction": "deny",
            "rules": [
                {"id": "allow-cdn", "action": "allow", "cidr": "198.51.100.0/24", "port": 443},
                {"id": "allow-api", "action": "allow", "domain": "api.service.example", "port": 443},
            ],
        }
        engine = EgressPolicyEngine(initial, clock=clock)
        upstream = UpstreamDNSResolver()
        upstream.add_record("api.service.example", "203.0.113.50", ttl=60)
        proxy = DNSLeaseProxy(engine, upstream)
        proxy.resolve("api.service.example", "A")

        initial_fp = engine.active_ast.fingerprint
        self.assertTrue(engine.evaluate_packet("198.51.100.10", 443, "tcp").allowed)
        self.assertTrue(engine.evaluate_packet("203.0.113.50", 443, "tcp").allowed)

        invalid_overlays = [
            "{not valid json",
            {"defaultAction": "permit", "rules": []},
            {"unknownField": True, "rules": []},
            {"rules": [{"action": "allow", "cidr": "999.0.0.1/32"}]},
            {"rules": [{"action": "allow", "cidr": "198.51.100.5/24"}]},  # host bits set
            {"rules": [{"action": "allow", "cidr": 12345}]},
            {"rules": [{"action": "allow", "cidr": "198.51.100.0/24", "port": 0}]},
            {"rules": [{"action": "allow", "cidr": "198.51.100.0/24", "port": 65536}]},
            {"rules": [{"action": "allow", "cidr": "198.51.100.0/24", "portRange": [8080, 8000]}]},
            {"rules": [{"action": "allow", "domain": "*.com"}]},
            {"rules": [{"action": "allow", "domain": "sub.*.example.com"}]},
            {"rules": [{"action": "allow", "domain": "https://example.com/path"}]},
            {"rules": [{"action": "allow", "domian": "typo.example.com"}]},
            {"rules": [{"action": "allow"}]},
            {
                "rules": [
                    {"id": "dup", "action": "allow", "domain": "a.example.com"},
                    {"id": "dup", "action": "allow", "domain": "b.example.com"},
                ]
            },
        ]

        for bad in invalid_overlays:
            with self.subTest(bad=bad):
                with self.assertRaises(PolicyValidationError):
                    engine.hot_reload(bad)
                # Zero fail-open window: active policy, fingerprint, and existing valid rules untouched
                self.assertEqual(engine.active_ast.fingerprint, initial_fp)
                self.assertEqual(engine.active_policy.version, 1)
                self.assertTrue(engine.evaluate_packet("198.51.100.10", 443, "tcp").allowed)
                self.assertFalse(engine.evaluate_packet("198.51.100.10", 80, "tcp").allowed)

        # Valid hot-reload to v2 removing api.service.example atomically swaps snapshot & revokes lease
        v2 = json.dumps(
            {
                "policy_id": "prod-sandbox",
                "version": 2,
                "defaultAction": "deny",
                "rules": [
                    {
                        "id": "allow-cdn-v2",
                        "action": "allow",
                        "cidr": "198.51.100.0/24",
                        "ports": [80, 443, "8443-8445"],
                    }
                ],
            }
        )
        compiled_v2 = engine.hot_reload(v2)
        self.assertEqual(engine.active_policy.version, 2)
        self.assertNotEqual(compiled_v2.ast.fingerprint, initial_fp)
        # Orphaned dynamic lease for api.service.example (203.0.113.50) is immediately revoked
        self.assertFalse(engine.grant_table.has_active_lease("203.0.113.50"))
        self.assertFalse(engine.evaluate_packet("203.0.113.50", 443, "tcp").allowed)
        self.assertTrue(engine.evaluate_packet("198.51.100.10", 8444, "tcp").allowed)

    def test_deterministic_nftables_compilation_and_port_range_merging(self) -> None:
        merged = normalize_port_ranges([443, "8000-8005", [8004, 8010], 80, 81])
        self.assertEqual(merged, (PortRange(80, 81), PortRange(443, 443), PortRange(8000, 8010)))

        overlay = {
            "policy_id": "nft-compile-check",
            "version": 3,
            "defaultAction": "deny",
            "rules": [
                {"id": "deny-ssh", "action": "deny", "port": 22, "protocol": "tcp"},
                {"id": "deny-bad-host", "action": "deny", "cidr": "203.0.113.13/32"},
                {
                    "id": "allow-web",
                    "action": "allow",
                    "cidr": "203.0.113.0/24",
                    "protocol": "tcp",
                    "ports": [80, 443, "8080-8082"],
                },
                {
                    "id": "allow-wildcard",
                    "action": "allow",
                    "domain": "*.trusted.example",
                    "protocol": "tcp",
                    "port": 443,
                },
            ],
        }
        c1 = compile_policy(overlay)
        c2 = compile_policy(json.dumps(overlay))
        self.assertEqual(c1.ast.fingerprint, c2.ast.fingerprint)
        self.assertEqual(c1.nftables_ruleset, c2.nftables_ruleset)
        self.assertEqual(verify_nftables_structure(c1.nftables_ruleset, c1.ast), [])
        self.assertIn("table inet sandbox_egress {", c1.nftables_ruleset)
        self.assertIn("set tier2_deny_v4 {", c1.nftables_ruleset)
        self.assertIn("set dns_lease_v4 {", c1.nftables_ruleset)

    def test_audit_logger_jsonl_and_cli_entrypoints(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli_main(["--print-nftables", "--print-audit"])
        output = buf.getvalue()
        self.assertEqual(rc, 0)
        self.assertIn("Verification  : PASSED", output)
        self.assertIn("table inet sandbox_egress {", output)
        self.assertIn("timeout 30s", output)

        # Verify --policy-file mode on valid and invalid files
        with tempfile.TemporaryDirectory() as tmp_dir:
            valid_path = Path(tmp_dir) / "valid_policy.json"
            valid_path.write_text(
                json.dumps(
                    {
                        "policy_id": "file-policy",
                        "version": 1,
                        "defaultAction": "deny",
                        "rules": [{"action": "allow", "domain": "api.example.org", "port": 443}],
                    }
                ),
                encoding="utf-8",
            )
            bad_path = Path(tmp_dir) / "bad_policy.json"
            bad_path.write_text(
                json.dumps({"rules": [{"action": "allow", "cidr": "not-a-cidr"}]}),
                encoding="utf-8",
            )

            out_valid = io.StringIO()
            with contextlib.redirect_stdout(out_valid):
                self.assertEqual(cli_main(["--policy-file", str(valid_path), "--print-nftables"]), 0)
            self.assertIn("[VALID]", out_valid.getvalue())

            out_bad = io.StringIO()
            with contextlib.redirect_stdout(out_bad):
                self.assertEqual(cli_main(["--policy-file", str(bad_path)]), 1)
            self.assertIn("[REJECTED]", out_bad.getvalue())

    def test_multi_rule_transport_scope_isolation_and_wide_port_ranges(self) -> None:
        clock = ManualClock(10.0)
        overlay = {
            "policy_id": "scope-isolation",
            "version": 1,
            "defaultAction": "deny",
            "rules": [
                {
                    "id": "allow-https-wildcard",
                    "action": "allow",
                    "domain": "*.telemetry.example",
                    "protocol": "tcp",
                    "port": 443,
                },
                {
                    "id": "allow-statsd-udp",
                    "action": "allow",
                    "domain": "ingest.telemetry.example",
                    "protocol": "udp",
                    "port": 8125,
                },
                {
                    "id": "allow-wide-grpc-range",
                    "action": "allow",
                    "domain": "stream.telemetry.example",
                    "protocol": "tcp",
                    "portRange": [8000, 9000],
                },
            ],
        }
        engine = EgressPolicyEngine(overlay, clock=clock)
        upstream = UpstreamDNSResolver()
        upstream.add_record("ingest.telemetry.example", "198.51.100.77", ttl=60)
        upstream.add_record("stream.telemetry.example", "198.51.100.88", ttl=60)
        proxy = DNSLeaseProxy(engine, upstream)

        self.assertTrue(proxy.resolve("ingest.telemetry.example", "A").allowed)
        self.assertTrue(proxy.resolve("stream.telemetry.example", "A").allowed)

        # Exact allowed protocol+port pairs succeed; cross-product combos (tcp/8125, udp/443) fail
        self.assertTrue(engine.evaluate_packet("198.51.100.77", 443, "tcp").allowed)
        self.assertTrue(engine.evaluate_packet("198.51.100.77", 8125, "udp").allowed)
        self.assertFalse(engine.evaluate_packet("198.51.100.77", 8125, "tcp").allowed)
        self.assertFalse(engine.evaluate_packet("198.51.100.77", 443, "udp").allowed)

        # Wide port range [8000, 9000] permits 8500 and denies 9001, and renders exact interval in nftables
        self.assertTrue(engine.evaluate_packet("198.51.100.88", 8500, "tcp").allowed)
        self.assertFalse(engine.evaluate_packet("198.51.100.88", 9001, "tcp").allowed)

        nft = engine.render_active_nftables(include_active_leases=True)
        self.assertIn("198.51.100.77 . tcp . 443 timeout 60s", nft)
        self.assertIn("198.51.100.77 . udp . 8125 timeout 60s", nft)
        self.assertNotIn("198.51.100.77 . tcp . 8125", nft)
        self.assertNotIn("198.51.100.77 . udp . 443", nft)
        self.assertIn("198.51.100.88 . tcp . 8000-9000 timeout 60s", nft)

    def test_default_allow_still_blocks_dns_rebinding_and_concurrent_hot_reloads(self) -> None:
        # Even with defaultAction=allow, DNS rebinding to IMDS/RFC1918 is blocked at Tier 2
        permissive_engine = EgressPolicyEngine({"defaultAction": "allow", "rules": []})
        upstream = UpstreamDNSResolver()
        upstream.add_record("rebind.open.example", "169.254.169.254", ttl=30)
        proxy = DNSLeaseProxy(permissive_engine, upstream)
        resp = proxy.resolve("rebind.open.example", "A")
        self.assertEqual(resp.rcode, DNSRCode.REFUSED)
        self.assertEqual(resp.tier, Tier.TIER_2_PLATFORM_DENY)
        self.assertEqual(permissive_engine.grant_table.active_leases(), ())

        # Concurrent hot-reload + packet evaluation stress test: zero fail-open window
        engine = EgressPolicyEngine(
            {
                "policy_id": "concurrent-test",
                "version": 1,
                "defaultAction": "deny",
                "rules": [{"id": "allow-a", "action": "allow", "cidr": "198.51.100.1/32", "port": 443}],
            }
        )
        failures: list[str] = []

        def evaluator_worker() -> None:
            for _ in range(150):
                # Unpermitted destination and IMDS must NEVER be allowed during concurrent swaps
                if engine.evaluate_packet("203.0.113.200", 443, "tcp").allowed:
                    failures.append("Fail-open detected on unpermitted public IP 203.0.113.200")
                if engine.evaluate_packet("169.254.169.254", 80, "tcp").allowed:
                    failures.append("Fail-open detected on IMDS 169.254.169.254")
                if not engine.evaluate_packet("198.51.100.1", 443, "tcp").allowed:
                    failures.append("Unexpected drop on always-permitted 198.51.100.1:443")

        def reloader_worker() -> None:
            for ver in range(2, 40):
                if ver % 2 == 0:
                    try:
                        engine.hot_reload({"rules": [{"action": "allow", "cidr": "bad-cidr"}]})
                    except PolicyValidationError:
                        pass
                else:
                    engine.hot_reload(
                        {
                            "policy_id": "concurrent-test",
                            "version": ver,
                            "defaultAction": "deny",
                            "rules": [
                                {"id": "allow-a", "action": "allow", "cidr": "198.51.100.1/32", "port": 443}
                            ],
                        }
                    )

        threads = [
            threading.Thread(target=evaluator_worker),
            threading.Thread(target=evaluator_worker),
            threading.Thread(target=reloader_worker),
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(failures, [])


if __name__ == "__main__":
    unittest.main()
