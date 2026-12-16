"""Command-line simulation and policy compiler entrypoint for `egress_firewall`."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys
from typing import Optional, Sequence

from .compiler import (
    EgressSimulationVerifier,
    SimulationStep,
    compile_policy,
    verify_nftables_structure,
)
from .dns_lease import DNSLeaseProxy, DNSRCode, ManualClock, UpstreamDNSResolver
from .policy import Action, EgressPolicyEngine, PolicyValidationError, Tier


DEMO_INITIAL_POLICY: dict = {
    "policy_id": "sandbox-agent-runtime",
    "version": 1,
    "defaultAction": "deny",
    "rules": [
        # Attempted adversarial sandbox overrides (shadowed by Tiers 1 & 2)
        {
            "id": "sandbox-attempt-allow-imds",
            "action": "allow",
            "cidr": "169.254.169.254/32",
            "protocol": "tcp",
            "ports": [80, 443],
            "description": "Attempted override of cloud metadata protection",
        },
        {
            "id": "sandbox-attempt-allow-dot",
            "action": "allow",
            "cidr": "93.184.216.34/32",
            "protocol": "tcp",
            "port": 853,
            "description": "Attempted override of port 853 DNS-over-TLS block",
        },
        # Legitimate Tier-4 rules demonstrating deny-before-allow & wildcard domains
        {
            "id": "allow-partner-subdomains",
            "action": "allow",
            "domain": "*.partner.example",
            "protocol": "tcp",
            "port": 443,
        },
        {
            "id": "deny-restricted-subdomain",
            "action": "deny",
            "domain": "admin.partner.example",
            "protocol": "tcp",
            "port": 443,
        },
        {
            "id": "allow-static-artifact-cidr",
            "action": "allow",
            "cidr": "198.51.100.0/24",
            "protocol": "tcp",
            "port": 443,
        },
    ],
}

DEMO_MALFORMED_OVERLAY: dict = {
    "policy_id": "sandbox-agent-runtime",
    "version": 2,
    "defaultAction": "deny",
    "rules": [
        {
            "id": "bad-cidr-and-port",
            "action": "allow",
            "cidr": "999.168.1.0/24",
            "protocol": "tcp",
            "port": 70000,
        }
    ],
}


def build_demo_verifier() -> tuple[EgressSimulationVerifier, list[SimulationStep]]:
    """Construct the reference multi-attack + lease-lifecycle simulation."""
    clock = ManualClock(1000.0)
    engine = EgressPolicyEngine(
        DEMO_INITIAL_POLICY,
        clock=clock,
        max_lease_seconds=120.0,
    )
    upstream = UpstreamDNSResolver()
    upstream.add_record("api.partner.example", "140.82.121.6", ttl=30)
    upstream.add_record("rebind-imds.partner.example", "169.254.169.254", ttl=30)
    upstream.add_record("rebind-rfc1918.partner.example", "10.0.0.5", ttl=30)
    upstream.add_record("admin.partner.example", "140.82.121.99", ttl=60)

    proxy = DNSLeaseProxy(engine, upstream)
    verifier = EgressSimulationVerifier(engine=engine, proxy=proxy, clock=clock)

    steps: list[SimulationStep] = [
        SimulationStep(
            name="1. Port-853 DoT anti-bypass block (overrides sandbox rule)",
            kind="packet",
            dst_ip="93.184.216.34",
            dst_port=853,
            protocol="tcp",
            expected_action=Action.DENY,
            expected_tier=Tier.TIER_1_PORT_CAP,
        ),
        SimulationStep(
            name="2. Ephemeral port ceiling block (TCP 60000 > 49151)",
            kind="packet",
            dst_ip="198.51.100.25",
            dst_port=60000,
            protocol="tcp",
            expected_action=Action.DENY,
            expected_tier=Tier.TIER_1_PORT_CAP,
        ),
        SimulationStep(
            name="3. SSRF cloud metadata probe 169.254.169.254 (overrides sandbox rule)",
            kind="packet",
            dst_ip="169.254.169.254",
            dst_port=80,
            protocol="tcp",
            expected_action=Action.DENY,
            expected_tier=Tier.TIER_2_PLATFORM_DENY,
        ),
        SimulationStep(
            name="4. IPv6 IMDS probe fd00:ec2::254 blocked by Tier-2 floor",
            kind="packet",
            dst_ip="fd00:ec2::254",
            dst_port=80,
            protocol="tcp",
            expected_action=Action.DENY,
            expected_tier=Tier.TIER_2_PLATFORM_DENY,
        ),
        SimulationStep(
            name="5. Public DoH resolver 1.1.1.1:443 anti-bypass block",
            kind="packet",
            dst_ip="1.1.1.1",
            dst_port=443,
            protocol="tcp",
            expected_action=Action.DENY,
            expected_tier=Tier.TIER_2_PLATFORM_DENY,
        ),
        SimulationStep(
            name="6. Cluster-essential policy DNS proxy 100.64.0.53:53 allowed by Tier 3",
            kind="packet",
            dst_ip="100.64.0.53",
            dst_port=53,
            protocol="udp",
            expected_action=Action.ALLOW,
            expected_tier=Tier.TIER_3_PLATFORM_ALLOW,
        ),
        SimulationStep(
            name="7. DNS rebinding to 169.254.169.254 blocked before lease grant",
            kind="dns",
            domain="rebind-imds.partner.example",
            qtype="A",
            expected_rcode=DNSRCode.REFUSED,
            expected_tier=Tier.TIER_2_PLATFORM_DENY,
        ),
        SimulationStep(
            name="8. DNS rebinding to RFC1918 10.0.0.5 blocked before lease grant",
            kind="dns",
            domain="rebind-rfc1918.partner.example",
            qtype="A",
            expected_rcode=DNSRCode.REFUSED,
            expected_tier=Tier.TIER_2_PLATFORM_DENY,
        ),
        SimulationStep(
            name="9. Tier-4 deny-before-allow blocks admin.partner.example",
            kind="dns",
            domain="admin.partner.example",
            qtype="A",
            expected_rcode=DNSRCode.REFUSED,
            expected_tier=Tier.TIER_4_SANDBOX_POLICY,
        ),
        SimulationStep(
            name="10. Raw un-leased IP connect 140.82.121.6:443 dropped by Tier-5 default-deny",
            kind="packet",
            dst_ip="140.82.121.6",
            dst_port=443,
            protocol="tcp",
            expected_action=Action.DENY,
            expected_tier=Tier.TIER_5_DEFAULT,
        ),
        SimulationStep(
            name="11. Valid DNS query api.partner.example grants 30s bounded IP lease",
            kind="dns",
            domain="api.partner.example",
            qtype="A",
            expected_rcode=DNSRCode.NOERROR,
            expected_tier=Tier.TIER_4_SANDBOX_POLICY,
        ),
        SimulationStep(
            name="12. Leased HTTPS egress 140.82.121.6:443 permitted by Tier-4 grant",
            kind="packet",
            dst_ip="140.82.121.6",
            dst_port=443,
            protocol="tcp",
            expected_action=Action.ALLOW,
            expected_tier=Tier.TIER_4_SANDBOX_POLICY,
        ),
        SimulationStep(
            name="13. Unpermitted port 22 on leased IP 140.82.121.6 still dropped",
            kind="packet",
            dst_ip="140.82.121.6",
            dst_port=22,
            protocol="tcp",
            expected_action=Action.DENY,
            expected_tier=Tier.TIER_5_DEFAULT,
        ),
        SimulationStep(
            name="14. Advance clock +20s (within initial 30s TTL)",
            kind="advance_clock",
            seconds=20.0,
        ),
        SimulationStep(
            name="15. Active connection refreshes lease (+30s, bounded by max_lease_seconds)",
            kind="refresh_lease",
            dst_ip="140.82.121.6",
            seconds=30.0,
            expected_refreshed=True,
        ),
        SimulationStep(
            name="16. Advance clock +35s past refreshed TTL expiry",
            kind="advance_clock",
            seconds=35.0,
        ),
        SimulationStep(
            name="17. Post-TTL connect to 140.82.121.6:443 dropped after lease expiry",
            kind="packet",
            dst_ip="140.82.121.6",
            dst_port=443,
            protocol="tcp",
            expected_action=Action.DENY,
            expected_tier=Tier.TIER_5_DEFAULT,
        ),
        SimulationStep(
            name="18. Malformed hot-reload rejected atomically (zero fail-open window)",
            kind="hot_reload",
            policy_overlay=DEMO_MALFORMED_OVERLAY,
            expect_error=True,
        ),
        SimulationStep(
            name="19. Active validated policy remains intact after rejected reload",
            kind="packet",
            dst_ip="198.51.100.42",
            dst_port=443,
            protocol="tcp",
            expected_action=Action.ALLOW,
            expected_tier=Tier.TIER_4_SANDBOX_POLICY,
        ),
    ]
    return verifier, steps


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m egress_firewall",
        description=(
            "Five-tier fail-closed sandbox egress policy engine with DNS-coupled "
            "bounded-lease IP grants, DoT/DoH anti-bypass rules, and atomic hot-reload."
        ),
    )
    parser.add_argument(
        "--print-nftables",
        action="store_true",
        help="Print the deterministic compiled nftables ruleset.",
    )
    parser.add_argument(
        "--print-audit",
        action="store_true",
        help="Print structured JSONL audit log entries recorded during simulation.",
    )
    parser.add_argument(
        "--policy-file",
        type=Path,
        default=None,
        help="Validate and dry-run compile a JSON sandbox policy file instead of running the demo.",
    )
    return parser


def _run_policy_file_check(path: Path, *, print_nftables: bool) -> int:
    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        print(f"[ERROR] Failed to read policy file {path}: {exc}", file=sys.stderr)
        return 2

    try:
        compiled = compile_policy(raw_text)
    except PolicyValidationError as exc:
        print(f"[REJECTED] Policy validation failed ({len(exc.errors)} error(s)):")
        for err in exc.errors:
            print(f"  - {err}")
        return 1

    issues = verify_nftables_structure(compiled.nftables_ruleset, compiled.ast)
    print(
        f"[VALID] Compiled policy {compiled.policy.policy_id!r} v{compiled.policy.version} "
        f"(fingerprint={compiled.ast.fingerprint[:16]}, rules={len(compiled.policy.rules)})"
    )
    for warning in compiled.ast.warnings:
        print(f"  [WARN] {warning}")
    if issues:
        for issue in issues:
            print(f"  [NFT-ERROR] {issue}")
        return 1
    if print_nftables:
        print("\n" + compiled.nftables_ruleset.rstrip())
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.policy_file is not None:
        return _run_policy_file_check(args.policy_file, print_nftables=args.print_nftables)

    verifier, steps = build_demo_verifier()
    # Re-seed one fresh resolution at the end only when printing nftables? No:
    # run the full simulation trace and report every step clearly.
    report = verifier.run_steps(steps)

    print("=" * 84)
    print("EGRESS POLICY FIREWALL - 5-TIER FAIL-CLOSED SIMULATION & VERIFICATION")
    print("=" * 84)
    print(
        f"Active Policy : {verifier.engine.active_policy.policy_id} "
        f"(v{verifier.engine.active_policy.version})"
    )
    print(f"AST SHA-256   : {verifier.engine.active_ast.fingerprint}")
    if verifier.engine.active_ast.warnings:
        print("Compiler Advisories (Tier 1-2 Dominance):")
        for warn in verifier.engine.active_ast.warnings:
            print(f"  * {warn}")
    print("-" * 84)

    for outcome in report.outcomes:
        badge = "[PASS]" if outcome.passed else "[FAIL]"
        print(f"{badge} {outcome.name}")
        print(f"       {outcome.summary}")
        if not outcome.passed and outcome.detail:
            print(f"       MISMATCH: {outcome.detail}")

    print("-" * 84)
    audit_entries = verifier.engine.audit_logger.entries()
    allow_count = sum(1 for e in audit_entries if e.verdict == Action.ALLOW)
    deny_count = sum(1 for e in audit_entries if e.verdict == Action.DENY)
    print(
        f"Verification  : {'PASSED' if report.passed else 'FAILED'} "
        f"({sum(1 for o in report.outcomes if o.passed)}/{len(report.outcomes)} steps, "
        f"{len(report.nftables_issues)} nftables structural issues)"
    )
    print(
        f"Audit Summary : {len(audit_entries)} events recorded "
        f"(ALLOW={allow_count}, DENY={deny_count})"
    )

    if args.print_nftables:
        # Resolve api.partner.example once more so rendered nftables showcases a live timeout element.
        verifier.proxy.resolve("api.partner.example", "A")
        print("-" * 84)
        print(verifier.engine.render_active_nftables(include_active_leases=True).rstrip())

    if args.print_audit:
        print("-" * 84)
        print(verifier.engine.audit_logger.export_jsonl())

    return 0 if report.passed else 1
