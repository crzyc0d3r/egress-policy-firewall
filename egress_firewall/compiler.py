"""Deterministic policy AST compiler, `nftables` ruleset renderer, and trace verifier.

Compiles validated 5-tier policies (PlatformConfig + SandboxPolicy) into:
1. An immutable `PolicyAST` with collapsed Tier-2 CIDR prefix sets, static dominance /
   shadowing warnings (e.g., Tier-4 rules shadowed by Tier-1 port 853 or Tier-2
   RFC1918/metadata blocks), and a SHA-256 canonical fingerprint.
2. A deterministic `nftables` (`table inet sandbox_egress`) ruleset with separate
   sets and chains for Tiers 1..5, ensuring Tier-4 `drop` rules strictly precede
   `accept` rules and dynamic DNS leases use kernel timeout-backed sets.
3. A simulated outbound DNS + TCP/UDP packet verifier (`EgressSimulationVerifier`)
   plus structural `nftables` invariant checks.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import ipaddress
import json
import math
from typing import Any, Iterable, Mapping, Optional, Sequence, Union

from .dns_lease import DNSLeaseProxy, DNSRCode, IPLease, ManualClock, UpstreamDNSResolver
from .policy import (
    Action,
    EgressPolicyEngine,
    PlatformConfig,
    PolicyValidationError,
    PortRange,
    SandboxPolicy,
    SandboxRule,
    Tier,
    validate_sandbox_policy,
)


@dataclass(frozen=True, slots=True)
class Tier1ASTNode:
    allowed_protocols: tuple[str, ...]
    blocked_ports: tuple[int, ...]
    port_ceiling: int
    reachable_ports: Optional[tuple[PortRange, ...]]

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed_protocols": list(self.allowed_protocols),
            "blocked_ports": list(self.blocked_ports),
            "port_ceiling": self.port_ceiling,
            "reachable_ports": (
                [pr.to_nft() for pr in self.reachable_ports]
                if self.reachable_ports is not None
                else None
            ),
        }


@dataclass(frozen=True, slots=True)
class Tier2ASTNode:
    collapsed_deny_v4: tuple[str, ...]
    collapsed_deny_v6: tuple[str, ...]
    block_doh: bool
    doh_ports: tuple[int, ...]
    doh_ips_v4: tuple[str, ...]
    doh_ips_v6: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "collapsed_deny_v4": list(self.collapsed_deny_v4),
            "collapsed_deny_v6": list(self.collapsed_deny_v6),
            "block_doh": self.block_doh,
            "doh_ports": list(self.doh_ports),
            "doh_ips_v4": list(self.doh_ips_v4),
            "doh_ips_v6": list(self.doh_ips_v6),
        }


@dataclass(frozen=True, slots=True)
class CompiledCIDRRuleNode:
    rule_id: str
    action: Action
    family: str
    cidr: str
    protocols: tuple[str, ...]
    port_ranges: tuple[PortRange, ...]
    shadowed_by: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "action": self.action.value,
            "family": self.family,
            "cidr": self.cidr,
            "protocols": list(self.protocols),
            "port_ranges": [pr.to_nft() for pr in self.port_ranges],
            "shadowed_by": self.shadowed_by,
        }


@dataclass(frozen=True, slots=True)
class CompiledDomainRuleNode:
    rule_id: str
    action: Action
    pattern: str
    is_wildcard: bool
    base_domain: str
    protocols: tuple[str, ...]
    port_ranges: tuple[PortRange, ...]
    shadowed_by: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "action": self.action.value,
            "pattern": self.pattern,
            "is_wildcard": self.is_wildcard,
            "base_domain": self.base_domain,
            "protocols": list(self.protocols),
            "port_ranges": [pr.to_nft() for pr in self.port_ranges],
            "shadowed_by": self.shadowed_by,
        }


@dataclass(frozen=True, slots=True)
class CompiledPortRuleNode:
    rule_id: str
    action: Action
    protocols: tuple[str, ...]
    port_ranges: tuple[PortRange, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "action": self.action.value,
            "protocols": list(self.protocols),
            "port_ranges": [pr.to_nft() for pr in self.port_ranges],
        }


@dataclass(frozen=True, slots=True)
class Tier3ASTNode:
    allow_rules: tuple[CompiledCIDRRuleNode, ...]

    def to_dict(self) -> dict[str, Any]:
        return {"allow_rules": [r.to_dict() for r in self.allow_rules]}


@dataclass(frozen=True, slots=True)
class Tier4ASTNode:
    port_deny_rules: tuple[CompiledPortRuleNode, ...]
    cidr_deny_rules: tuple[CompiledCIDRRuleNode, ...]
    domain_deny_rules: tuple[CompiledDomainRuleNode, ...]
    cidr_allow_rules: tuple[CompiledCIDRRuleNode, ...]
    domain_allow_rules: tuple[CompiledDomainRuleNode, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "port_deny_rules": [r.to_dict() for r in self.port_deny_rules],
            "cidr_deny_rules": [r.to_dict() for r in self.cidr_deny_rules],
            "domain_deny_rules": [r.to_dict() for r in self.domain_deny_rules],
            "cidr_allow_rules": [r.to_dict() for r in self.cidr_allow_rules],
            "domain_allow_rules": [r.to_dict() for r in self.domain_allow_rules],
        }


@dataclass(frozen=True, slots=True)
class Tier5ASTNode:
    default_action: Action

    def to_dict(self) -> dict[str, Any]:
        return {"default_action": self.default_action.value}


@dataclass(frozen=True, slots=True)
class PolicyAST:
    """Immutable compiled 5-tier policy AST with SHA-256 fingerprint."""

    policy_id: str
    version: int
    tier1: Tier1ASTNode
    tier2: Tier2ASTNode
    tier3: Tier3ASTNode
    tier4: Tier4ASTNode
    tier5: Tier5ASTNode
    warnings: tuple[str, ...]
    fingerprint: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "policy_id": self.policy_id,
            "version": self.version,
            "fingerprint": self.fingerprint,
            "tier1": self.tier1.to_dict(),
            "tier2": self.tier2.to_dict(),
            "tier3": self.tier3.to_dict(),
            "tier4": self.tier4.to_dict(),
            "tier5": self.tier5.to_dict(),
            "warnings": list(self.warnings),
        }


@dataclass(frozen=True, slots=True)
class CompilationResult:
    """Output of dry-run or live policy compilation."""

    policy: SandboxPolicy
    ast: PolicyAST
    nftables_ruleset: str


def _detect_rule_shadowing(rule: SandboxRule, platform: PlatformConfig) -> Optional[str]:
    """Detect whether a Tier-4 ALLOW rule is completely or partially shadowed by Tiers 1–2."""
    if rule.action != Action.ALLOW:
        return None

    reasons: list[str] = []
    if rule.port_ranges:
        all_blocked = True
        any_blocked = False
        for pr in rule.port_ranges:
            if pr.contains(853) or any(pr.contains(bp) for bp in platform.blocked_ports):
                any_blocked = True
            if pr.end > platform.port_ceiling:
                any_blocked = True
            # Check if every port in range is blocked by Tier 1
            for p in (pr.start, pr.end):
                if p not in platform.blocked_ports and p <= platform.port_ceiling:
                    all_blocked = False
        if all_blocked and any_blocked:
            reasons.append("Tier-1 port cap / DoT block")
        elif any_blocked:
            reasons.append("partially shadowed by Tier-1 port cap / DoT block")

    if rule.network is not None:
        for t2 in platform.tier2_deny_rules:
            if rule.network.version == t2.network.version:
                if rule.network.subnet_of(t2.network):
                    reasons.append(f"Tier-2 {t2.rule_id} ({t2.network})")
                    break
                if rule.network.overlaps(t2.network):
                    reasons.append(f"partially overlaps Tier-2 {t2.rule_id} ({t2.network})")
                    break
        if platform.block_doh:
            for doh_ip in platform.doh_resolver_ips:
                if doh_ip.version == rule.network.version and doh_ip in rule.network:
                    if not rule.port_ranges or any(
                        any(pr.contains(dp) for dp in platform.doh_ports) for pr in rule.port_ranges
                    ):
                        reasons.append(f"Tier-2 DoH resolver block ({doh_ip}:443)")
                        break

    return "; ".join(reasons) if reasons else None


def compile_policy_ast(platform: PlatformConfig, sandbox_policy: SandboxPolicy) -> PolicyAST:
    """Compile PlatformConfig + SandboxPolicy into a deterministic PolicyAST."""
    tier1 = Tier1ASTNode(
        allowed_protocols=tuple(sorted(platform.allowed_protocols)),
        blocked_ports=tuple(sorted(platform.blocked_ports)),
        port_ceiling=platform.port_ceiling,
        reachable_ports=platform.reachable_ports,
    )

    v4_nets = [
        r.network for r in platform.tier2_deny_rules if isinstance(r.network, ipaddress.IPv4Network)
    ]
    v6_nets = [
        r.network for r in platform.tier2_deny_rules if isinstance(r.network, ipaddress.IPv6Network)
    ]
    collapsed_v4 = tuple(str(net) for net in ipaddress.collapse_addresses(v4_nets))
    collapsed_v6 = tuple(str(net) for net in ipaddress.collapse_addresses(v6_nets))

    doh_v4 = sorted(
        (ip for ip in platform.doh_resolver_ips if isinstance(ip, ipaddress.IPv4Address)),
        key=int,
    )
    doh_v6 = sorted(
        (ip for ip in platform.doh_resolver_ips if isinstance(ip, ipaddress.IPv6Address)),
        key=int,
    )

    tier2 = Tier2ASTNode(
        collapsed_deny_v4=collapsed_v4,
        collapsed_deny_v6=collapsed_v6,
        block_doh=platform.block_doh,
        doh_ports=tuple(sorted(platform.doh_ports)),
        doh_ips_v4=tuple(str(ip) for ip in doh_v4),
        doh_ips_v6=tuple(str(ip) for ip in doh_v6),
    )

    tier3_nodes = tuple(
        CompiledCIDRRuleNode(
            rule_id=r.rule_id,
            action=Action.ALLOW,
            family="ip" if r.network.version == 4 else "ip6",
            cidr=str(r.network),
            protocols=tuple(sorted(r.protocols)),
            port_ranges=r.port_ranges,
            shadowed_by=None,
        )
        for r in platform.allow_rules
    )
    tier3 = Tier3ASTNode(allow_rules=tier3_nodes)

    warnings: list[str] = []

    def build_cidr_node(rule: SandboxRule) -> CompiledCIDRRuleNode:
        assert rule.network is not None
        shadow = _detect_rule_shadowing(rule, platform)
        if shadow is not None:
            warnings.append(f"Rule {rule.rule_id!r} ({rule.network}) shadowed by {shadow}")
        return CompiledCIDRRuleNode(
            rule_id=rule.rule_id,
            action=rule.action,
            family="ip" if rule.network.version == 4 else "ip6",
            cidr=str(rule.network),
            protocols=tuple(sorted(rule.protocols)),
            port_ranges=rule.port_ranges,
            shadowed_by=shadow,
        )

    def build_domain_node(rule: SandboxRule) -> CompiledDomainRuleNode:
        assert rule.domain_pattern is not None
        shadow = _detect_rule_shadowing(rule, platform)
        if shadow is not None:
            warnings.append(f"Rule {rule.rule_id!r} ({rule.domain_pattern.raw}) shadowed by {shadow}")
        return CompiledDomainRuleNode(
            rule_id=rule.rule_id,
            action=rule.action,
            pattern=rule.domain_pattern.raw,
            is_wildcard=rule.domain_pattern.is_wildcard,
            base_domain=rule.domain_pattern.base_domain,
            protocols=tuple(sorted(rule.protocols)),
            port_ranges=rule.port_ranges,
            shadowed_by=shadow,
        )

    port_denies = tuple(
        CompiledPortRuleNode(
            rule_id=r.rule_id,
            action=r.action,
            protocols=tuple(sorted(r.protocols)),
            port_ranges=r.port_ranges,
        )
        for r in sandbox_policy.port_deny_rules
    )
    cidr_denies = tuple(build_cidr_node(r) for r in sandbox_policy.cidr_deny_rules)
    domain_denies = tuple(build_domain_node(r) for r in sandbox_policy.domain_deny_rules)
    cidr_allows = tuple(build_cidr_node(r) for r in sandbox_policy.cidr_allow_rules)
    domain_allows = tuple(build_domain_node(r) for r in sandbox_policy.domain_allow_rules)

    tier4 = Tier4ASTNode(
        port_deny_rules=port_denies,
        cidr_deny_rules=cidr_denies,
        domain_deny_rules=domain_denies,
        cidr_allow_rules=cidr_allows,
        domain_allow_rules=domain_allows,
    )
    tier5 = Tier5ASTNode(default_action=sandbox_policy.default_action)

    canonical_payload = {
        "policy_id": sandbox_policy.policy_id,
        "version": sandbox_policy.version,
        "tier1": tier1.to_dict(),
        "tier2": tier2.to_dict(),
        "tier3": tier3.to_dict(),
        "tier4": tier4.to_dict(),
        "tier5": tier5.to_dict(),
    }
    digest = hashlib.sha256(
        json.dumps(canonical_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    return PolicyAST(
        policy_id=sandbox_policy.policy_id,
        version=sandbox_policy.version,
        tier1=tier1,
        tier2=tier2,
        tier3=tier3,
        tier4=tier4,
        tier5=tier5,
        warnings=tuple(warnings),
        fingerprint=digest,
    )


def _format_port_expr(port_ranges: Sequence[PortRange]) -> str:
    if len(port_ranges) == 1:
        return port_ranges[0].to_nft()
    joined = ", ".join(pr.to_nft() for pr in port_ranges)
    return f"{{ {joined} }}"


def _emit_cidr_rule_lines(node: CompiledCIDRRuleNode, verdict_kw: str) -> list[str]:
    """Render deterministic nftables statements for a single CIDR rule node."""
    lines: list[str] = []
    addr_match = f"{node.family} daddr {node.cidr}"
    port_part = _format_port_expr(node.port_ranges) if node.port_ranges else ""

    if len(node.protocols) == 2 and not port_part:
        lines.append(
            f'        {addr_match} meta l4proto {{ tcp, udp }} counter {verdict_kw} comment "{node.rule_id}"'
        )
    elif len(node.protocols) == 2 and port_part:
        lines.append(
            f'        {addr_match} meta l4proto {{ tcp, udp }} th dport {port_part} counter {verdict_kw} comment "{node.rule_id}"'
        )
    else:
        for proto in node.protocols:
            if port_part:
                lines.append(
                    f'        {addr_match} {proto} dport {port_part} counter {verdict_kw} comment "{node.rule_id}"'
                )
            else:
                lines.append(
                    f'        {addr_match} meta l4proto {proto} counter {verdict_kw} comment "{node.rule_id}"'
                )
    return lines


def _expand_lease_elements(
    leases: Iterable[IPLease],
    *,
    ip_version: int,
    reference_now: Optional[float] = None,
) -> tuple[list[str], list[str]]:
    """Split active leases into port-scoped `(ip . proto . port_or_range)` vs any-port `(ip . proto)` elements."""
    port_scoped: list[str] = []
    any_port_scoped: list[str] = []
    seen_port: set[str] = set()
    seen_any: set[str] = set()

    sorted_leases = sorted(
        (l for l in leases if l.ip.version == ip_version),
        key=lambda item: (int(item.ip), item.domain),
    )

    for lease in sorted_leases:
        now_val = lease.granted_at if reference_now is None else reference_now
        rem = max(1, int(math.ceil(max(1.0, lease.expires_at - now_val))))
        scopes = (
            lease.transport_scopes
            if lease.transport_scopes
            else ((lease.protocols, lease.port_ranges),)
        )

        for scope_protos, scope_ports in scopes:
            for proto in sorted(scope_protos):
                if not scope_ports:
                    key = f"{lease.ip} . {proto}"
                    if key not in seen_any:
                        seen_any.add(key)
                        any_port_scoped.append(f"{key} timeout {rem}s")
                else:
                    for pr in scope_ports:
                        key = f"{lease.ip} . {proto} . {pr.to_nft()}"
                        if key not in seen_port:
                            seen_port.add(key)
                            port_scoped.append(f"{key} timeout {rem}s")

    return port_scoped, any_port_scoped


def render_nftables_ruleset(
    ast: PolicyAST,
    *,
    active_leases: Iterable[IPLease] = (),
    reference_now: Optional[float] = None,
) -> str:
    """Render a deterministic `nftables` inet table enforcing all 5 egress tiers."""
    leases_tuple = tuple(active_leases)
    v4_port_elems, v4_wide_elems = _expand_lease_elements(
        leases_tuple, ip_version=4, reference_now=reference_now
    )
    v6_port_elems, v6_wide_elems = _expand_lease_elements(
        leases_tuple, ip_version=6, reference_now=reference_now
    )

    lines: list[str] = [
        "#!/usr/sbin/nft -f",
        f"# Policy ID: {ast.policy_id} (version {ast.version})",
        f"# SHA-256 Fingerprint: {ast.fingerprint}",
        "",
        "table inet sandbox_egress {",
    ]

    # Tier-2 collapsed CIDR deny sets
    lines.extend(
        [
            "    set tier2_deny_v4 {",
            "        type ipv4_addr",
            "        flags interval",
            f"        elements = {{ {', '.join(ast.tier2.collapsed_deny_v4)} }}",
            "    }",
            "",
            "    set tier2_deny_v6 {",
            "        type ipv6_addr",
            "        flags interval",
            f"        elements = {{ {', '.join(ast.tier2.collapsed_deny_v6)} }}",
            "    }",
            "",
        ]
    )

    # Tier-2 DoH resolver IP sets
    if ast.tier2.block_doh and ast.tier2.doh_ips_v4:
        lines.extend(
            [
                "    set tier2_doh_v4 {",
                "        type ipv4_addr",
                f"        elements = {{ {', '.join(ast.tier2.doh_ips_v4)} }}",
                "    }",
                "",
            ]
        )
    if ast.tier2.block_doh and ast.tier2.doh_ips_v6:
        lines.extend(
            [
                "    set tier2_doh_v6 {",
                "        type ipv6_addr",
                f"        elements = {{ {', '.join(ast.tier2.doh_ips_v6)} }}",
                "    }",
                "",
            ]
        )

    # Dynamic DNS-coupled bounded-lease sets (populated atomically by DNSLeaseProxy)
    lines.extend(
        [
            "    set dns_lease_v4 {",
            "        type ipv4_addr . inet_proto . inet_service",
            "        flags dynamic, interval, timeout",
        ]
    )
    if v4_port_elems:
        lines.append(f"        elements = {{ {', '.join(v4_port_elems)} }}")
    lines.extend(["    }", ""])

    lines.extend(
        [
            "    set dns_lease_v6 {",
            "        type ipv6_addr . inet_proto . inet_service",
            "        flags dynamic, interval, timeout",
        ]
    )
    if v6_port_elems:
        lines.append(f"        elements = {{ {', '.join(v6_port_elems)} }}")
    lines.extend(["    }", ""])

    lines.extend(
        [
            "    set dns_lease_wide_v4 {",
            "        type ipv4_addr . inet_proto",
            "        flags dynamic, timeout",
        ]
    )
    if v4_wide_elems:
        lines.append(f"        elements = {{ {', '.join(v4_wide_elems)} }}")
    lines.extend(["    }", ""])

    lines.extend(
        [
            "    set dns_lease_wide_v6 {",
            "        type ipv6_addr . inet_proto",
            "        flags dynamic, timeout",
        ]
    )
    if v6_wide_elems:
        lines.append(f"        elements = {{ {', '.join(v6_wide_elems)} }}")
    lines.extend(["    }", ""])

    # Chain 1: Tier 1 Port Cap & Anti-Bypass
    allowed_protos_expr = (
        ast.tier1.allowed_protocols[0]
        if len(ast.tier1.allowed_protocols) == 1
        else f"{{ {', '.join(ast.tier1.allowed_protocols)} }}"
    )
    blocked_ports_expr = (
        str(ast.tier1.blocked_ports[0])
        if len(ast.tier1.blocked_ports) == 1
        else f"{{ {', '.join(str(p) for p in ast.tier1.blocked_ports)} }}"
    )
    lines.extend(
        [
            "    chain tier1_port_cap {",
            f'        meta l4proto != {allowed_protos_expr} counter drop comment "tier1-deny-protocol"',
            f'        th dport {blocked_ports_expr} counter drop comment "tier1-deny-dot-853"',
            f'        th dport > {ast.tier1.port_ceiling} counter drop comment "tier1-deny-port-ceiling"',
        ]
    )
    if ast.tier1.reachable_ports is not None:
        if not ast.tier1.reachable_ports:
            lines.append('        counter drop comment "tier1-deny-unreachable-port"')
        else:
            reach_expr = _format_port_expr(ast.tier1.reachable_ports)
            lines.append(
                f'        th dport != {reach_expr} counter drop comment "tier1-deny-unreachable-port"'
            )
    lines.extend(["    }", ""])

    # Chain 2: Tier 2 Platform Deny Floor
    lines.extend(
        [
            "    chain tier2_platform_deny {",
            '        ip daddr @tier2_deny_v4 counter drop comment "tier2-deny-platform-v4"',
            '        ip6 daddr @tier2_deny_v6 counter drop comment "tier2-deny-platform-v6"',
        ]
    )
    if ast.tier2.block_doh and ast.tier2.doh_ports:
        doh_port_expr = (
            str(ast.tier2.doh_ports[0])
            if len(ast.tier2.doh_ports) == 1
            else f"{{ {', '.join(str(p) for p in ast.tier2.doh_ports)} }}"
        )
        if ast.tier2.doh_ips_v4:
            lines.append(
                f'        ip daddr @tier2_doh_v4 th dport {doh_port_expr} counter drop comment "tier2-deny-doh-v4"'
            )
        if ast.tier2.doh_ips_v6:
            lines.append(
                f'        ip6 daddr @tier2_doh_v6 th dport {doh_port_expr} counter drop comment "tier2-deny-doh-v6"'
            )
    lines.extend(["    }", ""])

    # Chain 3: Tier 3 Platform Allow Floor
    lines.append("    chain tier3_platform_allow {")
    for allow_node in ast.tier3.allow_rules:
        lines.extend(_emit_cidr_rule_lines(allow_node, "accept"))
    lines.extend(["    }", ""])

    # Chain 4: Tier 4 Per-Sandbox Policy (DENY strictly before ALLOW + DNS leases)
    lines.append("    chain tier4_sandbox_policy {")
    for port_deny in ast.tier4.port_deny_rules:
        p_expr = _format_port_expr(port_deny.port_ranges)
        if len(port_deny.protocols) == 2:
            lines.append(
                f'        meta l4proto {{ tcp, udp }} th dport {p_expr} counter drop comment "{port_deny.rule_id}"'
            )
        else:
            proto = port_deny.protocols[0]
            lines.append(
                f'        {proto} dport {p_expr} counter drop comment "{port_deny.rule_id}"'
            )
    for cidr_deny in ast.tier4.cidr_deny_rules:
        lines.extend(_emit_cidr_rule_lines(cidr_deny, "drop"))
    for domain_deny in ast.tier4.domain_deny_rules:
        lines.append(
            f"        # domain-deny enforced at DNS proxy & lease revoker: {domain_deny.rule_id} ({domain_deny.pattern})"
        )

    for cidr_allow in ast.tier4.cidr_allow_rules:
        lines.extend(_emit_cidr_rule_lines(cidr_allow, "accept"))
    for domain_allow in ast.tier4.domain_allow_rules:
        lines.append(
            f"        # domain-allow unlocks bounded @dns_lease_* entries: {domain_allow.rule_id} ({domain_allow.pattern})"
        )

    lines.extend(
        [
            '        ip daddr . meta l4proto . th dport @dns_lease_v4 counter accept comment "tier4-allow-dns-lease-v4"',
            '        ip6 daddr . meta l4proto . th dport @dns_lease_v6 counter accept comment "tier4-allow-dns-lease-v6"',
            '        ip daddr . meta l4proto @dns_lease_wide_v4 counter accept comment "tier4-allow-dns-lease-wide-v4"',
            '        ip6 daddr . meta l4proto @dns_lease_wide_v6 counter accept comment "tier4-allow-dns-lease-wide-v6"',
            "    }",
            "",
        ]
    )

    # Root Output Chain: strict Tier 1 -> 2 -> 3 -> 4 -> 5 pipeline
    default_kw = "accept" if ast.tier5.default_action == Action.ALLOW else "drop"
    lines.extend(
        [
            "    chain output {",
            "        type filter hook output priority 0; policy drop;",
            "        jump tier1_port_cap",
            "        jump tier2_platform_deny",
            "        ct state established,related accept",
            "        jump tier3_platform_allow",
            "        jump tier4_sandbox_policy",
            f'        counter {default_kw} comment "tier5-default-{default_kw}"',
            "    }",
            "}",
        ]
    )

    return "\n".join(lines) + "\n"


def compile_policy(
    candidate: Union[str, Mapping[str, Any], SandboxPolicy],
    *,
    platform_config: Optional[PlatformConfig] = None,
    active_leases: Iterable[IPLease] = (),
) -> CompilationResult:
    """Validate and compile a sandbox policy overlay into AST + deterministic nftables text."""
    platform = platform_config if platform_config is not None else PlatformConfig()
    validated = validate_sandbox_policy(candidate)
    ast = compile_policy_ast(platform, validated)
    nft = render_nftables_ruleset(ast, active_leases=active_leases)
    return CompilationResult(policy=validated, ast=ast, nftables_ruleset=nft)


def verify_nftables_structure(nftables_text: str, ast: Optional[PolicyAST] = None) -> list[str]:
    """Verify structural and fail-closed ordering invariants of a compiled nftables ruleset.

    Returns a list of violation descriptions (empty list when valid).
    """
    issues: list[str] = []

    if "table inet sandbox_egress {" not in nftables_text:
        issues.append("Missing 'table inet sandbox_egress' declaration")

    required_sets = ("tier2_deny_v4", "tier2_deny_v6", "dns_lease_v4", "dns_lease_v6")
    for set_name in required_sets:
        if f"set {set_name} {{" not in nftables_text:
            issues.append(f"Missing required nftables set {set_name!r}")

    required_chains = (
        "tier1_port_cap",
        "tier2_platform_deny",
        "tier3_platform_allow",
        "tier4_sandbox_policy",
        "output",
    )
    for chain_name in required_chains:
        if f"chain {chain_name} {{" not in nftables_text:
            issues.append(f"Missing required nftables chain {chain_name!r}")

    if "853" not in nftables_text or 'comment "tier1-deny-dot-853"' not in nftables_text:
        issues.append("Tier-1 chain does not enforce unconditional port 853 (DoT) drop")

    # Verify strict jump sequence inside chain output
    output_idx = nftables_text.find("chain output {")
    if output_idx != -1:
        output_body = nftables_text[output_idx:]
        if "policy drop;" not in output_body:
            issues.append("Root output chain must declare fail-closed base 'policy drop;'")
        jumps = [
            "jump tier1_port_cap",
            "jump tier2_platform_deny",
            "jump tier3_platform_allow",
            "jump tier4_sandbox_policy",
        ]
        positions = [output_body.find(j) for j in jumps]
        if any(pos == -1 for pos in positions):
            issues.append("Root output chain is missing one or more tier jump statements")
        elif positions != sorted(positions):
            issues.append("Root output chain tier jumps are out of strict Tier 1..4 precedence order")

    # Verify deny-before-allow ordering inside chain tier4_sandbox_policy
    t4_start = nftables_text.find("chain tier4_sandbox_policy {")
    if t4_start != -1:
        t4_end = nftables_text.find("\n    }", t4_start)
        t4_body = nftables_text[t4_start:t4_end] if t4_end != -1 else nftables_text[t4_start:]
        last_drop_line = -1
        first_accept_line = -1
        for idx, raw_line in enumerate(t4_body.splitlines()):
            stripped = raw_line.strip()
            if stripped.startswith("#"):
                continue
            if " counter drop " in f" {stripped} ":
                last_drop_line = idx
            if " counter accept " in f" {stripped} " and first_accept_line == -1:
                first_accept_line = idx
        if last_drop_line != -1 and first_accept_line != -1 and last_drop_line > first_accept_line:
            issues.append("Tier-4 chain places a 'drop' rule after an 'accept' rule (violates deny-before-allow)")

    if ast is not None:
        expected_comment = (
            'comment "tier5-default-accept"'
            if ast.tier5.default_action == Action.ALLOW
            else 'comment "tier5-default-drop"'
        )
        if expected_comment not in nftables_text:
            issues.append(f"Missing expected Tier-5 default verdict {expected_comment}")

    return issues


@dataclass(frozen=True, slots=True)
class SimulationStep:
    """Single step in a simulated DNS + outbound TCP/UDP verification trace.

    Supported `kind` values:
    - "dns": resolve `domain` (`qtype` default "A"), assert `expected_rcode` / `expected_tier`
    - "packet": evaluate `(dst_ip, dst_port, protocol)`, assert `expected_action` / `expected_tier`
    - "advance_clock": advance logical clock by `seconds`
    - "refresh_lease": extend active lease for `dst_ip` (`extend_seconds`), assert `expected_refreshed`
    - "hot_reload": apply `policy_overlay`, assert `expect_error` (bool)
    """

    name: str
    kind: str
    domain: Optional[str] = None
    qtype: str = "A"
    dst_ip: Optional[str] = None
    dst_port: int = 443
    protocol: str = "tcp"
    seconds: float = 0.0
    policy_overlay: Union[str, Mapping[str, Any], None] = None
    expected_action: Optional[Action] = None
    expected_rcode: Optional[DNSRCode] = None
    expected_tier: Optional[Tier] = None
    expected_refreshed: Optional[bool] = None
    expect_error: bool = False


@dataclass(frozen=True, slots=True)
class StepOutcome:
    name: str
    kind: str
    passed: bool
    summary: str
    detail: str = ""


@dataclass(frozen=True, slots=True)
class VerificationReport:
    outcomes: tuple[StepOutcome, ...]
    nftables_issues: tuple[str, ...]

    @property
    def passed(self) -> bool:
        return all(o.passed for o in self.outcomes) and not self.nftables_issues


class EgressSimulationVerifier:
    """Deterministic outbound DNS + TCP/UDP packet trace simulator and invariant verifier."""

    def __init__(
        self,
        engine: Optional[EgressPolicyEngine] = None,
        proxy: Optional[DNSLeaseProxy] = None,
        clock: Optional[ManualClock] = None,
    ) -> None:
        self.clock = clock if clock is not None else ManualClock(0.0)
        self.engine = (
            engine
            if engine is not None
            else EgressPolicyEngine(clock=self.clock)
        )
        self.proxy = (
            proxy
            if proxy is not None
            else DNSLeaseProxy(self.engine, UpstreamDNSResolver())
        )

    def run_steps(self, steps: Sequence[SimulationStep]) -> VerificationReport:
        outcomes: list[StepOutcome] = []
        for step in steps:
            outcomes.append(self._execute_step(step))
        nft_text = self.engine.render_active_nftables(include_active_leases=True)
        nft_issues = tuple(verify_nftables_structure(nft_text, self.engine.active_ast))
        return VerificationReport(outcomes=tuple(outcomes), nftables_issues=nft_issues)

    def _execute_step(self, step: SimulationStep) -> StepOutcome:
        if step.kind == "advance_clock":
            new_now = self.clock.advance(step.seconds)
            return StepOutcome(
                name=step.name,
                kind=step.kind,
                passed=True,
                summary=f"Clock advanced +{step.seconds:.1f}s -> t={new_now:.1f}s",
            )

        if step.kind == "dns":
            resp = self.proxy.resolve(step.domain, step.qtype)
            ok = True
            mismatches: list[str] = []
            if step.expected_rcode is not None and resp.rcode != step.expected_rcode:
                ok = False
                mismatches.append(f"expected rcode={step.expected_rcode.value}, got {resp.rcode.value}")
            if step.expected_tier is not None and resp.tier != step.expected_tier:
                ok = False
                mismatches.append(f"expected tier={step.expected_tier.label}, got {resp.tier.label}")
            ips_fmt = f" -> {list(resp.ips)}" if resp.ips else ""
            return StepOutcome(
                name=step.name,
                kind=step.kind,
                passed=ok,
                summary=f"DNS {step.qtype} {step.domain}: {resp.rcode.value} ({resp.tier.label}, {resp.rule_id}){ips_fmt}",
                detail="; ".join(mismatches) if mismatches else resp.reason,
            )

        if step.kind == "packet":
            verdict = self.engine.evaluate_packet(step.dst_ip, step.dst_port, step.protocol)
            ok = True
            mismatches = []
            if step.expected_action is not None and verdict.action != step.expected_action:
                ok = False
                mismatches.append(f"expected action={step.expected_action.value}, got {verdict.action.value}")
            if step.expected_tier is not None and verdict.tier != step.expected_tier:
                ok = False
                mismatches.append(f"expected tier={step.expected_tier.label}, got {verdict.tier.label}")
            return StepOutcome(
                name=step.name,
                kind=step.kind,
                passed=ok,
                summary=(
                    f"{step.protocol.upper()} {step.dst_ip}:{step.dst_port} -> "
                    f"{verdict.action.value} ({verdict.tier.label}, {verdict.rule_id}, lease={verdict.lease_status})"
                ),
                detail="; ".join(mismatches) if mismatches else verdict.reason,
            )

        if step.kind == "refresh_lease":
            assert step.dst_ip is not None
            ext = step.seconds if step.seconds > 0 else None
            refreshed = self.engine.grant_table.refresh_lease(step.dst_ip, extend_seconds=ext)
            got_refreshed = refreshed is not None
            ok = step.expected_refreshed is None or got_refreshed == step.expected_refreshed
            summary = (
                f"Lease refresh {step.dst_ip}: extended to t={refreshed.expires_at:.1f}s (max={refreshed.max_expires_at:.1f}s)"
                if refreshed is not None
                else f"Lease refresh {step.dst_ip}: rejected (no active lease)"
            )
            return StepOutcome(
                name=step.name,
                kind=step.kind,
                passed=ok,
                summary=summary,
            )

        if step.kind == "hot_reload":
            assert step.policy_overlay is not None
            prev_fingerprint = self.engine.active_ast.fingerprint
            try:
                compiled = self.engine.hot_reload(step.policy_overlay)
            except PolicyValidationError as exc:
                preserved = self.engine.active_ast.fingerprint == prev_fingerprint
                ok = step.expect_error and preserved
                return StepOutcome(
                    name=step.name,
                    kind=step.kind,
                    passed=ok,
                    summary=f"Hot-reload rejected atomically (active snapshot preserved={preserved})",
                    detail=str(exc),
                )
            ok = not step.expect_error
            return StepOutcome(
                name=step.name,
                kind=step.kind,
                passed=ok,
                summary=(
                    f"Hot-reload activated {compiled.policy.policy_id} v{compiled.policy.version} "
                    f"({compiled.ast.fingerprint[:12]})"
                ),
            )

        raise ValueError(f"Unsupported SimulationStep kind {step.kind!r}")
