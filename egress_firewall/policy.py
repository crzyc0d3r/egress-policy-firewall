"""Five-tier fail-closed sandbox egress policy model, evaluator, and hot-reload manager.

Precedence tiers (evaluated strictly top-to-bottom):
1. Tier 1 (Port Cap & Anti-Bypass): Unconditionally blocks port 853 (DNS-over-TLS),
   disallowed L4 protocols, and destination ports outside the platform port ceiling.
2. Tier 2 (Platform Deny Floor): Non-overridable blocks for RFC1918 private networks,
   loopback, link-local, cloud instance metadata (169.254.169.254, fd00:ec2::254),
   reserved/multicast ranges, IPv6 tunneling encodings of private IPv4s, and public
   DNS-over-HTTPS (DoH) resolver IPs on port 443 when DoH-blocking is enabled.
3. Tier 3 (Platform Allow Floor): Cluster-essential service endpoints (e.g., policy
   DNS proxy, telemetry gateway) that remain reachable regardless of sandbox rules.
4. Tier 4 (Per-Sandbox networkPolicy): Explicit CIDR, port, and domain rules where
   `deny` strictly beats `allow` at equal tier, combined with bounded-lease DNS-to-IP
   grants from the policy DNS proxy.
5. Tier 5 (Sandbox defaultAction): Fail-closed `DENY` by default, including malformed
   inputs or internal evaluator errors.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum, IntEnum
import ipaddress
import json
import re
import threading
import time
from typing import Any, Callable, Iterable, Mapping, Optional, TYPE_CHECKING, Union

if TYPE_CHECKING:
    from .compiler import CompilationResult, PolicyAST
    from .dns_lease import IPGrantTable

IPAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]
IPNetwork = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]

MANDATORY_BLOCKED_PORTS: frozenset[int] = frozenset({853})
SUPPORTED_PROTOCOLS: frozenset[str] = frozenset({"tcp", "udp"})
DEFAULT_PORT_CEILING: int = 49151

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_RULE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")


class Action(str, Enum):
    """Firewall policy action / verdict."""

    ALLOW = "ALLOW"
    DENY = "DENY"

    @classmethod
    def from_str(cls, raw: Any) -> "Action":
        if isinstance(raw, cls):
            return raw
        if not isinstance(raw, str):
            raise ValueError(f"Action must be a string ('allow' or 'deny'), got {type(raw).__name__}")
        normalized = raw.strip().upper()
        if normalized == "ALLOW":
            return cls.ALLOW
        if normalized == "DENY":
            return cls.DENY
        raise ValueError(f"Invalid action {raw!r}; expected 'allow' or 'deny'")


class Tier(IntEnum):
    """Strict 5-tier evaluation precedence levels."""

    TIER_1_PORT_CAP = 1
    TIER_2_PLATFORM_DENY = 2
    TIER_3_PLATFORM_ALLOW = 3
    TIER_4_SANDBOX_POLICY = 4
    TIER_5_DEFAULT = 5

    @property
    def label(self) -> str:
        return self.name


class PolicyValidationError(ValueError):
    """Raised when a candidate sandbox policy overlay fails schema or semantic validation."""

    def __init__(self, message: str, errors: Optional[Iterable[str]] = None) -> None:
        self.errors: tuple[str, ...] = tuple(errors) if errors is not None else (message,)
        detail = "; ".join(self.errors) if self.errors else message
        super().__init__(f"{message}: {detail}" if self.errors and detail != message else message)


def is_valid_port_int(value: Any) -> bool:
    """Return True iff value is an integer port in 1..65535 (excluding booleans)."""
    return isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= 65535


def parse_ip_strict(raw: Union[str, IPAddress]) -> IPAddress:
    """Parse an IPv4 or IPv6 address strictly, rejecting integer encodings."""
    if isinstance(raw, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        return raw
    if not isinstance(raw, str):
        raise ValueError(f"IP address must be a string, got {type(raw).__name__}")
    text = raw.strip()
    if not text:
        raise ValueError("IP address must not be empty")
    return ipaddress.ip_address(text)


def parse_cidr_strict(raw: Union[str, IPNetwork]) -> IPNetwork:
    """Parse an IPv4 or IPv6 CIDR prefix strictly (no host bits set, no integer inputs)."""
    if isinstance(raw, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
        return raw
    if not isinstance(raw, str):
        raise ValueError(f"CIDR must be a string, got {type(raw).__name__}")
    text = raw.strip()
    if not text:
        raise ValueError("CIDR must not be empty")
    return ipaddress.ip_network(text, strict=True)


def extract_embedded_ipv4s(ip_obj: IPAddress) -> tuple[ipaddress.IPv4Address, ...]:
    """Extract IPv4 addresses embedded inside IPv6 transition/mapping mechanisms."""
    if not isinstance(ip_obj, ipaddress.IPv6Address):
        return ()
    extracted: list[ipaddress.IPv4Address] = []
    if ip_obj.ipv4_mapped is not None:
        extracted.append(ip_obj.ipv4_mapped)
    if ip_obj.sixtofour is not None:
        extracted.append(ip_obj.sixtofour)
    if ip_obj.teredo is not None:
        server_ip, client_ip = ip_obj.teredo
        extracted.append(server_ip)
        extracted.append(client_ip)
    return tuple(extracted)


def normalize_hostname(raw: str) -> str:
    """Normalize and validate a DNS hostname, rejecting IP literals and malformed labels."""
    if not isinstance(raw, str):
        raise ValueError(f"Domain must be a string, got {type(raw).__name__}")
    candidate = raw.strip()
    if not candidate or candidate != raw.strip():
        raise ValueError("Domain must not be empty")
    if any(ch.isspace() for ch in candidate):
        raise ValueError(f"Domain {raw!r} contains whitespace")
    if "://" in candidate or "/" in candidate or ":" in candidate:
        raise ValueError(f"Domain {raw!r} must be a bare hostname without scheme, path, or port")
    if candidate.endswith("."):
        candidate = candidate[:-1]
    candidate = candidate.lower()
    if not candidate or len(candidate) > 253:
        raise ValueError(f"Domain {raw!r} exceeds DNS length limits or is empty")

    # Reject raw IPv4/IPv6 literals masquerading as hostnames.
    try:
        ipaddress.ip_address(candidate.strip("[]"))
    except ValueError:
        pass
    else:
        raise ValueError(f"Domain {raw!r} is an IP address literal; use a CIDR rule instead")

    labels = candidate.split(".")
    if any(not lbl for lbl in labels):
        raise ValueError(f"Domain {raw!r} contains an empty label")
    for lbl in labels:
        if len(lbl) > 63 or not _LABEL_RE.match(lbl):
            raise ValueError(f"Domain {raw!r} has invalid DNS label {lbl!r}")
    if labels[-1].isdigit():
        raise ValueError(f"Domain {raw!r} has an all-numeric top-level label")
    return candidate


@dataclass(frozen=True, slots=True, order=True)
class PortRange:
    """Inclusive L4 destination port interval [start, end] within 1..65535."""

    start: int
    end: int

    def __post_init__(self) -> None:
        if not is_valid_port_int(self.start) or not is_valid_port_int(self.end):
            raise ValueError(f"Port range bounds must be integers in 1..65535, got {self.start}..{self.end}")
        if self.start > self.end:
            raise ValueError(f"Port range start ({self.start}) must be <= end ({self.end})")

    def contains(self, port: int) -> bool:
        return self.start <= port <= self.end

    def to_nft(self) -> str:
        return str(self.start) if self.start == self.end else f"{self.start}-{self.end}"

    def __str__(self) -> str:
        return self.to_nft()


def parse_port_spec(spec: Any) -> PortRange:
    """Parse a single port integer, 'start-end' string, [start, end] pair, or PortRange."""
    if isinstance(spec, PortRange):
        return spec
    if is_valid_port_int(spec):
        return PortRange(spec, spec)
    if isinstance(spec, bool) or isinstance(spec, int):
        raise ValueError(f"Port {spec!r} out of valid range 1..65535")
    if isinstance(spec, str):
        text = spec.strip()
        if not text:
            raise ValueError("Port specification string must not be empty")
        if "-" in text:
            parts = text.split("-")
            if len(parts) != 2 or not parts[0].strip().isdigit() or not parts[1].strip().isdigit():
                raise ValueError(f"Invalid port range string {spec!r}")
            return PortRange(int(parts[0].strip()), int(parts[1].strip()))
        if text.isdigit():
            return PortRange(int(text), int(text))
        raise ValueError(f"Invalid port specification {spec!r}")
    if isinstance(spec, (list, tuple)) and len(spec) == 2:
        start, end = spec
        if not is_valid_port_int(start) or not is_valid_port_int(end):
            raise ValueError(f"Invalid port range bounds {spec!r}; expected integers in 1..65535")
        return PortRange(start, end)
    if isinstance(spec, Mapping):
        unknown = set(spec.keys()) - {"start", "end"}
        if unknown or "start" not in spec or "end" not in spec:
            raise ValueError(f"Invalid port range mapping {spec!r}; expected 'start' and 'end'")
        return PortRange(spec["start"], spec["end"])
    raise ValueError(f"Unsupported port specification {spec!r}")


def normalize_port_ranges(specs: Iterable[Any]) -> tuple[PortRange, ...]:
    """Parse, sort, and coalesce overlapping or adjacent PortRange intervals."""
    parsed = sorted(parse_port_spec(item) for item in specs)
    if not parsed:
        return ()
    merged: list[PortRange] = [parsed[0]]
    for current in parsed[1:]:
        prev = merged[-1]
        if current.start <= prev.end + 1:
            merged[-1] = PortRange(prev.start, max(prev.end, current.end))
        else:
            merged.append(current)
    return tuple(merged)


@dataclass(frozen=True, slots=True)
class DomainPattern:
    """Exact domain or `*.example.com` subdomain match pattern."""

    raw: str
    is_wildcard: bool
    base_domain: str

    @classmethod
    def parse(cls, raw: str) -> "DomainPattern":
        if not isinstance(raw, str):
            raise ValueError(f"Domain pattern must be a string, got {type(raw).__name__}")
        candidate = raw.strip()
        if not candidate:
            raise ValueError("Domain pattern must not be empty")
        if candidate.endswith("."):
            candidate = candidate[:-1]
        candidate_lower = candidate.lower()

        if candidate_lower.startswith("*."):
            base_raw = candidate_lower[2:]
            if "*" in base_raw:
                raise ValueError(f"Nested wildcards are not permitted in domain pattern {raw!r}")
            base = normalize_hostname(base_raw)
            if "." not in base:
                raise ValueError(
                    f"Wildcard domain pattern {raw!r} must specify at least a second-level domain (e.g. '*.example.com')"
                )
            return cls(raw=f"*.{base}", is_wildcard=True, base_domain=base)

        if "*" in candidate_lower:
            raise ValueError(
                f"Invalid wildcard placement in {raw!r}; only leading '*.example.com' patterns are supported"
            )
        exact = normalize_hostname(candidate_lower)
        return cls(raw=exact, is_wildcard=False, base_domain=exact)

    def matches(self, hostname: str) -> bool:
        normalized = normalize_hostname(hostname)
        if not self.is_wildcard:
            return normalized == self.base_domain
        suffix = f".{self.base_domain}"
        return normalized.endswith(suffix) and len(normalized) > len(suffix)


@dataclass(frozen=True, slots=True)
class PlatformDenyRule:
    """Immutable Tier-2 non-overridable platform deny CIDR entry."""

    rule_id: str
    network: IPNetwork
    description: str

    def matches_ip(self, ip_obj: IPAddress) -> bool:
        if ip_obj.version == self.network.version and ip_obj in self.network:
            return True
        if self.network.version == 4 and isinstance(ip_obj, ipaddress.IPv6Address):
            for embedded_v4 in extract_embedded_ipv4s(ip_obj):
                if embedded_v4 in self.network:
                    return True
        return False


@dataclass(frozen=True, slots=True)
class PlatformAllowRule:
    """Immutable Tier-3 cluster-essential endpoint allow rule."""

    rule_id: str
    network: IPNetwork
    protocols: frozenset[str] = frozenset({"tcp", "udp"})
    port_ranges: tuple[PortRange, ...] = ()
    description: str = ""

    def __post_init__(self) -> None:
        if not _RULE_ID_RE.match(self.rule_id):
            raise ValueError(f"Invalid platform rule_id {self.rule_id!r}")
        normalized_protos = frozenset(p.lower() for p in self.protocols)
        if not normalized_protos or not normalized_protos.issubset(SUPPORTED_PROTOCOLS):
            raise ValueError(f"Invalid protocols {self.protocols!r} on platform rule {self.rule_id!r}")
        object.__setattr__(self, "protocols", normalized_protos)

    def matches(self, ip_obj: IPAddress, port: int, protocol: str) -> bool:
        target_ip: IPAddress = ip_obj
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None and self.network.version == 4:
            target_ip = ip_obj.ipv4_mapped
        if target_ip.version != self.network.version or target_ip not in self.network:
            return False
        if protocol not in self.protocols:
            return False
        if not self.port_ranges:
            return True
        return any(pr.contains(port) for pr in self.port_ranges)


MANDATORY_TIER2_DENY_RULES: tuple[PlatformDenyRule, ...] = (
    # Cloud instance metadata services (placed before link-local/ULA for exact attribution)
    PlatformDenyRule(
        "tier2-deny-cloud-metadata-v4",
        ipaddress.ip_network("169.254.169.254/32"),
        "Cloud instance metadata service (IMDS IPv4)",
    ),
    PlatformDenyRule(
        "tier2-deny-cloud-metadata-v6",
        ipaddress.ip_network("fd00:ec2::254/128"),
        "Cloud instance metadata service (IMDS IPv6)",
    ),
    # Link-local ranges
    PlatformDenyRule(
        "tier2-deny-link-local-v4",
        ipaddress.ip_network("169.254.0.0/16"),
        "IPv4 link-local address space (RFC 3927)",
    ),
    PlatformDenyRule(
        "tier2-deny-link-local-v6",
        ipaddress.ip_network("fe80::/10"),
        "IPv6 link-local unicast space (RFC 4291)",
    ),
    # Loopback ranges
    PlatformDenyRule(
        "tier2-deny-loopback-v4",
        ipaddress.ip_network("127.0.0.0/8"),
        "IPv4 loopback space (RFC 1122)",
    ),
    PlatformDenyRule(
        "tier2-deny-loopback-v6",
        ipaddress.ip_network("::1/128"),
        "IPv6 loopback address (RFC 4291)",
    ),
    # RFC 1918 & RFC 4193 private networks
    PlatformDenyRule(
        "tier2-deny-rfc1918-10",
        ipaddress.ip_network("10.0.0.0/8"),
        "RFC 1918 private network 10.0.0.0/8",
    ),
    PlatformDenyRule(
        "tier2-deny-rfc1918-172",
        ipaddress.ip_network("172.16.0.0/12"),
        "RFC 1918 private network 172.16.0.0/12",
    ),
    PlatformDenyRule(
        "tier2-deny-rfc1918-192",
        ipaddress.ip_network("192.168.0.0/16"),
        "RFC 1918 private network 192.168.0.0/16",
    ),
    PlatformDenyRule(
        "tier2-deny-ipv6-ula",
        ipaddress.ip_network("fc00::/7"),
        "RFC 4193 IPv6 Unique Local Addresses",
    ),
    # Unspecified, broadcast, multicast, and reserved blocks
    PlatformDenyRule(
        "tier2-deny-unspecified-v4",
        ipaddress.ip_network("0.0.0.0/8"),
        "IPv4 'this' / unspecified network (RFC 1122)",
    ),
    PlatformDenyRule(
        "tier2-deny-broadcast-v4",
        ipaddress.ip_network("255.255.255.255/32"),
        "IPv4 limited broadcast",
    ),
    PlatformDenyRule(
        "tier2-deny-multicast-v4",
        ipaddress.ip_network("224.0.0.0/4"),
        "IPv4 multicast space (RFC 5771)",
    ),
    PlatformDenyRule(
        "tier2-deny-reserved-v4",
        ipaddress.ip_network("240.0.0.0/4"),
        "IPv4 future/reserved space (RFC 1112)",
    ),
    PlatformDenyRule(
        "tier2-deny-unspecified-v6",
        ipaddress.ip_network("::/128"),
        "IPv6 unspecified address",
    ),
    PlatformDenyRule(
        "tier2-deny-multicast-v6",
        ipaddress.ip_network("ff00::/8"),
        "IPv6 multicast space",
    ),
)

DEFAULT_DOH_RESOLVER_IPS: frozenset[IPAddress] = frozenset(
    ipaddress.ip_address(addr)
    for addr in (
        "1.1.1.1",
        "1.0.0.1",
        "8.8.8.8",
        "8.8.4.4",
        "9.9.9.9",
        "149.112.112.112",
        "2606:4700:4700::1111",
        "2606:4700:4700::1001",
        "2001:4860:4860::8888",
        "2001:4860:4860::8844",
        "2620:fe::fe",
        "2620:fe::9",
    )
)

DEFAULT_PLATFORM_ALLOW_RULES: tuple[PlatformAllowRule, ...] = (
    PlatformAllowRule(
        rule_id="tier3-allow-cluster-dns-proxy",
        network=ipaddress.ip_network("100.64.0.53/32"),
        protocols=frozenset({"tcp", "udp"}),
        port_ranges=(PortRange(53, 53),),
        description="Sandbox policy DNS proxy inside CGNAT service space",
    ),
    PlatformAllowRule(
        rule_id="tier3-allow-cluster-telemetry",
        network=ipaddress.ip_network("100.64.0.10/32"),
        protocols=frozenset({"tcp"}),
        port_ranges=(PortRange(443, 443),),
        description="Cluster control-plane audit & telemetry collector",
    ),
)


@dataclass(frozen=True, slots=True)
class PlatformConfig:
    """Immutable operator-controlled Tiers 1–3 configuration (never sandbox-overridable)."""

    allowed_protocols: frozenset[str] = SUPPORTED_PROTOCOLS
    blocked_ports: frozenset[int] = MANDATORY_BLOCKED_PORTS
    port_ceiling: int = DEFAULT_PORT_CEILING
    reachable_ports: Optional[tuple[PortRange, ...]] = None
    extra_deny_rules: tuple[PlatformDenyRule, ...] = ()
    block_doh: bool = True
    doh_ports: frozenset[int] = frozenset({443})
    doh_resolver_ips: frozenset[IPAddress] = DEFAULT_DOH_RESOLVER_IPS
    allow_rules: tuple[PlatformAllowRule, ...] = DEFAULT_PLATFORM_ALLOW_RULES

    def __post_init__(self) -> None:
        normalized_protos = frozenset(p.lower() for p in self.allowed_protocols)
        if not normalized_protos or not normalized_protos.issubset(SUPPORTED_PROTOCOLS):
            raise ValueError(f"allowed_protocols must be a non-empty subset of {sorted(SUPPORTED_PROTOCOLS)}")
        if not is_valid_port_int(self.port_ceiling):
            raise ValueError(f"port_ceiling must be an integer in 1..65535, got {self.port_ceiling!r}")
        for p in self.blocked_ports:
            if not is_valid_port_int(p):
                raise ValueError(f"Invalid blocked port {p!r}")
        for p in self.doh_ports:
            if not is_valid_port_int(p):
                raise ValueError(f"Invalid DoH port {p!r}")
        # Port 853 (DNS-over-TLS) is unconditionally enforced in Tier 1.
        object.__setattr__(self, "allowed_protocols", normalized_protos)
        object.__setattr__(self, "blocked_ports", frozenset(self.blocked_ports) | MANDATORY_BLOCKED_PORTS)
        if self.reachable_ports is not None:
            object.__setattr__(self, "reachable_ports", normalize_port_ranges(self.reachable_ports))
        parsed_doh_ips = frozenset(parse_ip_strict(ip) for ip in self.doh_resolver_ips)
        object.__setattr__(self, "doh_resolver_ips", parsed_doh_ips)

    @property
    def tier2_deny_rules(self) -> tuple[PlatformDenyRule, ...]:
        return MANDATORY_TIER2_DENY_RULES + self.extra_deny_rules

    def check_tier1(self, port: int, protocol: str) -> Optional[tuple[str, str]]:
        """Return (rule_id, reason) if Tier 1 blocks (port, protocol), else None."""
        if protocol not in self.allowed_protocols:
            return (
                "tier1-deny-protocol",
                f"Protocol {protocol!r} is outside permitted L4 protocols {sorted(self.allowed_protocols)}",
            )
        if port == 853:
            return (
                "tier1-deny-dot-853",
                "Port 853 (DNS-over-TLS) is unconditionally blocked to prevent DNS policy bypass",
            )
        if port in self.blocked_ports:
            return (
                "tier1-deny-blocked-port",
                f"Destination port {port} is blocked by platform Tier-1 port policy",
            )
        if port > self.port_ceiling:
            return (
                "tier1-deny-port-ceiling",
                f"Destination port {port} exceeds platform port ceiling ({self.port_ceiling})",
            )
        if self.reachable_ports is not None and not any(pr.contains(port) for pr in self.reachable_ports):
            return (
                "tier1-deny-unreachable-port",
                f"Destination port {port} is outside platform reachable port ranges",
            )
        return None

    def check_tier2_ip(self, ip_obj: IPAddress) -> Optional[PlatformDenyRule]:
        """Return matching PlatformDenyRule if ip_obj (or embedded IPv4) violates Tier 2."""
        for rule in self.tier2_deny_rules:
            if rule.matches_ip(ip_obj):
                return rule
        return None

    def check_tier2_doh(self, ip_obj: IPAddress, port: int) -> bool:
        """Return True if DoH anti-bypass blocks (ip_obj, port) in Tier 2."""
        if not self.block_doh or port not in self.doh_ports:
            return False
        if ip_obj in self.doh_resolver_ips:
            return True
        for embedded_v4 in extract_embedded_ipv4s(ip_obj):
            if embedded_v4 in self.doh_resolver_ips:
                return True
        return False

    def check_tier3_allow(self, ip_obj: IPAddress, port: int, protocol: str) -> Optional[PlatformAllowRule]:
        """Return matching PlatformAllowRule if (ip_obj, port, protocol) is cluster-essential."""
        for rule in self.allow_rules:
            if rule.matches(ip_obj, port, protocol):
                return rule
        return None


@dataclass(frozen=True, slots=True)
class SandboxRule:
    """Validated immutable Tier-4 per-sandbox egress rule."""

    rule_id: str
    action: Action
    network: Optional[IPNetwork] = None
    domain_pattern: Optional[DomainPattern] = None
    protocols: frozenset[str] = SUPPORTED_PROTOCOLS
    port_ranges: tuple[PortRange, ...] = ()
    description: str = ""

    def __post_init__(self) -> None:
        if not _RULE_ID_RE.match(self.rule_id):
            raise ValueError(f"Invalid rule_id {self.rule_id!r}")
        if self.network is not None and self.domain_pattern is not None:
            raise ValueError(f"Rule {self.rule_id!r} cannot target both 'cidr' and 'domain'")
        if self.action == Action.ALLOW and self.network is None and self.domain_pattern is None:
            raise ValueError(f"Allow rule {self.rule_id!r} must specify either 'cidr' or 'domain'")
        if (
            self.action == Action.DENY
            and self.network is None
            and self.domain_pattern is None
            and not self.port_ranges
        ):
            raise ValueError(
                f"Deny rule {self.rule_id!r} must specify at least one of 'cidr', 'domain', or 'ports'"
            )
        normalized_protos = frozenset(p.lower() for p in self.protocols)
        if not normalized_protos or not normalized_protos.issubset(SUPPORTED_PROTOCOLS):
            raise ValueError(f"Invalid protocols {self.protocols!r} on rule {self.rule_id!r}")
        object.__setattr__(self, "protocols", normalized_protos)
        object.__setattr__(self, "port_ranges", normalize_port_ranges(self.port_ranges))

    def matches_transport(self, port: int, protocol: str) -> bool:
        if protocol not in self.protocols:
            return False
        if not self.port_ranges:
            return True
        return any(pr.contains(port) for pr in self.port_ranges)

    def matches_ip(self, ip_obj: IPAddress) -> bool:
        if self.network is None:
            return False
        target_ip: IPAddress = ip_obj
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None and self.network.version == 4:
            target_ip = ip_obj.ipv4_mapped
        return target_ip.version == self.network.version and target_ip in self.network

    def matches_domain(self, hostname: str) -> bool:
        if self.domain_pattern is None:
            return False
        return self.domain_pattern.matches(hostname)


@dataclass(frozen=True, slots=True)
class SandboxPolicy:
    """Validated immutable per-sandbox policy (Tier 4 rules + Tier 5 defaultAction)."""

    policy_id: str = "default-sandbox-policy"
    version: int = 1
    rules: tuple[SandboxRule, ...] = ()
    default_action: Action = Action.DENY

    cidr_deny_rules: tuple[SandboxRule, ...] = field(init=False, repr=False)
    domain_deny_rules: tuple[SandboxRule, ...] = field(init=False, repr=False)
    port_deny_rules: tuple[SandboxRule, ...] = field(init=False, repr=False)
    cidr_allow_rules: tuple[SandboxRule, ...] = field(init=False, repr=False)
    domain_allow_rules: tuple[SandboxRule, ...] = field(init=False, repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.policy_id, str) or not _RULE_ID_RE.match(self.policy_id):
            raise ValueError(f"Invalid policy_id {self.policy_id!r}")
        if not isinstance(self.version, int) or isinstance(self.version, bool) or self.version < 1:
            raise ValueError(f"Policy version must be a positive integer, got {self.version!r}")
        seen_ids: set[str] = set()
        for rule in self.rules:
            if rule.rule_id in seen_ids:
                raise ValueError(f"Duplicate rule_id {rule.rule_id!r} in policy {self.policy_id!r}")
            seen_ids.add(rule.rule_id)

        object.__setattr__(
            self,
            "cidr_deny_rules",
            tuple(r for r in self.rules if r.action == Action.DENY and r.network is not None),
        )
        object.__setattr__(
            self,
            "domain_deny_rules",
            tuple(r for r in self.rules if r.action == Action.DENY and r.domain_pattern is not None),
        )
        object.__setattr__(
            self,
            "port_deny_rules",
            tuple(
                r
                for r in self.rules
                if r.action == Action.DENY and r.network is None and r.domain_pattern is None
            ),
        )
        object.__setattr__(
            self,
            "cidr_allow_rules",
            tuple(r for r in self.rules if r.action == Action.ALLOW and r.network is not None),
        )
        object.__setattr__(
            self,
            "domain_allow_rules",
            tuple(r for r in self.rules if r.action == Action.ALLOW and r.domain_pattern is not None),
        )


_ALLOWED_POLICY_KEYS = frozenset({"policy_id", "policyId", "version", "defaultAction", "default_action", "rules"})
_ALLOWED_RULE_KEYS = frozenset(
    {
        "id",
        "rule_id",
        "action",
        "cidr",
        "domain",
        "protocol",
        "protocols",
        "port",
        "ports",
        "port_range",
        "portRange",
        "description",
    }
)


def validate_sandbox_policy(candidate: Union[str, Mapping[str, Any], SandboxPolicy]) -> SandboxPolicy:
    """Validate a JSON string or dict sandbox policy overlay into an immutable SandboxPolicy.

    Raises PolicyValidationError collecting every detected structural, CIDR, port,
    domain, or defaultAction issue without mutating any active state.
    """
    if isinstance(candidate, SandboxPolicy):
        return candidate

    if isinstance(candidate, str):
        try:
            payload = json.loads(candidate)
        except json.JSONDecodeError as exc:
            raise PolicyValidationError(f"Malformed JSON in sandbox policy overlay: {exc}") from exc
    elif isinstance(candidate, Mapping):
        payload = candidate
    else:
        raise PolicyValidationError(
            f"Sandbox policy overlay must be a JSON string or mapping, got {type(candidate).__name__}"
        )

    if not isinstance(payload, Mapping):
        raise PolicyValidationError(f"Sandbox policy root must be a JSON object, got {type(payload).__name__}")

    errors: list[str] = []

    unknown_top = sorted(set(payload.keys()) - _ALLOWED_POLICY_KEYS)
    if unknown_top:
        errors.append(f"Unknown top-level policy field(s): {', '.join(unknown_top)}")

    if "policy_id" in payload and "policyId" in payload and payload["policy_id"] != payload["policyId"]:
        errors.append("Conflicting 'policy_id' and 'policyId' values")
    raw_policy_id = payload.get("policy_id", payload.get("policyId", "sandbox-policy"))
    if not isinstance(raw_policy_id, str) or not _RULE_ID_RE.match(raw_policy_id):
        errors.append(f"Invalid policy_id {raw_policy_id!r}")
        policy_id = "sandbox-policy"
    else:
        policy_id = raw_policy_id

    raw_version = payload.get("version", 1)
    if not isinstance(raw_version, int) or isinstance(raw_version, bool) or raw_version < 1:
        errors.append(f"Invalid 'version' {raw_version!r}; expected positive integer")
        version = 1
    else:
        version = raw_version

    if "defaultAction" in payload and "default_action" in payload:
        if payload["defaultAction"] != payload["default_action"]:
            errors.append("Conflicting 'defaultAction' and 'default_action' values")
    raw_default = payload.get("defaultAction", payload.get("default_action", "deny"))
    default_action = Action.DENY
    try:
        default_action = Action.from_str(raw_default)
    except ValueError as exc:
        errors.append(f"Invalid defaultAction: {exc}")

    raw_rules = payload.get("rules", [])
    if not isinstance(raw_rules, list):
        errors.append(f"'rules' must be a list of rule objects, got {type(raw_rules).__name__}")
        raw_rules = []

    compiled_rules: list[SandboxRule] = []
    seen_ids: set[str] = set()

    for idx, entry in enumerate(raw_rules):
        prefix = f"rules[{idx}]"
        if not isinstance(entry, Mapping):
            errors.append(f"{prefix}: rule must be an object, got {type(entry).__name__}")
            continue

        unknown_rule_keys = sorted(set(entry.keys()) - _ALLOWED_RULE_KEYS)
        if unknown_rule_keys:
            errors.append(f"{prefix}: unknown field(s): {', '.join(unknown_rule_keys)}")

        rule_errors_before = len(errors)

        # Action (mandatory)
        if "action" not in entry:
            errors.append(f"{prefix}: missing required field 'action'")
            action = Action.DENY
        else:
            try:
                action = Action.from_str(entry["action"])
            except ValueError as exc:
                errors.append(f"{prefix}: {exc}")
                action = Action.DENY

        # Rule ID
        if "id" in entry and "rule_id" in entry and entry["id"] != entry["rule_id"]:
            errors.append(f"{prefix}: conflicting 'id' and 'rule_id'")
        raw_id = entry.get("id", entry.get("rule_id", f"tier4-{action.value.lower()}-{idx}"))
        if not isinstance(raw_id, str) or not _RULE_ID_RE.match(raw_id):
            errors.append(f"{prefix}: invalid rule id {raw_id!r}")
            rule_id = f"tier4-rule-{idx}"
        elif raw_id in seen_ids:
            errors.append(f"{prefix}: duplicate rule id {raw_id!r}")
            rule_id = raw_id
        else:
            rule_id = raw_id
            seen_ids.add(rule_id)

        # Target: CIDR vs Domain
        has_cidr = "cidr" in entry and entry["cidr"] is not None
        has_domain = "domain" in entry and entry["domain"] is not None
        if has_cidr and has_domain:
            errors.append(f"{prefix}: rule cannot specify both 'cidr' and 'domain'")

        network: Optional[IPNetwork] = None
        if "cidr" in entry:
            if entry["cidr"] is None:
                errors.append(f"{prefix}: 'cidr' must not be null")
            else:
                try:
                    network = parse_cidr_strict(entry["cidr"])
                except ValueError as exc:
                    errors.append(f"{prefix}: invalid cidr {entry['cidr']!r}: {exc}")

        domain_pattern: Optional[DomainPattern] = None
        if "domain" in entry:
            if entry["domain"] is None:
                errors.append(f"{prefix}: 'domain' must not be null")
            else:
                try:
                    domain_pattern = DomainPattern.parse(entry["domain"])
                except ValueError as exc:
                    errors.append(f"{prefix}: invalid domain {entry['domain']!r}: {exc}")

        # Protocols
        if "protocol" in entry and "protocols" in entry:
            errors.append(f"{prefix}: specify either 'protocol' or 'protocols', not both")
        protocols = SUPPORTED_PROTOCOLS
        if "protocol" in entry:
            raw_proto = entry["protocol"]
            if not isinstance(raw_proto, str):
                errors.append(f"{prefix}: 'protocol' must be a string")
            else:
                p_norm = raw_proto.strip().lower()
                if p_norm in ("any", "*"):
                    protocols = SUPPORTED_PROTOCOLS
                elif p_norm in SUPPORTED_PROTOCOLS:
                    protocols = frozenset({p_norm})
                else:
                    errors.append(f"{prefix}: unsupported protocol {raw_proto!r}; expected 'tcp' or 'udp'")
        elif "protocols" in entry:
            raw_protos = entry["protocols"]
            if not isinstance(raw_protos, list) or not raw_protos:
                errors.append(f"{prefix}: 'protocols' must be a non-empty list")
            else:
                parsed_protos: set[str] = set()
                for item in raw_protos:
                    if not isinstance(item, str) or item.strip().lower() not in SUPPORTED_PROTOCOLS:
                        errors.append(f"{prefix}: unsupported protocol {item!r} in 'protocols'")
                    else:
                        parsed_protos.add(item.strip().lower())
                if parsed_protos:
                    protocols = frozenset(parsed_protos)

        # Ports / port ranges
        port_fields_present = [k for k in ("port", "ports", "port_range", "portRange") if k in entry]
        if len(port_fields_present) > 1:
            errors.append(
                f"{prefix}: specify only one of 'port', 'ports', or 'portRange' (found {', '.join(port_fields_present)})"
            )
        port_ranges: tuple[PortRange, ...] = ()
        if "port" in entry:
            try:
                port_ranges = (parse_port_spec(entry["port"]),)
            except ValueError as exc:
                errors.append(f"{prefix}: invalid 'port': {exc}")
        elif "ports" in entry:
            raw_ports = entry["ports"]
            if not isinstance(raw_ports, list) or not raw_ports:
                errors.append(f"{prefix}: 'ports' must be a non-empty list")
            else:
                collected: list[PortRange] = []
                for p_item in raw_ports:
                    try:
                        collected.append(parse_port_spec(p_item))
                    except ValueError as exc:
                        errors.append(f"{prefix}: invalid port entry {p_item!r}: {exc}")
                if collected:
                    port_ranges = normalize_port_ranges(collected)
        elif "port_range" in entry or "portRange" in entry:
            raw_pr = entry["port_range"] if "port_range" in entry else entry["portRange"]
            try:
                port_ranges = (parse_port_spec(raw_pr),)
            except ValueError as exc:
                errors.append(f"{prefix}: invalid port range {raw_pr!r}: {exc}")

        description = entry.get("description", "")
        if not isinstance(description, str):
            errors.append(f"{prefix}: 'description' must be a string")
            description = ""

        if len(errors) == rule_errors_before:
            try:
                compiled_rules.append(
                    SandboxRule(
                        rule_id=rule_id,
                        action=action,
                        network=network,
                        domain_pattern=domain_pattern,
                        protocols=protocols,
                        port_ranges=port_ranges,
                        description=description,
                    )
                )
            except ValueError as exc:
                errors.append(f"{prefix}: {exc}")

    if errors:
        raise PolicyValidationError("Sandbox policy validation failed", errors=errors)

    return SandboxPolicy(
        policy_id=policy_id,
        version=version,
        rules=tuple(compiled_rules),
        default_action=default_action,
    )


@dataclass(frozen=True, slots=True)
class AuditEntry:
    """Structured packet, DNS, or policy-reload audit log record."""

    timestamp: float
    event_type: str
    verdict: Action
    tier: Optional[Tier]
    rule_id: str
    dst_ip: Optional[str]
    domain: Optional[str]
    dst_port: Optional[int]
    protocol: Optional[str]
    lease_status: str
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp": round(self.timestamp, 6),
            "event_type": self.event_type,
            "verdict": self.verdict.value,
            "tier": self.tier.label if self.tier is not None else None,
            "tier_number": int(self.tier) if self.tier is not None else None,
            "rule_id": self.rule_id,
            "dst_ip": self.dst_ip,
            "domain": self.domain,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "lease_status": self.lease_status,
            "reason": self.reason,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True)


class AuditLogger:
    """Thread-safe structured audit trail for DNS queries, packets, and reloads."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._entries: list[AuditEntry] = []

    def record(self, entry: AuditEntry) -> AuditEntry:
        with self._lock:
            self._entries.append(entry)
        return entry

    def entries(self, event_type: Optional[str] = None) -> tuple[AuditEntry, ...]:
        with self._lock:
            if event_type is None:
                return tuple(self._entries)
            return tuple(e for e in self._entries if e.event_type == event_type)

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)

    def export_jsonl(self) -> str:
        return "\n".join(entry.to_json() for entry in self.entries())


@dataclass(frozen=True, slots=True)
class Verdict:
    """Result of evaluating an outbound packet against the 5-tier policy engine."""

    action: Action
    tier: Tier
    rule_id: str
    dst_ip: Optional[str]
    domain: Optional[str]
    dst_port: Optional[int]
    protocol: Optional[str]
    lease_status: str
    reason: str
    timestamp: float

    @property
    def allowed(self) -> bool:
        return self.action == Action.ALLOW


@dataclass(frozen=True, slots=True)
class DomainDecision:
    """Result of evaluating a DNS domain query against Tiers 4 and 5."""

    action: Action
    tier: Tier
    rule_id: str
    domain: str
    matching_allow_rules: tuple[SandboxRule, ...]
    reason: str


@dataclass(frozen=True, slots=True)
class _ActivePolicySnapshot:
    """Immutable bundle swapped atomically during transactional hot-reloads."""

    policy: SandboxPolicy
    ast: "PolicyAST"
    nftables_base: str


class EgressPolicyEngine:
    """Transactional 5-tier fail-closed egress policy evaluator with DNS-bound IP grants."""

    def __init__(
        self,
        sandbox_policy: Union[str, Mapping[str, Any], SandboxPolicy, None] = None,
        *,
        platform_config: Optional[PlatformConfig] = None,
        grant_table: Optional["IPGrantTable"] = None,
        clock: Optional[Callable[[], float]] = None,
        audit_logger: Optional[AuditLogger] = None,
        max_lease_seconds: float = 300.0,
    ) -> None:
        from .compiler import compile_policy_ast, render_nftables_ruleset
        from .dns_lease import IPGrantTable

        self._lock = threading.RLock()
        self._clock: Callable[[], float] = clock if clock is not None else time.monotonic
        self._platform: PlatformConfig = platform_config if platform_config is not None else PlatformConfig()
        self._audit: AuditLogger = audit_logger if audit_logger is not None else AuditLogger()
        self._grant_table: IPGrantTable = (
            grant_table
            if grant_table is not None
            else IPGrantTable(clock=self._clock, max_lease_seconds=max_lease_seconds)
        )

        initial_policy = (
            SandboxPolicy() if sandbox_policy is None else validate_sandbox_policy(sandbox_policy)
        )
        initial_ast = compile_policy_ast(self._platform, initial_policy)
        initial_nft = render_nftables_ruleset(initial_ast, active_leases=())
        self._snapshot = _ActivePolicySnapshot(
            policy=initial_policy,
            ast=initial_ast,
            nftables_base=initial_nft,
        )

    @property
    def platform_config(self) -> PlatformConfig:
        return self._platform

    @property
    def audit_logger(self) -> AuditLogger:
        return self._audit

    @property
    def grant_table(self) -> "IPGrantTable":
        return self._grant_table

    @property
    def clock(self) -> Callable[[], float]:
        return self._clock

    @property
    def active_policy(self) -> SandboxPolicy:
        return self._snapshot.policy

    @property
    def active_ast(self) -> "PolicyAST":
        return self._snapshot.ast

    def render_active_nftables(self, *, include_active_leases: bool = True) -> str:
        """Render deterministic nftables ruleset for the active policy snapshot."""
        from .compiler import render_nftables_ruleset

        snapshot = self._snapshot
        if not include_active_leases:
            return snapshot.nftables_base
        now = self._clock()
        leases = self._grant_table.active_leases(now=now)
        return render_nftables_ruleset(snapshot.ast, active_leases=leases, reference_now=now)

    def dry_run_reload(self, candidate_overlay: Union[str, Mapping[str, Any], SandboxPolicy]) -> "CompilationResult":
        """Validate and compile a candidate policy overlay without mutating active state."""
        from .compiler import CompilationResult, compile_policy_ast, render_nftables_ruleset

        validated_policy = validate_sandbox_policy(candidate_overlay)
        compiled_ast = compile_policy_ast(self._platform, validated_policy)
        nft_text = render_nftables_ruleset(compiled_ast, active_leases=())
        return CompilationResult(
            policy=validated_policy,
            ast=compiled_ast,
            nftables_ruleset=nft_text,
        )

    def hot_reload(self, candidate_overlay: Union[str, Mapping[str, Any], SandboxPolicy]) -> "CompilationResult":
        """Atomically validate, compile, and swap in a new sandbox policy overlay.

        If validation fails on any field or rule, raises PolicyValidationError while
        preserving the previously active policy snapshot with zero fail-open window.
        """
        now = self._clock()
        try:
            compiled = self.dry_run_reload(candidate_overlay)
        except PolicyValidationError as exc:
            self._audit.record(
                AuditEntry(
                    timestamp=now,
                    event_type="reload",
                    verdict=Action.DENY,
                    tier=None,
                    rule_id="hot-reload-validation-rejected",
                    dst_ip=None,
                    domain=None,
                    dst_port=None,
                    protocol=None,
                    lease_status="preserved",
                    reason=str(exc),
                )
            )
            raise

        new_snapshot = _ActivePolicySnapshot(
            policy=compiled.policy,
            ast=compiled.ast,
            nftables_base=compiled.nftables_ruleset,
        )

        with self._lock:
            self._snapshot = new_snapshot
            revoked_count = self._prune_unauthorized_leases(compiled.policy)

        self._audit.record(
            AuditEntry(
                timestamp=now,
                event_type="reload",
                verdict=Action.ALLOW,
                tier=None,
                rule_id=f"hot-reload-{compiled.policy.policy_id}-v{compiled.policy.version}",
                dst_ip=None,
                domain=None,
                dst_port=None,
                protocol=None,
                lease_status=f"revoked:{revoked_count}",
                reason=f"Activated policy {compiled.policy.policy_id!r} version {compiled.policy.version} ({compiled.ast.fingerprint[:12]})",
            )
        )
        return compiled

    def _prune_unauthorized_leases(self, policy: SandboxPolicy) -> int:
        """Revoke denied domain leases and rescope surviving leases to the active policy."""
        from .dns_lease import IPLease, _combine_rule_scope

        def reconcile_lease(lease: IPLease) -> Optional[IPLease]:
            decision = self._evaluate_domain_against_policy(lease.domain, policy)
            if decision.action != Action.ALLOW:
                return None
            allowed_protocols, allowed_ports = _combine_rule_scope(decision.matching_allow_rules)
            exact_scopes = (
                tuple((r.protocols, r.port_ranges) for r in decision.matching_allow_rules)
                if decision.matching_allow_rules
                else ((allowed_protocols, allowed_ports),)
            )
            if (
                lease.rule_id == decision.rule_id
                and lease.protocols == allowed_protocols
                and lease.port_ranges == allowed_ports
                and lease.transport_scopes == exact_scopes
            ):
                return lease
            return IPLease(
                ip=lease.ip,
                domain=lease.domain,
                rule_id=decision.rule_id,
                granted_at=lease.granted_at,
                ttl_seconds=lease.ttl_seconds,
                expires_at=lease.expires_at,
                max_expires_at=lease.max_expires_at,
                protocols=allowed_protocols,
                port_ranges=allowed_ports,
                transport_scopes=exact_scopes,
                refresh_count=lease.refresh_count,
            )

        revoked_count, _ = self._grant_table.rescope_where(reconcile_lease)
        return revoked_count

    def _evaluate_domain_against_policy(self, normalized_domain: str, policy: SandboxPolicy) -> DomainDecision:
        for deny_rule in policy.domain_deny_rules:
            if deny_rule.matches_domain(normalized_domain):
                return DomainDecision(
                    action=Action.DENY,
                    tier=Tier.TIER_4_SANDBOX_POLICY,
                    rule_id=deny_rule.rule_id,
                    domain=normalized_domain,
                    matching_allow_rules=(),
                    reason=f"Domain {normalized_domain!r} explicitly denied by Tier-4 rule {deny_rule.rule_id!r}",
                )

        matching_allows = tuple(
            allow_rule for allow_rule in policy.domain_allow_rules if allow_rule.matches_domain(normalized_domain)
        )
        if matching_allows:
            primary = matching_allows[0]
            return DomainDecision(
                action=Action.ALLOW,
                tier=Tier.TIER_4_SANDBOX_POLICY,
                rule_id=primary.rule_id,
                domain=normalized_domain,
                matching_allow_rules=matching_allows,
                reason=f"Domain {normalized_domain!r} permitted by Tier-4 rule {primary.rule_id!r}",
            )

        if policy.default_action == Action.ALLOW:
            return DomainDecision(
                action=Action.ALLOW,
                tier=Tier.TIER_5_DEFAULT,
                rule_id="tier5-default-allow",
                domain=normalized_domain,
                matching_allow_rules=(),
                reason=f"Domain {normalized_domain!r} permitted by Tier-5 sandbox defaultAction=ALLOW",
            )

        return DomainDecision(
            action=Action.DENY,
            tier=Tier.TIER_5_DEFAULT,
            rule_id="tier5-default-deny",
            domain=normalized_domain,
            matching_allow_rules=(),
            reason=f"Domain {normalized_domain!r} rejected by Tier-5 fail-closed defaultAction=DENY",
        )

    def evaluate_domain(self, domain: str) -> DomainDecision:
        """Evaluate a DNS domain name against the active atomic policy snapshot."""
        normalized = normalize_hostname(domain)
        snapshot = self._snapshot
        return self._evaluate_domain_against_policy(normalized, snapshot.policy)

    def evaluate_packet(
        self,
        dst_ip: Any,
        dst_port: Any,
        protocol: Any = "tcp",
        *,
        refresh_lease: bool = False,
    ) -> Verdict:
        """Evaluate an outbound packet strictly across Tiers 1..5, failing closed on errors."""
        now = self._clock()
        try:
            return self._evaluate_packet_inner(
                dst_ip=dst_ip,
                dst_port=dst_port,
                protocol=protocol,
                now=now,
                refresh_lease=refresh_lease,
            )
        except Exception as exc:  # pragma: no cover - defensive fail-closed guard
            return self._record_packet_verdict(
                now=now,
                action=Action.DENY,
                tier=Tier.TIER_5_DEFAULT,
                rule_id="fail-closed-evaluator-error",
                dst_ip=str(dst_ip) if dst_ip is not None else None,
                domain=None,
                dst_port=dst_port if is_valid_port_int(dst_port) else None,
                protocol=protocol if isinstance(protocol, str) else None,
                lease_status="error",
                reason=f"Internal evaluator error handled fail-closed: {exc}",
            )

    def _evaluate_packet_inner(
        self,
        *,
        dst_ip: Any,
        dst_port: Any,
        protocol: Any,
        now: float,
        refresh_lease: bool,
    ) -> Verdict:
        # Step 0: Fail-closed input validation
        try:
            ip_obj = parse_ip_strict(dst_ip)
        except (ValueError, TypeError) as exc:
            return self._record_packet_verdict(
                now=now,
                action=Action.DENY,
                tier=Tier.TIER_5_DEFAULT,
                rule_id="fail-closed-malformed-ip",
                dst_ip=str(dst_ip),
                domain=None,
                dst_port=dst_port if is_valid_port_int(dst_port) else None,
                protocol=protocol.strip().lower() if isinstance(protocol, str) else None,
                lease_status="n/a",
                reason=f"Malformed destination IP rejected fail-closed: {exc}",
            )

        ip_str = str(ip_obj)

        if not isinstance(protocol, str) or not protocol.strip():
            return self._record_packet_verdict(
                now=now,
                action=Action.DENY,
                tier=Tier.TIER_5_DEFAULT,
                rule_id="fail-closed-malformed-protocol",
                dst_ip=ip_str,
                domain=None,
                dst_port=dst_port if is_valid_port_int(dst_port) else None,
                protocol=str(protocol),
                lease_status="n/a",
                reason=f"Malformed L4 protocol {protocol!r} rejected fail-closed",
            )
        proto_norm = protocol.strip().lower()

        if not is_valid_port_int(dst_port):
            return self._record_packet_verdict(
                now=now,
                action=Action.DENY,
                tier=Tier.TIER_5_DEFAULT,
                rule_id="fail-closed-malformed-port",
                dst_ip=ip_str,
                domain=None,
                dst_port=None,
                protocol=proto_norm,
                lease_status="n/a",
                reason=f"Malformed destination port {dst_port!r} rejected fail-closed (must be 1..65535)",
            )

        # Tier 1: Reachable TCP/UDP port cap & anti-bypass (e.g., port 853 DoT)
        tier1_block = self._platform.check_tier1(dst_port, proto_norm)
        if tier1_block is not None:
            rule_id, reason = tier1_block
            return self._record_packet_verdict(
                now=now,
                action=Action.DENY,
                tier=Tier.TIER_1_PORT_CAP,
                rule_id=rule_id,
                dst_ip=ip_str,
                domain=None,
                dst_port=dst_port,
                protocol=proto_norm,
                lease_status="n/a",
                reason=reason,
            )

        # Tier 2: Platform deny floor (RFC1918, loopback, link-local, metadata, DoH on 443)
        tier2_rule = self._platform.check_tier2_ip(ip_obj)
        if tier2_rule is not None:
            return self._record_packet_verdict(
                now=now,
                action=Action.DENY,
                tier=Tier.TIER_2_PLATFORM_DENY,
                rule_id=tier2_rule.rule_id,
                dst_ip=ip_str,
                domain=None,
                dst_port=dst_port,
                protocol=proto_norm,
                lease_status="n/a",
                reason=f"Blocked by non-overridable Tier-2 platform deny floor: {tier2_rule.description}",
            )

        if self._platform.check_tier2_doh(ip_obj, dst_port):
            return self._record_packet_verdict(
                now=now,
                action=Action.DENY,
                tier=Tier.TIER_2_PLATFORM_DENY,
                rule_id="tier2-deny-doh-resolver",
                dst_ip=ip_str,
                domain=None,
                dst_port=dst_port,
                protocol=proto_norm,
                lease_status="n/a",
                reason=f"Blocked DNS-over-HTTPS resolver {ip_str}:{dst_port} by Tier-2 anti-bypass policy",
            )

        # Tier 3: Platform allow floor (cluster-essential endpoints)
        tier3_rule = self._platform.check_tier3_allow(ip_obj, dst_port, proto_norm)
        if tier3_rule is not None:
            return self._record_packet_verdict(
                now=now,
                action=Action.ALLOW,
                tier=Tier.TIER_3_PLATFORM_ALLOW,
                rule_id=tier3_rule.rule_id,
                dst_ip=ip_str,
                domain=None,
                dst_port=dst_port,
                protocol=proto_norm,
                lease_status="platform",
                reason=f"Permitted by Tier-3 platform allow floor: {tier3_rule.description}",
            )

        # Capture atomic immutable snapshot for Tiers 4 & 5
        policy = self._snapshot.policy

        # Tier 4a: Per-sandbox DENY rules strictly precede ALLOW rules at equal tier
        for deny_rule in policy.port_deny_rules:
            if deny_rule.matches_transport(dst_port, proto_norm):
                return self._record_packet_verdict(
                    now=now,
                    action=Action.DENY,
                    tier=Tier.TIER_4_SANDBOX_POLICY,
                    rule_id=deny_rule.rule_id,
                    dst_ip=ip_str,
                    domain=None,
                    dst_port=dst_port,
                    protocol=proto_norm,
                    lease_status="n/a",
                    reason=f"Denied by Tier-4 sandbox port rule {deny_rule.rule_id!r}",
                )

        for deny_rule in policy.cidr_deny_rules:
            if deny_rule.matches_ip(ip_obj) and deny_rule.matches_transport(dst_port, proto_norm):
                return self._record_packet_verdict(
                    now=now,
                    action=Action.DENY,
                    tier=Tier.TIER_4_SANDBOX_POLICY,
                    rule_id=deny_rule.rule_id,
                    dst_ip=ip_str,
                    domain=None,
                    dst_port=dst_port,
                    protocol=proto_norm,
                    lease_status="n/a",
                    reason=f"Denied by Tier-4 sandbox CIDR rule {deny_rule.rule_id!r}",
                )

        # Look up dynamic DNS-coupled IP leases (needed for domain deny & domain allow checks)
        active_leases, had_expired_lease = self._grant_table.lookup(ip_obj, now=now)

        for lease in active_leases:
            for deny_rule in policy.domain_deny_rules:
                if deny_rule.matches_domain(lease.domain) and deny_rule.matches_transport(dst_port, proto_norm):
                    return self._record_packet_verdict(
                        now=now,
                        action=Action.DENY,
                        tier=Tier.TIER_4_SANDBOX_POLICY,
                        rule_id=deny_rule.rule_id,
                        dst_ip=ip_str,
                        domain=lease.domain,
                        dst_port=dst_port,
                        protocol=proto_norm,
                        lease_status="denied-domain",
                        reason=f"Denied by Tier-4 domain rule {deny_rule.rule_id!r} matching leased domain {lease.domain!r}",
                    )

        # Tier 4b: Per-sandbox explicit CIDR ALLOW rules
        for allow_rule in policy.cidr_allow_rules:
            if allow_rule.matches_ip(ip_obj) and allow_rule.matches_transport(dst_port, proto_norm):
                return self._record_packet_verdict(
                    now=now,
                    action=Action.ALLOW,
                    tier=Tier.TIER_4_SANDBOX_POLICY,
                    rule_id=allow_rule.rule_id,
                    dst_ip=ip_str,
                    domain=None,
                    dst_port=dst_port,
                    protocol=proto_norm,
                    lease_status="static-cidr",
                    reason=f"Permitted by Tier-4 sandbox CIDR rule {allow_rule.rule_id!r}",
                )

        # Tier 4c: DNS-coupled bounded-lease IP grants scoped by matching Tier-4 domain allow rules
        for lease in active_leases:
            for allow_rule in policy.domain_allow_rules:
                if allow_rule.matches_domain(lease.domain) and allow_rule.matches_transport(dst_port, proto_norm):
                    lease_state = "active"
                    if refresh_lease:
                        refreshed = self._grant_table.refresh_lease(lease.ip, domain=lease.domain, now=now)
                        if refreshed is not None:
                            lease = refreshed
                            lease_state = "refreshed"
                    return self._record_packet_verdict(
                        now=now,
                        action=Action.ALLOW,
                        tier=Tier.TIER_4_SANDBOX_POLICY,
                        rule_id=allow_rule.rule_id,
                        dst_ip=ip_str,
                        domain=lease.domain,
                        dst_port=dst_port,
                        protocol=proto_norm,
                        lease_status=lease_state,
                        reason=(
                            f"Permitted by Tier-4 domain rule {allow_rule.rule_id!r} via active DNS lease "
                            f"for {lease.domain!r} (expires_at={lease.expires_at:.2f}s)"
                        ),
                    )

        # Tier 5: Sandbox defaultAction (fail-closed DENY by default)
        fallback_lease_status = "expired" if had_expired_lease else "none"
        if policy.default_action == Action.ALLOW:
            return self._record_packet_verdict(
                now=now,
                action=Action.ALLOW,
                tier=Tier.TIER_5_DEFAULT,
                rule_id="tier5-default-allow",
                dst_ip=ip_str,
                domain=None,
                dst_port=dst_port,
                protocol=proto_norm,
                lease_status=fallback_lease_status,
                reason="Permitted by Tier-5 sandbox defaultAction=ALLOW",
            )

        reason_detail = (
            f"DNS lease for {ip_str} expired; dropped by Tier-5 fail-closed defaultAction=DENY"
            if had_expired_lease
            else f"No active DNS lease or explicit CIDR allow for {ip_str}:{dst_port}/{proto_norm}; dropped by Tier-5 default-deny"
        )
        return self._record_packet_verdict(
            now=now,
            action=Action.DENY,
            tier=Tier.TIER_5_DEFAULT,
            rule_id="tier5-default-deny",
            dst_ip=ip_str,
            domain=None,
            dst_port=dst_port,
            protocol=proto_norm,
            lease_status=fallback_lease_status,
            reason=reason_detail,
        )

    def _record_packet_verdict(
        self,
        *,
        now: float,
        action: Action,
        tier: Tier,
        rule_id: str,
        dst_ip: Optional[str],
        domain: Optional[str],
        dst_port: Optional[int],
        protocol: Optional[str],
        lease_status: str,
        reason: str,
    ) -> Verdict:
        self._audit.record(
            AuditEntry(
                timestamp=now,
                event_type="packet",
                verdict=action,
                tier=tier,
                rule_id=rule_id,
                dst_ip=dst_ip,
                domain=domain,
                dst_port=dst_port,
                protocol=protocol,
                lease_status=lease_status,
                reason=reason,
            )
        )
        return Verdict(
            action=action,
            tier=tier,
            rule_id=rule_id,
            dst_ip=dst_ip,
            domain=domain,
            dst_port=dst_port,
            protocol=protocol,
            lease_status=lease_status,
            reason=reason,
            timestamp=now,
        )
