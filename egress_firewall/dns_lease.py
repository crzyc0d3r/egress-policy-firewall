"""DNS-coupled bounded-lease IP grant table, controllable clock, and DNS policy proxy.

Security invariants enforced by this module:
1. Policy-gated resolution: Only domains permitted by active sandbox rules (with
   `deny` strictly beating `allow` at Tier 4, falling back to Tier-5 `defaultAction`)
   are forwarded to upstream DNS; denied domains receive `REFUSED` / `NXDOMAIN`.
2. Tier-2 DNS-rebinding defense: Every `A` / `AAAA` record in an upstream RRset is
   validated against the non-overridable Tier-2 platform deny floor (RFC1918,
   loopback, link-local, cloud metadata `169.254.169.254` / `fd00:ec2::254`, IPv6
   ULA, and IPv4-embedded IPv6 encodings) BEFORE any IP grant is committed. If any
   record violates Tier 2, the entire response is rejected atomically with zero
   grants inserted.
3. Atomic lease insertion before answer delivery: Validated IPs receive a bounded TTL
   lease (`now + clamped_ttl`, capped by `max_lease_seconds`) in the dynamic IP grant
   table prior to returning the DNS response to the sandbox.
4. Bounded active-connection refresh: Active flows may extend a live lease, strictly
   capped at `granted_at + max_lease_seconds`. Expired leases cannot be revived
   without re-resolving through the DNS policy proxy.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import ipaddress
import math
import threading
import time
from typing import Callable, Iterable, Optional, Sequence, TYPE_CHECKING, Union

from .policy import (
    Action,
    AuditEntry,
    IPAddress,
    PortRange,
    SUPPORTED_PROTOCOLS,
    SandboxRule,
    Tier,
    normalize_hostname,
    normalize_port_ranges,
    parse_ip_strict,
)

if TYPE_CHECKING:
    from .policy import EgressPolicyEngine


def _validate_finite_number(value: float, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise ValueError(f"{name} must be a finite number, got {value!r}")
    return float(value)


class ManualClock:
    """Thread-safe deterministic monotonic clock for testing and simulation."""

    def __init__(self, initial: float = 0.0) -> None:
        init_val = _validate_finite_number(initial, "Initial clock value")
        if init_val < 0:
            raise ValueError("Initial clock value must be non-negative")
        self._lock = threading.RLock()
        self._now = init_val

    def now(self) -> float:
        with self._lock:
            return self._now

    def __call__(self) -> float:
        return self.now()

    def advance(self, seconds: float) -> float:
        delta = _validate_finite_number(seconds, "Clock advance delta")
        if delta < 0:
            raise ValueError(f"Cannot advance monotonic clock backwards by {seconds}s")
        with self._lock:
            self._now += delta
            return self._now

    def set(self, timestamp: float) -> float:
        ts = _validate_finite_number(timestamp, "Clock timestamp")
        with self._lock:
            if ts < self._now:
                raise ValueError(
                    f"Cannot rewind monotonic clock from {self._now}s to {timestamp}s"
                )
            self._now = ts
            return self._now


class DNSRCode(str, Enum):
    """Standard DNS response codes emitted by the policy proxy."""

    NOERROR = "NOERROR"
    REFUSED = "REFUSED"
    NXDOMAIN = "NXDOMAIN"
    FORMERR = "FORMERR"
    SERVFAIL = "SERVFAIL"


@dataclass(frozen=True, slots=True)
class DNSRecord:
    """Authoritative/upstream DNS resource record (`A` or `AAAA`)."""

    domain: str
    qtype: str
    ip: str
    ttl: int = 60

    def __post_init__(self) -> None:
        norm_domain = normalize_hostname(self.domain)
        norm_qtype = self.qtype.strip().upper()
        if norm_qtype not in ("A", "AAAA"):
            raise ValueError(f"Unsupported DNS record type {self.qtype!r}; expected 'A' or 'AAAA'")
        ip_obj = parse_ip_strict(self.ip)
        if norm_qtype == "A" and not isinstance(ip_obj, ipaddress.IPv4Address):
            raise ValueError(f"DNS 'A' record requires an IPv4 address, got {self.ip!r}")
        if norm_qtype == "AAAA" and not isinstance(ip_obj, ipaddress.IPv6Address):
            raise ValueError(f"DNS 'AAAA' record requires an IPv6 address, got {self.ip!r}")
        if not isinstance(self.ttl, int) or isinstance(self.ttl, bool) or self.ttl < 0:
            raise ValueError(f"DNS TTL must be a non-negative integer, got {self.ttl!r}")
        object.__setattr__(self, "domain", norm_domain)
        object.__setattr__(self, "qtype", norm_qtype)
        object.__setattr__(self, "ip", str(ip_obj))


@dataclass(frozen=True, slots=True)
class IPLease:
    """Bounded-TTL dynamic IP grant unlocked by resolving an allowed domain."""

    ip: IPAddress
    domain: str
    rule_id: str
    granted_at: float
    ttl_seconds: float
    expires_at: float
    max_expires_at: float
    protocols: frozenset[str] = SUPPORTED_PROTOCOLS
    port_ranges: tuple[PortRange, ...] = ()
    transport_scopes: tuple[tuple[frozenset[str], tuple[PortRange, ...]], ...] = ()
    refresh_count: int = 0

    def is_active(self, now: float) -> bool:
        return now < self.expires_at

    def remaining_seconds(self, now: float) -> float:
        return max(0.0, self.expires_at - now)


@dataclass(frozen=True, slots=True)
class DNSResponse:
    """Structured DNS response returned by DNSLeaseProxy."""

    qname: str
    qtype: str
    rcode: DNSRCode
    answers: tuple[DNSRecord, ...]
    leases: tuple[IPLease, ...]
    tier: Tier
    rule_id: str
    reason: str

    @property
    def allowed(self) -> bool:
        return self.rcode == DNSRCode.NOERROR

    @property
    def ips(self) -> tuple[str, ...]:
        return tuple(rec.ip for rec in self.answers)


class IPGrantTable:
    """Thread-safe TTL-bounded dynamic IP grant store with bounded connection refresh."""

    def __init__(
        self,
        *,
        clock: Optional[Callable[[], float]] = None,
        min_lease_seconds: float = 1.0,
        max_lease_seconds: float = 300.0,
    ) -> None:
        min_val = _validate_finite_number(min_lease_seconds, "min_lease_seconds")
        max_val = _validate_finite_number(max_lease_seconds, "max_lease_seconds")
        if min_val <= 0:
            raise ValueError("min_lease_seconds must be > 0")
        if max_val < min_val:
            raise ValueError("max_lease_seconds must be >= min_lease_seconds")
        self._lock = threading.RLock()
        self._clock: Callable[[], float] = clock if clock is not None else time.monotonic
        self._min_lease_seconds = min_val
        self._max_lease_seconds = max_val
        self._leases: dict[tuple[IPAddress, str], IPLease] = {}

    @property
    def min_lease_seconds(self) -> float:
        return self._min_lease_seconds

    @property
    def max_lease_seconds(self) -> float:
        return self._max_lease_seconds

    def clamp_ttl(self, raw_ttl: float) -> float:
        val = _validate_finite_number(raw_ttl, "TTL")
        return min(max(val, self._min_lease_seconds), self._max_lease_seconds)

    def grant_batch(
        self,
        ip_ttls: Sequence[tuple[IPAddress, float]],
        *,
        domain: str,
        rule_id: str,
        protocols: frozenset[str] = SUPPORTED_PROTOCOLS,
        port_ranges: tuple[PortRange, ...] = (),
        transport_scopes: tuple[tuple[frozenset[str], tuple[PortRange, ...]], ...] = (),
        now: Optional[float] = None,
    ) -> tuple[IPLease, ...]:
        """Atomically insert or renew a batch of DNS-resolved IP grants."""
        norm_domain = normalize_hostname(domain)
        ts = self._clock() if now is None else float(now)
        effective_scopes = (
            transport_scopes if transport_scopes else ((protocols, port_ranges),)
        )
        created: list[IPLease] = []
        with self._lock:
            for ip_obj, raw_ttl in ip_ttls:
                parsed_ip = parse_ip_strict(ip_obj)
                effective_ttl = self.clamp_ttl(raw_ttl)
                lease = IPLease(
                    ip=parsed_ip,
                    domain=norm_domain,
                    rule_id=rule_id,
                    granted_at=ts,
                    ttl_seconds=effective_ttl,
                    expires_at=ts + effective_ttl,
                    max_expires_at=ts + self._max_lease_seconds,
                    protocols=protocols,
                    port_ranges=port_ranges,
                    transport_scopes=effective_scopes,
                    refresh_count=0,
                )
                self._leases[(parsed_ip, norm_domain)] = lease
                created.append(lease)
        return tuple(created)

    def lookup(
        self,
        ip: Union[str, IPAddress],
        *,
        now: Optional[float] = None,
    ) -> tuple[tuple[IPLease, ...], bool]:
        """Return (active_leases_for_ip, had_expired_lease) at timestamp `now`."""
        target_ip = parse_ip_strict(ip)
        if isinstance(target_ip, ipaddress.IPv6Address) and target_ip.ipv4_mapped is not None:
            candidate_ips: tuple[IPAddress, ...] = (target_ip, target_ip.ipv4_mapped)
        else:
            candidate_ips = (target_ip,)

        ts = self._clock() if now is None else float(now)
        active: list[IPLease] = []
        saw_expired = False
        with self._lock:
            for (leased_ip, _), lease in self._leases.items():
                if leased_ip in candidate_ips:
                    if lease.is_active(ts):
                        active.append(lease)
                    else:
                        saw_expired = True
        active.sort(key=lambda item: (item.domain, str(item.ip)))
        return tuple(active), (saw_expired and not active)

    def has_active_lease(self, ip: Union[str, IPAddress], *, now: Optional[float] = None) -> bool:
        active, _ = self.lookup(ip, now=now)
        return bool(active)

    def active_leases(self, *, now: Optional[float] = None) -> tuple[IPLease, ...]:
        """Return all currently active leases sorted deterministically."""
        ts = self._clock() if now is None else float(now)
        with self._lock:
            live = [lease for lease in self._leases.values() if lease.is_active(ts)]
        live.sort(key=lambda item: (item.ip.version, int(item.ip), item.domain))
        return tuple(live)

    def refresh_lease(
        self,
        ip: Union[str, IPAddress],
        *,
        domain: Optional[str] = None,
        extend_seconds: Optional[float] = None,
        now: Optional[float] = None,
    ) -> Optional[IPLease]:
        """Extend an active lease for an ongoing connection, capped at `max_lease_seconds`.

        Returns the refreshed IPLease, or None if no matching active lease exists.
        Expired leases cannot be refreshed and require a fresh DNS policy query.
        """
        target_ip = parse_ip_strict(ip)
        if isinstance(target_ip, ipaddress.IPv6Address) and target_ip.ipv4_mapped is not None:
            candidate_ips: tuple[IPAddress, ...] = (target_ip, target_ip.ipv4_mapped)
        else:
            candidate_ips = (target_ip,)
        norm_domain = normalize_hostname(domain) if domain is not None else None
        ts = self._clock() if now is None else _validate_finite_number(now, "now")

        with self._lock:
            candidates = [
                key
                for key, lease in self._leases.items()
                if key[0] in candidate_ips
                and (norm_domain is None or key[1] == norm_domain)
                and lease.is_active(ts)
            ]
            if not candidates:
                return None

            candidates.sort(key=lambda k: self._leases[k].expires_at, reverse=True)
            chosen_key = candidates[0]
            current = self._leases[chosen_key]

            delta = (
                current.ttl_seconds
                if extend_seconds is None
                else self.clamp_ttl(extend_seconds)
            )
            proposed_expiry = max(current.expires_at, ts + delta)
            bounded_expiry = min(proposed_expiry, current.max_expires_at)

            updated = IPLease(
                ip=current.ip,
                domain=current.domain,
                rule_id=current.rule_id,
                granted_at=current.granted_at,
                ttl_seconds=current.ttl_seconds,
                expires_at=bounded_expiry,
                max_expires_at=current.max_expires_at,
                protocols=current.protocols,
                port_ranges=current.port_ranges,
                transport_scopes=current.transport_scopes,
                refresh_count=current.refresh_count + 1,
            )
            self._leases[chosen_key] = updated
            return updated

    def purge_expired(self, *, now: Optional[float] = None) -> int:
        """Delete all expired entries and return the number purged."""
        ts = self._clock() if now is None else float(now)
        with self._lock:
            expired_keys = [k for k, lease in self._leases.items() if not lease.is_active(ts)]
            for key in expired_keys:
                del self._leases[key]
            return len(expired_keys)

    def revoke_where(self, predicate: Callable[[IPLease], bool]) -> int:
        """Atomically remove all leases matching `predicate`, returning count removed."""
        with self._lock:
            matched_keys = [k for k, lease in self._leases.items() if predicate(lease)]
            for key in matched_keys:
                del self._leases[key]
            return len(matched_keys)

    def rescope_where(
        self,
        transform: Callable[[IPLease], Optional[IPLease]],
    ) -> tuple[int, int]:
        """Atomically revoke (None) or replace leases under the table lock.

        Returns `(revoked_count, updated_count)`.
        """
        revoked = 0
        updated = 0
        with self._lock:
            for key in list(self._leases.keys()):
                current = self._leases[key]
                replacement = transform(current)
                if replacement is None:
                    del self._leases[key]
                    revoked += 1
                elif replacement != current:
                    self._leases[key] = replacement
                    updated += 1
        return revoked, updated

    def clear(self) -> None:
        with self._lock:
            self._leases.clear()


class UpstreamDNSResolver:
    """Deterministic in-memory upstream DNS zone store for offline operation and testing."""

    def __init__(self, initial_records: Optional[Iterable[DNSRecord]] = None) -> None:
        self._lock = threading.RLock()
        self._records: dict[str, list[DNSRecord]] = {}
        if initial_records is not None:
            for rec in initial_records:
                self._insert(rec)

    def _insert(self, record: DNSRecord) -> None:
        bucket = self._records.setdefault(record.domain, [])
        if record not in bucket:
            bucket.append(record)

    def add_record(
        self,
        domain: str,
        ip: str,
        ttl: int = 60,
        qtype: Optional[str] = None,
    ) -> DNSRecord:
        ip_obj = parse_ip_strict(ip)
        inferred_qtype = qtype if qtype is not None else ("A" if ip_obj.version == 4 else "AAAA")
        rec = DNSRecord(domain=domain, qtype=inferred_qtype, ip=str(ip_obj), ttl=ttl)
        with self._lock:
            self._insert(rec)
        return rec

    def set_records(self, domain: str, records: Iterable[tuple[str, int]]) -> tuple[DNSRecord, ...]:
        """Atomically replace all DNS records for `domain` (e.g., to simulate rebinding)."""
        norm_domain = normalize_hostname(domain)
        built: list[DNSRecord] = []
        for ip_raw, ttl in records:
            ip_obj = parse_ip_strict(ip_raw)
            qtype = "A" if ip_obj.version == 4 else "AAAA"
            built.append(DNSRecord(domain=norm_domain, qtype=qtype, ip=str(ip_obj), ttl=ttl))
        with self._lock:
            self._records[norm_domain] = built
        return tuple(built)

    def remove_domain(self, domain: str) -> None:
        norm_domain = normalize_hostname(domain)
        with self._lock:
            self._records.pop(norm_domain, None)

    def query(self, domain: str, qtype: str = "A") -> tuple[bool, tuple[DNSRecord, ...]]:
        """Return (domain_exists, matching_qtype_records)."""
        norm_domain = normalize_hostname(domain)
        norm_qtype = qtype.strip().upper()
        with self._lock:
            if norm_domain not in self._records:
                return False, ()
            matches = tuple(r for r in self._records[norm_domain] if r.qtype == norm_qtype)
            return True, matches


def _combine_rule_scope(rules: Sequence[SandboxRule]) -> tuple[frozenset[str], tuple[PortRange, ...]]:
    """Compute effective union of protocols and port ranges across matching allow rules."""
    if not rules:
        return SUPPORTED_PROTOCOLS, ()
    protocols: set[str] = set()
    unrestricted_ports = False
    collected_ports: list[PortRange] = []
    for rule in rules:
        protocols.update(rule.protocols)
        if not rule.port_ranges:
            unrestricted_ports = True
        else:
            collected_ports.extend(rule.port_ranges)
    merged_ports = () if unrestricted_ports else normalize_port_ranges(collected_ports)
    return frozenset(protocols), merged_ports


class DNSLeaseProxy:
    """Policy-enforcing DNS proxy that couples allowed resolutions to bounded IP leases."""

    def __init__(
        self,
        engine: "EgressPolicyEngine",
        upstream: Union[UpstreamDNSResolver, Callable[[str, str], Sequence[DNSRecord]], None] = None,
        *,
        deny_rcode: DNSRCode = DNSRCode.REFUSED,
    ) -> None:
        if deny_rcode not in (DNSRCode.REFUSED, DNSRCode.NXDOMAIN):
            raise ValueError("deny_rcode must be DNSRCode.REFUSED or DNSRCode.NXDOMAIN")
        self._engine = engine
        self._upstream = upstream if upstream is not None else UpstreamDNSResolver()
        self._deny_rcode = deny_rcode

    @property
    def engine(self) -> "EgressPolicyEngine":
        return self._engine

    @property
    def upstream(self) -> Union[UpstreamDNSResolver, Callable[[str, str], Sequence[DNSRecord]]]:
        return self._upstream

    def resolve(self, qname: Any, qtype: Any = "A") -> DNSResponse:
        """Resolve `qname` under 5-tier policy + Tier-2 DNS-rebinding protection."""
        now = self._engine.clock()

        # Step 1: Fail-closed query syntax & qtype validation
        if not isinstance(qtype, str) or qtype.strip().upper() not in ("A", "AAAA"):
            reason = f"Unsupported or malformed DNS qtype {qtype!r}; only 'A' and 'AAAA' are permitted"
            qname_str = qname if isinstance(qname, str) else str(qname)
            self._record_dns_audit(
                now=now,
                verdict=Action.DENY,
                tier=Tier.TIER_5_DEFAULT,
                rule_id="dns-fail-closed-qtype",
                dst_ip=None,
                domain=qname_str,
                lease_status="rejected",
                reason=reason,
            )
            return DNSResponse(
                qname=qname_str,
                qtype=str(qtype),
                rcode=DNSRCode.FORMERR,
                answers=(),
                leases=(),
                tier=Tier.TIER_5_DEFAULT,
                rule_id="dns-fail-closed-qtype",
                reason=reason,
            )
        norm_qtype = qtype.strip().upper()

        try:
            norm_qname = normalize_hostname(qname)
        except (ValueError, TypeError) as exc:
            qname_str = qname if isinstance(qname, str) else str(qname)
            reason = f"Malformed DNS query name rejected fail-closed: {exc}"
            self._record_dns_audit(
                now=now,
                verdict=Action.DENY,
                tier=Tier.TIER_5_DEFAULT,
                rule_id="dns-fail-closed-qname",
                dst_ip=None,
                domain=qname_str,
                lease_status="rejected",
                reason=reason,
            )
            return DNSResponse(
                qname=qname_str,
                qtype=norm_qtype,
                rcode=self._deny_rcode,
                answers=(),
                leases=(),
                tier=Tier.TIER_5_DEFAULT,
                rule_id="dns-fail-closed-qname",
                reason=reason,
            )

        # Step 2: Evaluate domain against Tier 4 (deny-before-allow) and Tier 5 defaultAction
        decision = self._engine.evaluate_domain(norm_qname)
        if decision.action == Action.DENY:
            self._record_dns_audit(
                now=now,
                verdict=Action.DENY,
                tier=decision.tier,
                rule_id=decision.rule_id,
                dst_ip=None,
                domain=norm_qname,
                lease_status="denied",
                reason=decision.reason,
            )
            return DNSResponse(
                qname=norm_qname,
                qtype=norm_qtype,
                rcode=self._deny_rcode,
                answers=(),
                leases=(),
                tier=decision.tier,
                rule_id=decision.rule_id,
                reason=decision.reason,
            )

        # Step 3: Query upstream resolver
        domain_exists, records = self._lookup_upstream(norm_qname, norm_qtype)
        if not domain_exists:
            reason = f"Allowed domain {norm_qname!r} returned NXDOMAIN from upstream resolver"
            self._record_dns_audit(
                now=now,
                verdict=Action.DENY,
                tier=decision.tier,
                rule_id=decision.rule_id,
                dst_ip=None,
                domain=norm_qname,
                lease_status="nxdomain",
                reason=reason,
            )
            return DNSResponse(
                qname=norm_qname,
                qtype=norm_qtype,
                rcode=DNSRCode.NXDOMAIN,
                answers=(),
                leases=(),
                tier=decision.tier,
                rule_id=decision.rule_id,
                reason=reason,
            )

        if not records:
            reason = f"Allowed domain {norm_qname!r} has no {norm_qtype} records"
            self._record_dns_audit(
                now=now,
                verdict=Action.ALLOW,
                tier=decision.tier,
                rule_id=decision.rule_id,
                dst_ip=None,
                domain=norm_qname,
                lease_status="empty-rrset",
                reason=reason,
            )
            return DNSResponse(
                qname=norm_qname,
                qtype=norm_qtype,
                rcode=DNSRCode.NOERROR,
                answers=(),
                leases=(),
                tier=decision.tier,
                rule_id=decision.rule_id,
                reason=reason,
            )

        # Step 4: Atomic all-or-nothing Tier-2 DNS-rebinding & Tier-4 CIDR-deny validation
        validated_ip_ttls: list[tuple[IPAddress, float]] = []
        active_policy = self._engine.active_policy
        expected_version = 4 if norm_qtype == "A" else 6

        for rec in records:
            try:
                ip_obj = parse_ip_strict(rec.ip)
            except ValueError as exc:
                reason = f"Upstream returned malformed IP {rec.ip!r} for {norm_qname!r}: {exc}"
                self._record_dns_audit(
                    now=now,
                    verdict=Action.DENY,
                    tier=Tier.TIER_5_DEFAULT,
                    rule_id="dns-upstream-malformed-ip",
                    dst_ip=str(rec.ip),
                    domain=norm_qname,
                    lease_status="rejected",
                    reason=reason,
                )
                return DNSResponse(
                    qname=norm_qname,
                    qtype=norm_qtype,
                    rcode=DNSRCode.SERVFAIL,
                    answers=(),
                    leases=(),
                    tier=Tier.TIER_5_DEFAULT,
                    rule_id="dns-upstream-malformed-ip",
                    reason=reason,
                )

            if ip_obj.version != expected_version:
                reason = (
                    f"Upstream record family mismatch for {norm_qname!r}: "
                    f"qtype {norm_qtype} returned IPv{ip_obj.version} {ip_obj}"
                )
                self._record_dns_audit(
                    now=now,
                    verdict=Action.DENY,
                    tier=Tier.TIER_5_DEFAULT,
                    rule_id="dns-upstream-family-mismatch",
                    dst_ip=str(ip_obj),
                    domain=norm_qname,
                    lease_status="rejected",
                    reason=reason,
                )
                return DNSResponse(
                    qname=norm_qname,
                    qtype=norm_qtype,
                    rcode=DNSRCode.SERVFAIL,
                    answers=(),
                    leases=(),
                    tier=Tier.TIER_5_DEFAULT,
                    rule_id="dns-upstream-family-mismatch",
                    reason=reason,
                )

            tier2_violation = self._engine.platform_config.check_tier2_ip(ip_obj)
            if tier2_violation is not None:
                reason = (
                    f"DNS rebinding blocked: allowed domain {norm_qname!r} resolved to "
                    f"Tier-2 protected address {ip_obj} ({tier2_violation.rule_id}: {tier2_violation.description})"
                )
                self._record_dns_audit(
                    now=now,
                    verdict=Action.DENY,
                    tier=Tier.TIER_2_PLATFORM_DENY,
                    rule_id="tier2-deny-dns-rebinding",
                    dst_ip=str(ip_obj),
                    domain=norm_qname,
                    lease_status="rebinding-blocked",
                    reason=reason,
                )
                return DNSResponse(
                    qname=norm_qname,
                    qtype=norm_qtype,
                    rcode=DNSRCode.REFUSED,
                    answers=(),
                    leases=(),
                    tier=Tier.TIER_2_PLATFORM_DENY,
                    rule_id="tier2-deny-dns-rebinding",
                    reason=reason,
                )

            # Check full-ip (all-ports, all-protocols) Tier-4 CIDR deny rules
            for cidr_deny in active_policy.cidr_deny_rules:
                if (
                    not cidr_deny.port_ranges
                    and cidr_deny.protocols == SUPPORTED_PROTOCOLS
                    and cidr_deny.matches_ip(ip_obj)
                ):
                    reason = (
                        f"Resolved IP {ip_obj} for {norm_qname!r} is explicitly blocked by "
                        f"Tier-4 CIDR deny rule {cidr_deny.rule_id!r}"
                    )
                    self._record_dns_audit(
                        now=now,
                        verdict=Action.DENY,
                        tier=Tier.TIER_4_SANDBOX_POLICY,
                        rule_id=cidr_deny.rule_id,
                        dst_ip=str(ip_obj),
                        domain=norm_qname,
                        lease_status="cidr-denied",
                        reason=reason,
                    )
                    return DNSResponse(
                        qname=norm_qname,
                        qtype=norm_qtype,
                        rcode=DNSRCode.REFUSED,
                        answers=(),
                        leases=(),
                        tier=Tier.TIER_4_SANDBOX_POLICY,
                        rule_id=cidr_deny.rule_id,
                        reason=reason,
                    )

            validated_ip_ttls.append((ip_obj, float(rec.ttl)))

        # Step 5: Atomically commit bounded-TTL IP grants BEFORE returning DNS answer
        allowed_protocols, allowed_ports = _combine_rule_scope(decision.matching_allow_rules)
        exact_scopes = (
            tuple((r.protocols, r.port_ranges) for r in decision.matching_allow_rules)
            if decision.matching_allow_rules
            else ((allowed_protocols, allowed_ports),)
        )
        leases = self._engine.grant_table.grant_batch(
            validated_ip_ttls,
            domain=norm_qname,
            rule_id=decision.rule_id,
            protocols=allowed_protocols,
            port_ranges=allowed_ports,
            transport_scopes=exact_scopes,
            now=now,
        )

        granted_ips = ",".join(str(lease.ip) for lease in leases)
        self._record_dns_audit(
            now=now,
            verdict=Action.ALLOW,
            tier=decision.tier,
            rule_id=decision.rule_id,
            dst_ip=granted_ips,
            domain=norm_qname,
            lease_status="granted",
            reason=f"Resolved {norm_qname!r} ({norm_qtype}) -> [{granted_ips}] with {len(leases)} bounded lease(s)",
        )
        return DNSResponse(
            qname=norm_qname,
            qtype=norm_qtype,
            rcode=DNSRCode.NOERROR,
            answers=tuple(records),
            leases=leases,
            tier=decision.tier,
            rule_id=decision.rule_id,
            reason=decision.reason,
        )

    def _lookup_upstream(self, domain: str, qtype: str) -> tuple[bool, tuple[DNSRecord, ...]]:
        if isinstance(self._upstream, UpstreamDNSResolver):
            return self._upstream.query(domain, qtype)
        result = tuple(self._upstream(domain, qtype))
        return bool(result), result

    def _record_dns_audit(
        self,
        *,
        now: float,
        verdict: Action,
        tier: Tier,
        rule_id: str,
        dst_ip: Optional[str],
        domain: Optional[str],
        lease_status: str,
        reason: str,
    ) -> None:
        self._engine.audit_logger.record(
            AuditEntry(
                timestamp=now,
                event_type="dns",
                verdict=verdict,
                tier=tier,
                rule_id=rule_id,
                dst_ip=dst_ip,
                domain=domain,
                dst_port=53,
                protocol="udp",
                lease_status=lease_status,
                reason=reason,
            )
        )
