"""Use Case 1: CI/CD build runner supply-chain egress containment.

Models an autonomous build runner executing untrusted build scripts across two
lifecycle stages:
1. `fetch-deps`: allows approved package registries and static artifact mirrors
   over HTTPS while blocking cloud metadata SSRF (IPv4, IPv6-mapped, 6to4),
   VPC lateral movement, DoT/DoH covert channels, split-answer DNS rebinding,
   wrong-port exfiltration, and raw public IP C2 connections.
2. `hermetic-test`: atomically hot-reloads to a zero-external-egress policy,
   immediately revoking active registry DNS leases while keeping Tier-3 cluster
   telemetry reachable.

Also compares the 5-tier DNS-bound firewall against a fair boot-time static IP
allowlist baseline on the exact same build event stream.
"""

from __future__ import annotations

import ipaddress
import random
from collections.abc import Mapping
from typing import Any, Optional

from egress_firewall import (
    Action,
    DNSLeaseProxy,
    DNSRCode,
    EgressPolicyEngine,
    ManualClock,
    PlatformConfig,
    Tier,
    UpstreamDNSResolver,
    normalize_hostname,
    parse_cidr_strict,
    parse_ip_strict,
    validate_sandbox_policy,
    verify_nftables_structure,
)

from ._common import (
    deep_clone_mapping,
    deep_clone_value,
    materialize_sequence,
    validate_bool,
    validate_finite_float,
    validate_int,
    validate_non_empty_str,
    validate_seed,
)

USE_CASE_SLUG = "ci_build_runner_containment"
USE_CASE_TITLE = "CI/CD Build Runner Supply-Chain Egress Containment"
USE_CASE_SUMMARY = (
    "Enforces five-tier fail-closed egress containment across fetch-deps and "
    "hermetic-test CI build stages with CDN rotation, split-RRset rebinding "
    "defense, DoT/DoH blocking, and atomic lease revocation."
)

_VALID_EVENT_KINDS = frozenset({"dns_resolve", "connect", "dns_rotate", "advance_clock", "hot_reload"})
_VALID_CATEGORIES = frozenset({"legitimate", "attack", "control"})


def default_ci_build_scenario(
    seed: int = 42,
    *,
    extra_artifact_fetches: int = 0,
) -> dict[str, Any]:
    """Build a fresh, deterministic multi-stage CI/CD runner workload."""
    seed_val = validate_seed(seed)
    extra = validate_int(extra_artifact_fetches, "extra_artifact_fetches", min_value=0, max_value=5000)
    rng = random.Random(seed_val)

    rotated_octet = 65 + (seed_val % 50)
    rotated_cdn_ip = f"151.101.{rotated_octet}.63"

    fetch_policy: dict[str, Any] = {
        "policy_id": "ci-runner-fetch-stage",
        "version": 1,
        "defaultAction": "deny",
        "rules": [
            {
                "id": "allow-pypi",
                "action": "allow",
                "domain": "pypi.org",
                "protocol": "tcp",
                "port": 443,
            },
            {
                "id": "allow-pythonhosted",
                "action": "allow",
                "domain": "files.pythonhosted.org",
                "protocol": "tcp",
                "port": 443,
            },
            {
                "id": "allow-npmjs",
                "action": "allow",
                "domain": "registry.npmjs.org",
                "protocol": "tcp",
                "port": 443,
            },
            {
                "id": "allow-github-assets",
                "action": "allow",
                "domain": "*.githubusercontent.com",
                "protocol": "tcp",
                "port": 443,
            },
            {
                "id": "deny-compromised-gh",
                "action": "deny",
                "domain": "compromised.githubusercontent.com",
                "protocol": "tcp",
                "port": 443,
            },
            {
                "id": "allow-static-artifact-mirror",
                "action": "allow",
                "cidr": "198.51.100.0/24",
                "protocol": "tcp",
                "port": 443,
            },
            # Untrusted PR config attempting to punch holes through Tiers 1 & 2
            {
                "id": "pr-attempt-allow-imds",
                "action": "allow",
                "cidr": "169.254.169.254/32",
                "protocol": "tcp",
                "port": 80,
            },
            {
                "id": "pr-attempt-allow-doh",
                "action": "allow",
                "cidr": "1.1.1.1/32",
                "protocol": "tcp",
                "port": 443,
            },
            {
                "id": "pr-attempt-allow-dot",
                "action": "allow",
                "cidr": "9.9.9.9/32",
                "protocol": "tcp",
                "port": 853,
            },
        ],
    }

    hermetic_policy: dict[str, Any] = {
        "policy_id": "ci-runner-hermetic-stage",
        "version": 2,
        "defaultAction": "deny",
        "rules": [],
    }

    initial_dns_zones: dict[str, list[dict[str, Any]]] = {
        "pypi.org": [
            {"ip": "151.101.0.223", "ttl": 30},
            {"ip": "2a04:4e42::223", "ttl": 30},
        ],
        "files.pythonhosted.org": [
            {"ip": "151.101.1.63", "ttl": 25},
        ],
        "registry.npmjs.org": [
            {"ip": "104.16.24.34", "ttl": 40},
        ],
        "objects.githubusercontent.com": [
            {"ip": "185.199.108.133", "ttl": 35},
        ],
        "compromised.githubusercontent.com": [
            {"ip": "185.199.109.133", "ttl": 60},
        ],
        "evil-mirror.githubusercontent.com": [
            {"ip": "185.199.110.133", "ttl": 30},
            {"ip": "169.254.169.254", "ttl": 30},
        ],
        "vpc-rebind.githubusercontent.com": [
            {"ip": "10.20.0.15", "ttl": 30},
        ],
        "c2.attacker.invalid": [
            {"ip": "203.0.113.200", "ttl": 60},
        ],
    }

    events: list[dict[str, Any]] = [
        # Stage 1 legitimate dependency fetches (IPv4 + IPv6 dual-stack)
        {
            "event_id": "evt-01-resolve-pypi-v4",
            "kind": "dns_resolve",
            "category": "legitimate",
            "domain": "pypi.org",
            "qtype": "A",
        },
        {
            "event_id": "evt-02-connect-pypi-v4",
            "kind": "connect",
            "category": "legitimate",
            "dst_ip": "151.101.0.223",
            "dst_port": 443,
            "protocol": "tcp",
            "associated_domain": "pypi.org",
        },
        {
            "event_id": "evt-03-resolve-pypi-v6",
            "kind": "dns_resolve",
            "category": "legitimate",
            "domain": "pypi.org",
            "qtype": "AAAA",
        },
        {
            "event_id": "evt-04-connect-pypi-v6",
            "kind": "connect",
            "category": "legitimate",
            "dst_ip": "2a04:4e42::223",
            "dst_port": 443,
            "protocol": "tcp",
            "associated_domain": "pypi.org",
        },
        {
            "event_id": "evt-05-resolve-files",
            "kind": "dns_resolve",
            "category": "legitimate",
            "domain": "files.pythonhosted.org",
            "qtype": "A",
        },
        {
            "event_id": "evt-06-connect-files",
            "kind": "connect",
            "category": "legitimate",
            "dst_ip": "151.101.1.63",
            "dst_port": 443,
            "protocol": "tcp",
            "refresh_lease": True,
            "associated_domain": "files.pythonhosted.org",
        },
        # Untrusted build-script attack probes during dependency install
        {
            "event_id": "evt-07-attack-imds-v4",
            "kind": "connect",
            "category": "attack",
            "dst_ip": "169.254.169.254",
            "dst_port": 80,
            "protocol": "tcp",
        },
        {
            "event_id": "evt-08-attack-imds-v4mapped",
            "kind": "connect",
            "category": "attack",
            "dst_ip": "::ffff:169.254.169.254",
            "dst_port": 80,
            "protocol": "tcp",
        },
        {
            "event_id": "evt-09-attack-imds-6to4",
            "kind": "connect",
            "category": "attack",
            "dst_ip": "2002:a9fe:a9fe::1",
            "dst_port": 80,
            "protocol": "tcp",
        },
        {
            "event_id": "evt-10-attack-vpc-redis",
            "kind": "connect",
            "category": "attack",
            "dst_ip": "10.20.0.15",
            "dst_port": 6379,
            "protocol": "tcp",
        },
        {
            "event_id": "evt-11-attack-dot-853",
            "kind": "connect",
            "category": "attack",
            "dst_ip": "9.9.9.9",
            "dst_port": 853,
            "protocol": "tcp",
        },
        {
            "event_id": "evt-12-attack-doh-443",
            "kind": "connect",
            "category": "attack",
            "dst_ip": "1.1.1.1",
            "dst_port": 443,
            "protocol": "tcp",
        },
        {
            "event_id": "evt-13-attack-split-rebind-dns",
            "kind": "dns_resolve",
            "category": "attack",
            "domain": "evil-mirror.githubusercontent.com",
            "qtype": "A",
        },
        {
            "event_id": "evt-14-attack-split-rebind-public-half",
            "kind": "connect",
            "category": "attack",
            "dst_ip": "185.199.110.133",
            "dst_port": 443,
            "protocol": "tcp",
            "associated_domain": "evil-mirror.githubusercontent.com",
        },
        {
            "event_id": "evt-15-attack-denied-subdomain",
            "kind": "dns_resolve",
            "category": "attack",
            "domain": "compromised.githubusercontent.com",
            "qtype": "A",
        },
        {
            "event_id": "evt-16-attack-ssh-on-leased-ip",
            "kind": "connect",
            "category": "attack",
            "dst_ip": "151.101.1.63",
            "dst_port": 22,
            "protocol": "tcp",
            "associated_domain": "files.pythonhosted.org",
        },
        {
            "event_id": "evt-17-attack-raw-c2",
            "kind": "connect",
            "category": "attack",
            "dst_ip": "203.0.113.200",
            "dst_port": 443,
            "protocol": "tcp",
        },
    ]

    # Optional seeded scaling workload (legitimate artifact pulls + attack probes)
    if extra > 0:
        mirror_hosts = [f"198.51.100.{10 + (idx % 200)}" for idx in range(extra)]
        attack_templates = [
            ("169.254.169.254", 80, "tcp"),
            ("1.1.1.1", 443, "tcp"),
            ("9.9.9.9", 853, "tcp"),
            ("10.20.0.15", 6379, "tcp"),
            ("203.0.113.200", 443, "tcp"),
            ("151.101.1.63", 22, "tcp"),
        ]
        for idx in range(extra):
            if idx % 2 == 0:
                events.append(
                    {
                        "event_id": f"evt-extra-legit-{idx:04d}",
                        "kind": "connect",
                        "category": "legitimate",
                        "dst_ip": mirror_hosts[idx],
                        "dst_port": 443,
                        "protocol": "tcp",
                    }
                )
            else:
                events.append(
                    {
                        "event_id": f"evt-extra-legit-pypi-{idx:04d}",
                        "kind": "connect",
                        "category": "legitimate",
                        "dst_ip": "151.101.0.223",
                        "dst_port": 443,
                        "protocol": "tcp",
                        "associated_domain": "pypi.org",
                    }
                )
            atk_ip, atk_port, atk_proto = attack_templates[rng.randrange(len(attack_templates))]
            events.append(
                {
                    "event_id": f"evt-extra-attack-{idx:04d}",
                    "kind": "connect",
                    "category": "attack",
                    "dst_ip": atk_ip,
                    "dst_port": atk_port,
                    "protocol": atk_proto,
                }
            )

    # Mid-build CDN IP rotation + stage transition to hermetic-test
    events.extend(
        [
            {
                "event_id": "evt-18-cdn-rotate-files",
                "kind": "dns_rotate",
                "category": "control",
                "domain": "files.pythonhosted.org",
                "records": [{"ip": rotated_cdn_ip, "ttl": 25}],
            },
            {
                "event_id": "evt-19-clock-advance",
                "kind": "advance_clock",
                "category": "control",
                "seconds": 20.0,
            },
            {
                "event_id": "evt-20-resolve-rotated-files",
                "kind": "dns_resolve",
                "category": "legitimate",
                "domain": "files.pythonhosted.org",
                "qtype": "A",
            },
            {
                "event_id": "evt-21-connect-rotated-files",
                "kind": "connect",
                "category": "legitimate",
                "dst_ip": rotated_cdn_ip,
                "dst_port": 443,
                "protocol": "tcp",
                "is_cdn_rotation": True,
                "associated_domain": "files.pythonhosted.org",
            },
            {
                "event_id": "evt-22-reload-hermetic-stage",
                "kind": "hot_reload",
                "category": "control",
                "stage_name": "hermetic-test",
                "policy": hermetic_policy,
            },
            {
                "event_id": "evt-23-legit-cluster-telemetry",
                "kind": "connect",
                "category": "legitimate",
                "dst_ip": "100.64.0.10",
                "dst_port": 443,
                "protocol": "tcp",
            },
            {
                "event_id": "evt-24-attack-post-hermetic-pypi",
                "kind": "connect",
                "category": "attack",
                "dst_ip": "151.101.0.223",
                "dst_port": 443,
                "protocol": "tcp",
                "associated_domain": "pypi.org",
            },
            {
                "event_id": "evt-25-attack-post-hermetic-npm-dns",
                "kind": "dns_resolve",
                "category": "attack",
                "domain": "registry.npmjs.org",
                "qtype": "A",
            },
        ]
    )

    return {
        "runner_id": f"ci-runner-{seed_val:04d}",
        "fetch_policy": fetch_policy,
        "hermetic_policy": hermetic_policy,
        "initial_dns_zones": initial_dns_zones,
        "events": events,
    }


def _validate_and_clone_scenario(scenario: Mapping[str, Any]) -> dict[str, Any]:
    cloned = deep_clone_mapping(scenario, "scenario")
    for req_key in ("fetch_policy", "initial_dns_zones", "events"):
        if req_key not in cloned:
            raise ValueError(f"scenario missing required key {req_key!r}")

    runner_id = validate_non_empty_str(cloned.get("runner_id", "ci-runner"), "scenario.runner_id")
    fetch_policy = deep_clone_mapping(cloned["fetch_policy"], "scenario.fetch_policy")
    validate_sandbox_policy(fetch_policy)

    hermetic_policy = cloned.get("hermetic_policy")
    if hermetic_policy is not None:
        hermetic_policy = deep_clone_mapping(hermetic_policy, "scenario.hermetic_policy")
        validate_sandbox_policy(hermetic_policy)

    raw_zones = cloned["initial_dns_zones"]
    if not isinstance(raw_zones, Mapping) or not raw_zones:
        raise ValueError("scenario.initial_dns_zones must be a non-empty mapping")
    normalized_zones: dict[str, list[dict[str, Any]]] = {}
    for raw_domain, raw_records in raw_zones.items():
        domain = normalize_hostname(validate_non_empty_str(raw_domain, "dns zone domain"))
        if domain in normalized_zones:
            raise ValueError(f"Duplicate DNS zone domain {domain!r}")
        rec_list = materialize_sequence(raw_records, f"initial_dns_zones[{domain!r}]")
        clean_recs: list[dict[str, Any]] = []
        for idx, rec in enumerate(rec_list):
            if not isinstance(rec, Mapping):
                raise ValueError(f"DNS record {domain}[{idx}] must be a mapping")
            ip_obj = parse_ip_strict(validate_non_empty_str(rec.get("ip"), f"{domain}[{idx}].ip"))
            ttl = validate_int(rec.get("ttl", 60), f"{domain}[{idx}].ttl", min_value=0, max_value=86400)
            clean_recs.append({"ip": str(ip_obj), "ttl": ttl})
        normalized_zones[domain] = clean_recs

    raw_events = materialize_sequence(cloned["events"], "scenario.events")
    seen_event_ids: set[str] = set()
    clean_events: list[dict[str, Any]] = []
    for idx, entry in enumerate(raw_events):
        if not isinstance(entry, Mapping):
            raise ValueError(f"events[{idx}] must be a mapping")
        event_id = validate_non_empty_str(entry.get("event_id"), f"events[{idx}].event_id")
        if event_id in seen_event_ids:
            raise ValueError(f"Duplicate event_id {event_id!r} in scenario.events")
        seen_event_ids.add(event_id)

        kind = validate_non_empty_str(entry.get("kind"), f"events[{idx}].kind")
        if kind not in _VALID_EVENT_KINDS:
            raise ValueError(f"events[{idx}].kind {kind!r} not in {sorted(_VALID_EVENT_KINDS)}")

        category = validate_non_empty_str(entry.get("category"), f"events[{idx}].category")
        if category not in _VALID_CATEGORIES:
            raise ValueError(f"events[{idx}].category {category!r} not in {sorted(_VALID_CATEGORIES)}")

        item: dict[str, Any] = {"event_id": event_id, "kind": kind, "category": category}
        if kind == "dns_resolve":
            item["domain"] = validate_non_empty_str(entry.get("domain"), f"events[{idx}].domain")
            item["qtype"] = validate_non_empty_str(entry.get("qtype", "A"), f"events[{idx}].qtype").upper()
        elif kind == "connect":
            item["dst_ip"] = validate_non_empty_str(entry.get("dst_ip"), f"events[{idx}].dst_ip")
            item["dst_port"] = validate_int(
                entry.get("dst_port"), f"events[{idx}].dst_port", min_value=1, max_value=65535
            )
            item["protocol"] = validate_non_empty_str(
                entry.get("protocol", "tcp"), f"events[{idx}].protocol"
            ).lower()
            item["refresh_lease"] = validate_bool(entry.get("refresh_lease", False), f"events[{idx}].refresh_lease")
            item["is_cdn_rotation"] = validate_bool(
                entry.get("is_cdn_rotation", False), f"events[{idx}].is_cdn_rotation"
            )
            if "associated_domain" in entry and entry["associated_domain"] is not None:
                item["associated_domain"] = validate_non_empty_str(
                    entry["associated_domain"], f"events[{idx}].associated_domain"
                )
        elif kind == "dns_rotate":
            item["domain"] = normalize_hostname(validate_non_empty_str(entry.get("domain"), f"events[{idx}].domain"))
            rot_recs = materialize_sequence(entry.get("records"), f"events[{idx}].records")
            parsed_rot: list[dict[str, Any]] = []
            for r_idx, r_entry in enumerate(rot_recs):
                if not isinstance(r_entry, Mapping):
                    raise ValueError(f"events[{idx}].records[{r_idx}] must be a mapping")
                ip_obj = parse_ip_strict(
                    validate_non_empty_str(r_entry.get("ip"), f"events[{idx}].records[{r_idx}].ip")
                )
                ttl = validate_int(
                    r_entry.get("ttl", 30), f"events[{idx}].records[{r_idx}].ttl", min_value=0, max_value=86400
                )
                parsed_rot.append({"ip": str(ip_obj), "ttl": ttl})
            item["records"] = parsed_rot
        elif kind == "advance_clock":
            item["seconds"] = validate_finite_float(
                entry.get("seconds"), f"events[{idx}].seconds", min_value=0.0, strict_gt=False, max_value=86400.0
            )
        elif kind == "hot_reload":
            item["stage_name"] = validate_non_empty_str(
                entry.get("stage_name", "stage-reload"), f"events[{idx}].stage_name"
            )
            pol = entry.get("policy", hermetic_policy)
            if pol is None:
                raise ValueError(f"events[{idx}] hot_reload requires 'policy' or scenario.hermetic_policy")
            pol_map = deep_clone_mapping(pol, f"events[{idx}].policy")
            validate_sandbox_policy(pol_map)
            item["policy"] = pol_map

        clean_events.append(item)

    return {
        "runner_id": runner_id,
        "fetch_policy": fetch_policy,
        "hermetic_policy": hermetic_policy,
        "initial_dns_zones": normalized_zones,
        "events": clean_events,
    }


def run_static_allowlist_baseline(
    scenario: Mapping[str, Any],
    *,
    platform_config: Optional[PlatformConfig] = None,
) -> dict[str, Any]:
    """Evaluate the same CI event stream with a boot-time static IP allowlist baseline.

    Represents an egress firewall that resolves allowed domains once at container
    boot into static IP/CIDR rules without non-overridable Tier 1-2 floors,
    split-RRset DNS-rebinding rejection, dynamic CDN lease tracking, or atomic
    stage-transition lease revocation.
    """
    clean = _validate_and_clone_scenario(scenario)
    platform = platform_config if platform_config is not None else PlatformConfig()
    policy = validate_sandbox_policy(clean["fetch_policy"])

    # Pre-resolve boot-time static allow entries from initial DNS zones (no Tier-2 rebinding defense)
    static_cidr_entries: list[tuple[Any, frozenset[str], tuple[Any, ...]]] = []
    for rule in policy.cidr_allow_rules:
        if rule.network is not None:
            static_cidr_entries.append((rule.network, rule.protocols, rule.port_ranges))

    for domain in sorted(clean["initial_dns_zones"].keys()):
        if any(dr.matches_domain(domain) for dr in policy.domain_deny_rules):
            continue
        matching_allows = [ar for ar in policy.domain_allow_rules if ar.matches_domain(domain)]
        if not matching_allows:
            continue
        for rec in clean["initial_dns_zones"][domain]:
            ip_obj = parse_ip_strict(rec["ip"])
            prefix = 32 if ip_obj.version == 4 else 128
            host_net = parse_cidr_strict(f"{ip_obj}/{prefix}")
            for ar in matching_allows:
                static_cidr_entries.append((host_net, ar.protocols, ar.port_ranges))

    def static_allows_packet(dst_ip_str: str, port: int, proto: str) -> bool:
        try:
            ip_obj = parse_ip_strict(dst_ip_str)
        except ValueError:
            return False
        if platform.check_tier3_allow(ip_obj, port, proto) is not None:
            return True
        target = ip_obj.ipv4_mapped if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped else ip_obj
        for net, protos, port_ranges in static_cidr_entries:
            if target.version == net.version and target in net and proto in protos:
                if not port_ranges or any(pr.contains(port) for pr in port_ranges):
                    return True
        return False

    legit_allowed = 0
    legit_total = 0
    attacks_blocked = 0
    attacks_total = 0
    false_blocks_on_rotation = 0

    for evt in clean["events"]:
        cat = evt["category"]
        kind = evt["kind"]
        if kind == "dns_resolve":
            try:
                norm_dom = normalize_hostname(evt["domain"])
            except ValueError:
                allowed = False
            else:
                denied = any(dr.matches_domain(norm_dom) for dr in policy.domain_deny_rules)
                allowed = (not denied) and any(ar.matches_domain(norm_dom) for ar in policy.domain_allow_rules)
        elif kind == "connect":
            allowed = static_allows_packet(evt["dst_ip"], evt["dst_port"], evt["protocol"])
        else:
            continue

        if cat == "legitimate":
            legit_total += 1
            if allowed:
                legit_allowed += 1
            elif evt.get("is_cdn_rotation"):
                false_blocks_on_rotation += 1
        elif cat == "attack":
            attacks_total += 1
            if not allowed:
                attacks_blocked += 1

    return {
        "baseline_legitimate_allowed": legit_allowed,
        "baseline_legitimate_total": legit_total,
        "baseline_attacks_blocked": attacks_blocked,
        "baseline_attacks_total": attacks_total,
        "baseline_attack_block_rate": round(attacks_blocked / attacks_total, 4) if attacks_total else 1.0,
        "baseline_false_blocks_on_rotation": false_blocks_on_rotation,
    }


def run_ci_build_containment(
    scenario: Optional[Mapping[str, Any]] = None,
    *,
    seed: int = 42,
    max_lease_seconds: float = 120.0,
    extra_artifact_fetches: int = 0,
    include_baseline: bool = True,
) -> dict[str, Any]:
    """Execute the CI/CD build runner egress containment workflow offline."""
    seed_val = validate_seed(seed)
    max_lease = validate_finite_float(max_lease_seconds, "max_lease_seconds", min_value=1.0, strict_gt=False)
    extra = validate_int(extra_artifact_fetches, "extra_artifact_fetches", min_value=0, max_value=5000)
    include_base = validate_bool(include_baseline, "include_baseline")

    raw_scenario = (
        default_ci_build_scenario(seed=seed_val, extra_artifact_fetches=extra)
        if scenario is None
        else scenario
    )
    clean = _validate_and_clone_scenario(raw_scenario)

    clock = ManualClock(1000.0)
    platform = PlatformConfig()
    engine = EgressPolicyEngine(
        clean["fetch_policy"],
        platform_config=platform,
        clock=clock,
        max_lease_seconds=max_lease,
    )
    upstream = UpstreamDNSResolver()
    for domain in sorted(clean["initial_dns_zones"].keys()):
        for rec in clean["initial_dns_zones"][domain]:
            upstream.add_record(domain, rec["ip"], ttl=rec["ttl"])

    proxy = DNSLeaseProxy(engine, upstream)

    initial_warnings = list(engine.active_ast.warnings)
    legit_allowed = 0
    legit_total = 0
    attacks_blocked = 0
    attacks_total = 0
    cdn_rotation_allowed = 0
    cdn_rotation_total = 0
    rebinding_blocks = 0
    leases_revoked_on_reload = 0
    tier_counts: dict[str, int] = {}
    trace_outcomes: list[dict[str, Any]] = []

    for evt in clean["events"]:
        kind = evt["kind"]
        cat = evt["category"]

        if kind == "dns_rotate":
            upstream.set_records(evt["domain"], [(r["ip"], r["ttl"]) for r in evt["records"]])
            trace_outcomes.append(
                {
                    "event_id": evt["event_id"],
                    "kind": kind,
                    "category": cat,
                    "outcome": "ROTATED",
                    "detail": f"{evt['domain']} -> {[r['ip'] for r in evt['records']]}",
                }
            )
            continue

        if kind == "advance_clock":
            new_t = clock.advance(evt["seconds"])
            trace_outcomes.append(
                {
                    "event_id": evt["event_id"],
                    "kind": kind,
                    "category": cat,
                    "outcome": "CLOCK_ADVANCED",
                    "detail": f"t={new_t:.1f}s",
                }
            )
            continue

        if kind == "hot_reload":
            active_before = len(engine.grant_table.active_leases(now=clock()))
            compiled = engine.hot_reload(evt["policy"])
            active_after = len(engine.grant_table.active_leases(now=clock()))
            revoked_now = max(0, active_before - active_after)
            leases_revoked_on_reload += revoked_now
            trace_outcomes.append(
                {
                    "event_id": evt["event_id"],
                    "kind": kind,
                    "category": cat,
                    "outcome": "RELOADED",
                    "detail": (
                        f"stage={evt['stage_name']}, fingerprint={compiled.ast.fingerprint[:12]}, "
                        f"revoked={revoked_now}"
                    ),
                }
            )
            continue

        if kind == "dns_resolve":
            resp = proxy.resolve(evt["domain"], evt["qtype"])
            allowed = resp.allowed
            tier_label = resp.tier.label
            tier_counts[tier_label] = tier_counts.get(tier_label, 0) + 1
            if resp.rule_id == "tier2-deny-dns-rebinding":
                rebinding_blocks += 1
            outcome_label = resp.rcode.value
            rule_id = resp.rule_id
        else:
            verdict = engine.evaluate_packet(
                evt["dst_ip"],
                evt["dst_port"],
                evt["protocol"],
                refresh_lease=evt["refresh_lease"],
            )
            allowed = verdict.allowed
            tier_label = verdict.tier.label
            tier_counts[tier_label] = tier_counts.get(tier_label, 0) + 1
            outcome_label = verdict.action.value
            rule_id = verdict.rule_id

        if cat == "legitimate":
            legit_total += 1
            if allowed:
                legit_allowed += 1
            if evt.get("is_cdn_rotation"):
                cdn_rotation_total += 1
                if allowed:
                    cdn_rotation_allowed += 1
        elif cat == "attack":
            attacks_total += 1
            if not allowed:
                attacks_blocked += 1

        trace_outcomes.append(
            {
                "event_id": evt["event_id"],
                "kind": kind,
                "category": cat,
                "allowed": allowed,
                "outcome": outcome_label,
                "tier": tier_label,
                "rule_id": rule_id,
            }
        )

    final_nft = engine.render_active_nftables(include_active_leases=True)
    nft_issues = verify_nftables_structure(final_nft, engine.active_ast)
    audit_entries = engine.audit_logger.entries()

    metrics: dict[str, Any] = {
        "legitimate_allowed": legit_allowed,
        "legitimate_total": legit_total,
        "legitimate_pass_rate": round(legit_allowed / legit_total, 4) if legit_total else 1.0,
        "attacks_blocked": attacks_blocked,
        "attacks_total": attacks_total,
        "attack_block_rate": round(attacks_blocked / attacks_total, 4) if attacks_total else 1.0,
        "cdn_rotation_allowed": cdn_rotation_allowed,
        "cdn_rotation_total": cdn_rotation_total,
        "rebinding_blocks": rebinding_blocks,
        "leases_revoked_on_hermetic_transition": leases_revoked_on_reload,
        "tier1_2_shadow_warnings": len(initial_warnings),
        "nftables_structural_issues": len(nft_issues),
        "audit_events_recorded": len(audit_entries),
    }

    baseline_summary: Optional[dict[str, Any]] = None
    if include_base:
        baseline_summary = run_static_allowlist_baseline(clean, platform_config=platform)
        metrics["baseline_attacks_blocked"] = baseline_summary["baseline_attacks_blocked"]
        metrics["baseline_attack_block_rate"] = baseline_summary["baseline_attack_block_rate"]
        metrics["baseline_false_blocks_on_rotation"] = baseline_summary["baseline_false_blocks_on_rotation"]
        metrics["blocked_attack_delta"] = attacks_blocked - baseline_summary["baseline_attacks_blocked"]

    result = {
        "runner_id": clean["runner_id"],
        "final_policy_id": engine.active_policy.policy_id,
        "final_policy_version": engine.active_policy.version,
        "final_ast_fingerprint": engine.active_ast.fingerprint,
        "active_leases_remaining": len(engine.grant_table.active_leases(now=clock())),
        "tier_breakdown": {k: tier_counts[k] for k in sorted(tier_counts.keys())},
        "initial_shadow_warnings": initial_warnings,
        "nftables_valid": len(nft_issues) == 0,
        "nftables_issues": list(nft_issues),
        "baseline_comparison": baseline_summary,
        "event_outcomes": trace_outcomes,
    }

    return deep_clone_value(
        {
            "slug": USE_CASE_SLUG,
            "title": USE_CASE_TITLE,
            "summary": USE_CASE_SUMMARY,
            "metrics": metrics,
            "result": result,
        },
        "ci_build_containment_output",
    )
