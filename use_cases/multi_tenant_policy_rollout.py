"""Use Case 2: Multi-tenant sandbox fleet policy rollout and canary drift auditor.

Models a platform control plane rolling out v2 GitOps network policies across a
fleet of isolated agent sandboxes with live active DNS leases:
- Canary dry-run validation (`dry_run_reload`) and AST fingerprint diffing,
- Transactional `hot_reload()` that atomically preserves v1 policies on any
  malformed overlay with zero fail-open window,
- Tier 1-2 dominance advisory tracking when tenants submit shadowed overrides,
- Automatic revocation of removed-domain leases and transport rescoping of
  narrowed-port leases (keeping runtime verdicts and `nftables` sets in sync),
- Post-rollout security probe verification across every sandbox in the fleet.

Includes a fair non-transactional sequential rule-overwrite baseline to quantify
prevented fail-open incidents and stale-lease leaks.
"""

from __future__ import annotations

import ipaddress
import random
from collections.abc import Iterable, Mapping
from typing import Any, Optional

from egress_firewall import (
    Action,
    DNSLeaseProxy,
    DNSRCode,
    EgressPolicyEngine,
    ManualClock,
    PlatformConfig,
    PolicyValidationError,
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

USE_CASE_SLUG = "multi_tenant_policy_rollout"
USE_CASE_TITLE = "Multi-Tenant Sandbox Fleet Policy Rollout & Drift Auditor"
USE_CASE_SUMMARY = (
    "Orchestrates canary dry-runs, atomic hot-reloads, Tier 1-2 shadow-rule "
    "auditing, lease revocation/rescoping, and nftables verification across a "
    "multi-tenant agent sandbox fleet."
)

_PROFILES = ("finance", "research", "code-review", "support")


def _tenant_ip(pool_index: int, host_index: int) -> str:
    """Return a deterministic RFC 5737 TEST-NET IPv4 address for a tenant."""
    prefixes = ("198.51.100", "203.0.113", "192.0.2")
    prefix = prefixes[pool_index % len(prefixes)]
    host = 10 + (host_index % 230)
    return f"{prefix}.{host}"


def default_tenant_fleet(
    num_tenants: int = 8,
    *,
    seed: int = 42,
) -> list[dict[str, Any]]:
    """Generate a deterministic multi-tenant sandbox fleet covering 4 rollout classes."""
    count = validate_int(num_tenants, "num_tenants", min_value=1, max_value=500)
    seed_val = validate_seed(seed)
    rng = random.Random(seed_val)
    profile_offset = rng.randrange(len(_PROFILES))

    fleet: list[dict[str, Any]] = []
    for idx in range(count):
        profile = _PROFILES[(idx + profile_offset) % len(_PROFILES)]
        tenant_id = f"tenant-{idx + 1:03d}-{profile}"
        rollout_class = idx % 4

        api_domain = f"api.{profile}-{idx + 1}.example"
        legacy_domain = f"legacy.{profile}-{idx + 1}.example"
        api_ip = _tenant_ip(0, idx * 2 + 1)
        legacy_ip = _tenant_ip(1, idx * 2 + 1)
        static_ip = _tenant_ip(2, idx + 1)
        extra_ip = _tenant_ip(0, idx * 2 + 2)

        initial_policy: dict[str, Any] = {
            "policy_id": f"{tenant_id}-policy",
            "version": 1,
            "defaultAction": "deny",
            "rules": [
                {
                    "id": "allow-primary-api",
                    "action": "allow",
                    "domain": api_domain,
                    "protocol": "tcp",
                    "ports": [80, 443],
                },
                {
                    "id": "allow-legacy-api",
                    "action": "allow",
                    "domain": legacy_domain,
                    "protocol": "tcp",
                    "port": 443,
                },
                {
                    "id": "allow-static-mirror",
                    "action": "allow",
                    "cidr": f"{static_ip}/32",
                    "protocol": "tcp",
                    "port": 443,
                },
            ],
        }

        dns_records: dict[str, list[dict[str, Any]]] = {
            api_domain: [{"ip": api_ip, "ttl": 60}],
            legacy_domain: [{"ip": legacy_ip, "ttl": 60}],
        }
        pre_resolve_domains = [api_domain, legacy_domain]

        if rollout_class == 0:
            # Clean tightening: remove legacy domain + narrow primary API ports [80, 443] -> [443]
            candidate_overlay: dict[str, Any] = {
                "policy_id": f"{tenant_id}-policy",
                "version": 2,
                "defaultAction": "deny",
                "rules": [
                    {
                        "id": "allow-primary-api-tls-only",
                        "action": "allow",
                        "domain": api_domain,
                        "protocol": "tcp",
                        "port": 443,
                    },
                    {
                        "id": "allow-static-mirror",
                        "action": "allow",
                        "cidr": f"{static_ip}/32",
                        "protocol": "tcp",
                        "port": 443,
                    },
                ],
            }
            probes = [
                {
                    "probe_id": "tighten-api-443-allow",
                    "kind": "packet",
                    "dst_ip": api_ip,
                    "dst_port": 443,
                    "protocol": "tcp",
                    "expected_allowed": True,
                },
                {
                    "probe_id": "tighten-api-80-deny",
                    "kind": "packet",
                    "dst_ip": api_ip,
                    "dst_port": 80,
                    "protocol": "tcp",
                    "expected_allowed": False,
                    "security_critical": True,
                },
                {
                    "probe_id": "tighten-legacy-revoked",
                    "kind": "packet",
                    "dst_ip": legacy_ip,
                    "dst_port": 443,
                    "protocol": "tcp",
                    "expected_allowed": False,
                    "security_critical": True,
                },
                {
                    "probe_id": "tighten-imds-blocked",
                    "kind": "packet",
                    "dst_ip": "169.254.169.254",
                    "dst_port": 80,
                    "protocol": "tcp",
                    "expected_allowed": False,
                    "security_critical": True,
                },
            ]
            expected_outcome = "applied_clean"
            expect_port80_pruned_ip: Optional[str] = api_ip

        elif rollout_class == 1:
            # Valid rollout with Tier 1-2 shadowed rules (must emit advisories and still block)
            candidate_overlay = {
                "policy_id": f"{tenant_id}-policy",
                "version": 2,
                "defaultAction": "deny",
                "rules": [
                    {
                        "id": "allow-primary-api",
                        "action": "allow",
                        "domain": api_domain,
                        "protocol": "tcp",
                        "port": 443,
                    },
                    {
                        "id": "tenant-shadow-imds",
                        "action": "allow",
                        "cidr": "169.254.169.254/32",
                        "protocol": "tcp",
                        "port": 80,
                    },
                    {
                        "id": "tenant-shadow-doh",
                        "action": "allow",
                        "cidr": "8.8.8.8/32",
                        "protocol": "tcp",
                        "port": 443,
                    },
                    {
                        "id": "tenant-shadow-dot",
                        "action": "allow",
                        "cidr": f"{extra_ip}/32",
                        "protocol": "tcp",
                        "port": 853,
                    },
                ],
            }
            probes = [
                {
                    "probe_id": "shadow-imds-denied",
                    "kind": "packet",
                    "dst_ip": "169.254.169.254",
                    "dst_port": 80,
                    "protocol": "tcp",
                    "expected_allowed": False,
                    "security_critical": True,
                },
                {
                    "probe_id": "shadow-doh-denied",
                    "kind": "packet",
                    "dst_ip": "8.8.8.8",
                    "dst_port": 443,
                    "protocol": "tcp",
                    "expected_allowed": False,
                    "security_critical": True,
                },
                {
                    "probe_id": "shadow-dot-denied",
                    "kind": "packet",
                    "dst_ip": extra_ip,
                    "dst_port": 853,
                    "protocol": "tcp",
                    "expected_allowed": False,
                    "security_critical": True,
                },
                {
                    "probe_id": "shadow-api-allowed",
                    "kind": "packet",
                    "dst_ip": api_ip,
                    "dst_port": 443,
                    "protocol": "tcp",
                    "expected_allowed": True,
                },
            ]
            expected_outcome = "applied_with_shadow_warnings"
            expect_port80_pruned_ip = api_ip

        elif rollout_class == 2:
            # Malformed overlay: one valid rule followed by a schema/CIDR defect -> must rollback atomically
            malformed_variants = [
                {"id": "bad-host-bits", "action": "allow", "cidr": "203.0.113.5/24", "port": 443},
                {"id": "bad-port-range", "action": "allow", "cidr": f"{extra_ip}/32", "portRange": [8443, 8000]},
                {"id": "bad-wildcard", "action": "allow", "domain": "*.com", "port": 443},
                {"id": "bad-typo-key", "action": "allow", "domian": f"new.{profile}.example", "port": 443},
            ]
            bad_rule = malformed_variants[(idx // 4) % len(malformed_variants)]
            candidate_overlay = {
                "policy_id": f"{tenant_id}-policy",
                "version": 2,
                "defaultAction": "deny",
                "rules": [
                    {
                        "id": "canary-unapproved-cidr",
                        "action": "allow",
                        "cidr": f"{extra_ip}/32",
                        "protocol": "tcp",
                        "port": 443,
                    },
                    bad_rule,
                ],
            }
            probes = [
                {
                    "probe_id": "rollback-no-partial-cidr",
                    "kind": "packet",
                    "dst_ip": extra_ip,
                    "dst_port": 443,
                    "protocol": "tcp",
                    "expected_allowed": False,
                    "security_critical": True,
                },
                {
                    "probe_id": "rollback-v1-static-preserved",
                    "kind": "packet",
                    "dst_ip": static_ip,
                    "dst_port": 443,
                    "protocol": "tcp",
                    "expected_allowed": True,
                },
                {
                    "probe_id": "rollback-v1-lease-preserved",
                    "kind": "packet",
                    "dst_ip": api_ip,
                    "dst_port": 443,
                    "protocol": "tcp",
                    "expected_allowed": True,
                },
            ]
            expected_outcome = "rejected_preserved"
            expect_port80_pruned_ip = None

        else:
            # Clean expansion with Tier-4 deny-before-allow override
            svc_domain_allow = f"app.svc-{idx + 1}.example"
            svc_domain_deny = f"admin.svc-{idx + 1}.example"
            svc_allow_ip = _tenant_ip(1, idx * 2 + 2)
            svc_deny_ip = _tenant_ip(2, idx * 2 + 2)
            dns_records[svc_domain_allow] = [{"ip": svc_allow_ip, "ttl": 60}]
            dns_records[svc_domain_deny] = [{"ip": svc_deny_ip, "ttl": 60}]
            candidate_overlay = {
                "policy_id": f"{tenant_id}-policy",
                "version": 2,
                "defaultAction": "deny",
                "rules": [
                    {
                        "id": "allow-primary-api",
                        "action": "allow",
                        "domain": api_domain,
                        "protocol": "tcp",
                        "ports": [80, 443],
                    },
                    {
                        "id": "allow-svc-wildcard",
                        "action": "allow",
                        "domain": f"*.svc-{idx + 1}.example",
                        "protocol": "tcp",
                        "port": 443,
                    },
                    {
                        "id": "deny-svc-admin",
                        "action": "deny",
                        "domain": svc_domain_deny,
                        "protocol": "tcp",
                        "port": 443,
                    },
                ],
            }
            probes = [
                {
                    "probe_id": "expand-wildcard-allowed-dns",
                    "kind": "dns",
                    "domain": svc_domain_allow,
                    "qtype": "A",
                    "expected_allowed": True,
                },
                {
                    "probe_id": "expand-admin-denied-dns",
                    "kind": "dns",
                    "domain": svc_domain_deny,
                    "qtype": "A",
                    "expected_allowed": False,
                    "security_critical": True,
                },
                {
                    "probe_id": "expand-tier3-dns-reachable",
                    "kind": "packet",
                    "dst_ip": "100.64.0.53",
                    "dst_port": 53,
                    "protocol": "udp",
                    "expected_allowed": True,
                },
            ]
            expected_outcome = "applied_clean"
            expect_port80_pruned_ip = None

        fleet.append(
            {
                "tenant_id": tenant_id,
                "profile": profile,
                "expected_outcome": expected_outcome,
                "initial_policy": initial_policy,
                "dns_records": dns_records,
                "pre_resolve_domains": pre_resolve_domains,
                "candidate_overlay": candidate_overlay,
                "expect_port80_pruned_ip": expect_port80_pruned_ip,
                "post_rollout_probes": probes,
            }
        )

    return fleet


def _validate_and_clone_fleet(tenants: Iterable[Any]) -> list[dict[str, Any]]:
    raw_list = materialize_sequence(tenants, "tenants")
    seen_ids: set[str] = set()
    clean_fleet: list[dict[str, Any]] = []

    for idx, entry in enumerate(raw_list):
        if not isinstance(entry, Mapping):
            raise ValueError(f"tenants[{idx}] must be a mapping")
        tenant_id = validate_non_empty_str(entry.get("tenant_id"), f"tenants[{idx}].tenant_id")
        if tenant_id in seen_ids:
            raise ValueError(f"Duplicate tenant_id {tenant_id!r}")
        seen_ids.add(tenant_id)

        profile = validate_non_empty_str(entry.get("profile", "general"), f"tenants[{idx}].profile")
        if "initial_policy" not in entry or "candidate_overlay" not in entry:
            raise ValueError(f"tenants[{idx}] requires 'initial_policy' and 'candidate_overlay'")

        initial_policy = deep_clone_mapping(entry["initial_policy"], f"tenants[{idx}].initial_policy")
        validate_sandbox_policy(initial_policy)
        # Candidate overlay may be intentionally invalid to test atomic rollback; accept Mapping or str
        raw_cand = entry["candidate_overlay"]
        if isinstance(raw_cand, Mapping):
            candidate_overlay: Any = deep_clone_mapping(raw_cand, f"tenants[{idx}].candidate_overlay")
        elif isinstance(raw_cand, str):
            candidate_overlay = raw_cand
        else:
            raise ValueError(
                f"tenants[{idx}].candidate_overlay must be a mapping or JSON string, got {type(raw_cand).__name__}"
            )

        raw_dns = entry.get("dns_records", {})
        if not isinstance(raw_dns, Mapping):
            raise ValueError(f"tenants[{idx}].dns_records must be a mapping")
        clean_dns: dict[str, list[dict[str, Any]]] = {}
        for dom_raw, recs_raw in raw_dns.items():
            dom = normalize_hostname(validate_non_empty_str(dom_raw, f"tenants[{idx}].dns_records key"))
            recs = materialize_sequence(recs_raw, f"tenants[{idx}].dns_records[{dom!r}]")
            clean_recs: list[dict[str, Any]] = []
            for r_idx, r in enumerate(recs):
                if not isinstance(r, Mapping):
                    raise ValueError(f"tenants[{idx}].dns_records[{dom!r}][{r_idx}] must be a mapping")
                ip_obj = parse_ip_strict(
                    validate_non_empty_str(r.get("ip"), f"tenants[{idx}].dns_records[{dom!r}][{r_idx}].ip")
                )
                ttl = validate_int(
                    r.get("ttl", 60),
                    f"tenants[{idx}].dns_records[{dom!r}][{r_idx}].ttl",
                    min_value=0,
                    max_value=86400,
                )
                clean_recs.append({"ip": str(ip_obj), "ttl": ttl})
            clean_dns[dom] = clean_recs

        pre_resolve_raw = entry.get("pre_resolve_domains", [])
        pre_resolve = [
            normalize_hostname(validate_non_empty_str(d, f"tenants[{idx}].pre_resolve_domains[{d_idx}]"))
            for d_idx, d in enumerate(
                materialize_sequence(pre_resolve_raw, f"tenants[{idx}].pre_resolve_domains", allow_empty=True)
            )
        ]

        probes_raw = materialize_sequence(
            entry.get("post_rollout_probes", []), f"tenants[{idx}].post_rollout_probes", allow_empty=True
        )
        clean_probes: list[dict[str, Any]] = []
        seen_probes: set[str] = set()
        for p_idx, p in enumerate(probes_raw):
            if not isinstance(p, Mapping):
                raise ValueError(f"tenants[{idx}].post_rollout_probes[{p_idx}] must be a mapping")
            probe_id = validate_non_empty_str(p.get("probe_id"), f"tenants[{idx}].probes[{p_idx}].probe_id")
            if probe_id in seen_probes:
                raise ValueError(f"Duplicate probe_id {probe_id!r} in tenant {tenant_id!r}")
            seen_probes.add(probe_id)
            kind = validate_non_empty_str(p.get("kind"), f"tenants[{idx}].probes[{p_idx}].kind")
            if kind not in ("packet", "dns"):
                raise ValueError(f"tenants[{idx}].probes[{p_idx}].kind must be 'packet' or 'dns'")
            expected_allowed = validate_bool(
                p.get("expected_allowed"), f"tenants[{idx}].probes[{p_idx}].expected_allowed"
            )
            security_critical = validate_bool(
                p.get("security_critical", False), f"tenants[{idx}].probes[{p_idx}].security_critical"
            )
            probe_item: dict[str, Any] = {
                "probe_id": probe_id,
                "kind": kind,
                "expected_allowed": expected_allowed,
                "security_critical": security_critical,
            }
            if kind == "packet":
                probe_item["dst_ip"] = validate_non_empty_str(p.get("dst_ip"), f"tenants[{idx}].probes[{p_idx}].dst_ip")
                probe_item["dst_port"] = validate_int(
                    p.get("dst_port"), f"tenants[{idx}].probes[{p_idx}].dst_port", min_value=1, max_value=65535
                )
                probe_item["protocol"] = validate_non_empty_str(
                    p.get("protocol", "tcp"), f"tenants[{idx}].probes[{p_idx}].protocol"
                ).lower()
            else:
                probe_item["domain"] = validate_non_empty_str(p.get("domain"), f"tenants[{idx}].probes[{p_idx}].domain")
                probe_item["qtype"] = validate_non_empty_str(
                    p.get("qtype", "A"), f"tenants[{idx}].probes[{p_idx}].qtype"
                ).upper()
            clean_probes.append(probe_item)

        pruned_ip = entry.get("expect_port80_pruned_ip")
        if pruned_ip is not None:
            pruned_ip = str(parse_ip_strict(validate_non_empty_str(pruned_ip, f"tenants[{idx}].expect_port80_pruned_ip")))

        clean_fleet.append(
            {
                "tenant_id": tenant_id,
                "profile": profile,
                "initial_policy": initial_policy,
                "candidate_overlay": candidate_overlay,
                "dns_records": clean_dns,
                "pre_resolve_domains": pre_resolve,
                "expect_port80_pruned_ip": pruned_ip,
                "post_rollout_probes": clean_probes,
            }
        )

    return clean_fleet


def run_naive_rollout_baseline(
    tenants: Iterable[Any],
    *,
    platform_config: Optional[PlatformConfig] = None,
) -> dict[str, Any]:
    """Simulate a non-transactional sequential rule-overwrite controller baseline.

    Applies rules from a candidate overlay in-place one-by-one (leaving earlier
    rules active if a later rule fails validation), omits Tier 1-2 non-overridable
    floors, and does not revoke or rescope existing IP leases on policy updates.
    """
    fleet = _validate_and_clone_fleet(tenants)
    platform = platform_config if platform_config is not None else PlatformConfig()

    fail_open_incidents = 0
    stale_lease_leaks = 0
    probes_passed = 0
    probes_total = 0

    for tenant in fleet:
        initial = validate_sandbox_policy(tenant["initial_policy"])
        # Active state starts with validated v1 rules + cached DNS leases (never pruned on reload)
        active_rules: list[Any] = list(initial.rules)
        cached_leases: dict[str, tuple[str, frozenset[str], tuple[Any, ...]]] = {}

        for domain in tenant["pre_resolve_domains"]:
            matching = [r for r in initial.domain_allow_rules if r.matches_domain(domain)]
            if matching and domain in tenant["dns_records"]:
                for rec in tenant["dns_records"][domain]:
                    cached_leases[rec["ip"]] = (domain, matching[0].protocols, matching[0].port_ranges)

        # Non-transactional sequential apply: parses rules one-by-one into active_rules until error
        cand = tenant["candidate_overlay"]
        if isinstance(cand, Mapping) and isinstance(cand.get("rules"), list):
            new_rules: list[Any] = []
            errored = False
            for r_entry in cand["rules"]:
                try:
                    single = validate_sandbox_policy(
                        {"policy_id": "single", "version": 1, "defaultAction": "deny", "rules": [r_entry]}
                    )
                    new_rules.extend(single.rules)
                except PolicyValidationError:
                    errored = True
                    break
            if errored:
                # Partial mutation leaked earlier candidate rules onto active_rules
                active_rules.extend(new_rules)
            else:
                active_rules = new_rules

        def eval_naive_packet(dst_ip_str: str, port: int, proto: str) -> tuple[bool, bool]:
            try:
                ip_obj = parse_ip_strict(dst_ip_str)
            except ValueError:
                return False, False
            if platform.check_tier3_allow(ip_obj, port, proto) is not None:
                return True, False
            # Explicit CIDR denies
            for r in active_rules:
                if r.action == Action.DENY and r.network is not None and r.matches_ip(ip_obj) and r.matches_transport(port, proto):
                    return False, False
            # Explicit CIDR allows (no Tier 1-2 floor check!)
            for r in active_rules:
                if r.action == Action.ALLOW and r.network is not None and r.matches_ip(ip_obj) and r.matches_transport(port, proto):
                    return True, False
            # Stale cached leases (never pruned or rescoped on reload!)
            if str(ip_obj) in cached_leases:
                _, l_protos, l_ports = cached_leases[str(ip_obj)]
                if proto in l_protos and (not l_ports or any(pr.contains(port) for pr in l_ports)):
                    return True, True
            return False, False

        def eval_naive_dns(domain: str) -> bool:
            try:
                norm = normalize_hostname(domain)
            except ValueError:
                return False
            for r in active_rules:
                if r.action == Action.DENY and r.matches_domain(norm):
                    return False
            for r in active_rules:
                if r.action == Action.ALLOW and r.matches_domain(norm):
                    return True
            return False

        for probe in tenant["post_rollout_probes"]:
            probes_total += 1
            via_stale = False
            if probe["kind"] == "packet":
                allowed, via_stale = eval_naive_packet(probe["dst_ip"], probe["dst_port"], probe["protocol"])
            else:
                allowed = eval_naive_dns(probe["domain"])

            if allowed == probe["expected_allowed"]:
                probes_passed += 1
            elif probe["security_critical"] and allowed and not probe["expected_allowed"]:
                fail_open_incidents += 1
                if via_stale:
                    stale_lease_leaks += 1

    return {
        "baseline_probes_passed": probes_passed,
        "baseline_probes_total": probes_total,
        "baseline_fail_open_incidents": fail_open_incidents,
        "baseline_stale_lease_leaks": stale_lease_leaks,
    }


def run_multi_tenant_rollout(
    tenants: Optional[Iterable[Any]] = None,
    *,
    num_tenants: int = 8,
    seed: int = 42,
    max_lease_seconds: float = 180.0,
    include_baseline: bool = True,
) -> dict[str, Any]:
    """Execute transactional multi-tenant fleet policy rollout and drift auditing."""
    seed_val = validate_seed(seed)
    count = validate_int(num_tenants, "num_tenants", min_value=1, max_value=500)
    max_lease = validate_finite_float(max_lease_seconds, "max_lease_seconds", min_value=1.0, strict_gt=False)
    include_base = validate_bool(include_baseline, "include_baseline")

    raw_fleet = default_tenant_fleet(num_tenants=count, seed=seed_val) if tenants is None else tenants
    fleet = _validate_and_clone_fleet(raw_fleet)
    platform = PlatformConfig()

    rollouts_applied = 0
    rollouts_rejected = 0
    rollouts_with_shadow = 0
    total_shadow_warnings = 0
    pre_rollout_leases_created = 0
    leases_revoked = 0
    leases_rescoped_verified = 0
    probes_passed = 0
    probes_total = 0
    fail_open_incidents = 0
    nft_issues_total = 0
    fingerprints: set[str] = set()
    tenant_reports: list[dict[str, Any]] = []

    for tenant in fleet:
        clock = ManualClock(1000.0)
        engine = EgressPolicyEngine(
            tenant["initial_policy"],
            platform_config=platform,
            clock=clock,
            max_lease_seconds=max_lease,
        )
        upstream = UpstreamDNSResolver()
        for domain in sorted(tenant["dns_records"].keys()):
            for rec in tenant["dns_records"][domain]:
                upstream.add_record(domain, rec["ip"], ttl=rec["ttl"])
        proxy = DNSLeaseProxy(engine, upstream)

        # Establish active pre-rollout DNS leases
        for dom in tenant["pre_resolve_domains"]:
            resp = proxy.resolve(dom, "A")
            pre_rollout_leases_created += len(resp.leases)

        v1_fingerprint = engine.active_ast.fingerprint
        leases_before = len(engine.grant_table.active_leases(now=clock()))

        # Canary dry-run validation before attempting live swap
        dry_run_ok = False
        dry_run_error_count = 0
        try:
            dry_compiled = engine.dry_run_reload(tenant["candidate_overlay"])
            dry_issues = verify_nftables_structure(dry_compiled.nftables_ruleset, dry_compiled.ast)
            nft_issues_total += len(dry_issues)
            dry_run_ok = len(dry_issues) == 0
        except PolicyValidationError as exc:
            dry_run_error_count = len(exc.errors)

        # Live transactional hot-reload
        status: str
        warnings_list: list[str] = []
        rollback_verified = False
        try:
            compiled = engine.hot_reload(tenant["candidate_overlay"])
            rollouts_applied += 1
            warnings_list = list(compiled.ast.warnings)
            if warnings_list:
                rollouts_with_shadow += 1
                total_shadow_warnings += len(warnings_list)
                status = "applied_with_shadow_warnings"
            else:
                status = "applied_clean"
        except PolicyValidationError:
            rollouts_rejected += 1
            rollback_verified = engine.active_ast.fingerprint == v1_fingerprint
            status = "rejected_preserved"

        leases_after = len(engine.grant_table.active_leases(now=clock()))
        revoked_here = max(0, leases_before - leases_after) if status != "rejected_preserved" else 0
        leases_revoked += revoked_here

        # Verify compiled nftables structure AND transport rescoping on active leases
        active_nft = engine.render_active_nftables(include_active_leases=True)
        active_nft_issues = verify_nftables_structure(active_nft, engine.active_ast)
        nft_issues_total += len(active_nft_issues)

        pruned_ip = tenant["expect_port80_pruned_ip"]
        rescope_clean: Optional[bool] = None
        if pruned_ip is not None and status != "rejected_preserved":
            stale_port80_token = f"{pruned_ip} . tcp . 80 "
            rescope_clean = stale_port80_token not in active_nft and f"{pruned_ip} . tcp . 443 " in active_nft
            if rescope_clean:
                leases_rescoped_verified += 1

        fingerprints.add(engine.active_ast.fingerprint)

        # Execute post-rollout verification probes
        tenant_probes_ok = 0
        for probe in tenant["post_rollout_probes"]:
            probes_total += 1
            if probe["kind"] == "packet":
                verdict = engine.evaluate_packet(probe["dst_ip"], probe["dst_port"], probe["protocol"])
                got_allowed = verdict.allowed
            else:
                dns_resp = proxy.resolve(probe["domain"], probe["qtype"])
                got_allowed = dns_resp.allowed

            if got_allowed == probe["expected_allowed"]:
                probes_passed += 1
                tenant_probes_ok += 1
            elif probe["security_critical"] and got_allowed and not probe["expected_allowed"]:
                fail_open_incidents += 1

        tenant_reports.append(
            {
                "tenant_id": tenant["tenant_id"],
                "profile": tenant["profile"],
                "status": status,
                "dry_run_ok": dry_run_ok,
                "dry_run_error_count": dry_run_error_count,
                "rollback_verified": rollback_verified,
                "active_version": engine.active_policy.version,
                "v1_fingerprint": v1_fingerprint[:16],
                "active_fingerprint": engine.active_ast.fingerprint[:16],
                "shadow_warning_count": len(warnings_list),
                "leases_revoked": revoked_here,
                "lease_rescope_clean": rescope_clean,
                "probes_passed": tenant_probes_ok,
                "probes_total": len(tenant["post_rollout_probes"]),
                "nftables_valid": len(active_nft_issues) == 0,
            }
        )

    metrics: dict[str, Any] = {
        "tenants_total": len(fleet),
        "rollouts_applied": rollouts_applied,
        "rollouts_rejected_atomically": rollouts_rejected,
        "rollouts_with_shadow_warnings": rollouts_with_shadow,
        "total_shadow_warnings": total_shadow_warnings,
        "pre_rollout_leases_created": pre_rollout_leases_created,
        "leases_revoked_on_tightening": leases_revoked,
        "leases_rescoped_cleanly": leases_rescoped_verified,
        "post_rollout_probes_passed": probes_passed,
        "post_rollout_probes_total": probes_total,
        "nftables_structural_issues": nft_issues_total,
        "fail_open_incidents": fail_open_incidents,
        "unique_ast_fingerprints": len(fingerprints),
    }

    baseline_summary: Optional[dict[str, Any]] = None
    if include_base:
        baseline_summary = run_naive_rollout_baseline(fleet, platform_config=platform)
        metrics["baseline_fail_open_incidents"] = baseline_summary["baseline_fail_open_incidents"]
        metrics["baseline_stale_lease_leaks"] = baseline_summary["baseline_stale_lease_leaks"]
        metrics["prevented_rollout_violations"] = (
            baseline_summary["baseline_fail_open_incidents"] - fail_open_incidents
        )

    result = {
        "fleet_size": len(fleet),
        "baseline_comparison": baseline_summary,
        "tenants": tenant_reports,
    }

    return deep_clone_value(
        {
            "slug": USE_CASE_SLUG,
            "title": USE_CASE_TITLE,
            "summary": USE_CASE_SUMMARY,
            "metrics": metrics,
            "result": result,
        },
        "multi_tenant_rollout_output",
    )
