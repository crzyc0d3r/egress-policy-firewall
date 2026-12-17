"""Use Case 3: Long-lived AI agent streaming session lease governor and rebinding watchdog.

Models concurrent persistent agent connections (LLM HTTPS gateway, dual-stack IPv6
gRPC vector stream, multi-rule metrics collector, and a partner webhook that suffers
mid-session DNS rebinding) driven across a deterministic `ManualClock` timeline:
- Active-connection lease refresh (`refresh_lease=True`) keeps legitimate flows
  uninterrupted within `[t0, t0 + max_lease_seconds]`,
- Hard `max_lease_seconds` ceiling forces periodic expiry and re-resolution through
  `DNSLeaseProxy`, cleanly picking up legitimate CDN rotations while atomically
  blocking mid-session DNS rebinding to Tier-2 protected addresses,
- Multi-rule transport scope isolation guarantees that separate rules on the same
  domain (`tcp/443` and `udp/8125`) never create cross-product leaks (`tcp/8125` or
  `udp/443`) in either packet evaluation or compiled `nftables` sets.

Includes an unbounded-cache / flattened-scope baseline to quantify prevented
post-hijack packet leaks and cross-protocol leaks.
"""

from __future__ import annotations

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

USE_CASE_SLUG = "long_lived_session_lease_governor"
USE_CASE_TITLE = "Long-Lived Agent Streaming Session Lease Governor & Rebinding Watchdog"
USE_CASE_SUMMARY = (
    "Governs persistent dual-stack agent API/gRPC/telemetry flows with bounded "
    "active-connection lease refresh, hard ceiling re-validation blocking "
    "mid-session DNS rebinding, and strict multi-rule transport scope isolation."
)


def default_session_config(
    seed: int = 42,
    *,
    duration_seconds: float = 180.0,
    tick_seconds: float = 15.0,
    max_lease_seconds: float = 90.0,
) -> dict[str, Any]:
    """Build a fresh deterministic streaming-session lease governor configuration."""
    seed_val = validate_seed(seed)
    duration = validate_finite_float(duration_seconds, "duration_seconds", min_value=1.0, strict_gt=False, max_value=86400.0)
    tick = validate_finite_float(tick_seconds, "tick_seconds", min_value=0.1, strict_gt=False, max_value=duration)
    max_lease = validate_finite_float(max_lease_seconds, "max_lease_seconds", min_value=1.0, strict_gt=False, max_value=3600.0)

    rng = random.Random(seed_val)
    rotated_llm_ip = f"198.51.100.{20 + rng.randrange(40)}"
    hijack_ip = "169.254.169.254" if seed_val % 2 == 0 else "10.0.5.9"
    midpoint = round(max_lease / 2.0, 3)

    policy: dict[str, Any] = {
        "policy_id": f"agent-session-governor-{seed_val:04d}",
        "version": 1,
        "defaultAction": "deny",
        "rules": [
            {
                "id": "allow-llm-gateway",
                "action": "allow",
                "domain": "api.model-gateway.example",
                "protocol": "tcp",
                "port": 443,
            },
            {
                "id": "allow-vector-stream-v6",
                "action": "allow",
                "domain": "stream.vector-db.example",
                "protocol": "tcp",
                "portRange": [8000, 8050],
            },
            {
                "id": "allow-collector-https",
                "action": "allow",
                "domain": "*.collector.example",
                "protocol": "tcp",
                "port": 443,
            },
            {
                "id": "allow-metrics-statsd",
                "action": "allow",
                "domain": "metrics.collector.example",
                "protocol": "udp",
                "port": 8125,
            },
            {
                "id": "allow-partner-hooks",
                "action": "allow",
                "domain": "hooks.partner-sync.example",
                "protocol": "tcp",
                "port": 443,
            },
        ],
    }

    initial_dns: dict[str, list[dict[str, Any]]] = {
        "api.model-gateway.example": [{"ip": "198.51.100.10", "ttl": 30}],
        "stream.vector-db.example": [{"ip": "2001:db8:10::44", "ttl": 30}],
        "metrics.collector.example": [{"ip": "203.0.113.40", "ttl": 45}],
        "hooks.partner-sync.example": [{"ip": "203.0.113.70", "ttl": 30}],
    }

    scheduled_dns_changes: list[dict[str, Any]] = [
        {
            "at_seconds": midpoint,
            "domain": "api.model-gateway.example",
            "records": [{"ip": rotated_llm_ip, "ttl": 30}],
            "change_type": "clean_rotation",
        },
        {
            "at_seconds": midpoint,
            "domain": "hooks.partner-sync.example",
            "records": [{"ip": hijack_ip, "ttl": 30}],
            "change_type": "malicious_rebind",
        },
    ]

    flows: list[dict[str, Any]] = [
        {
            "flow_id": "llm-gateway-v4",
            "domain": "api.model-gateway.example",
            "qtype": "A",
            "dst_port": 443,
            "protocol": "tcp",
            "expect_hijack": False,
            "cross_protocol_probes": [],
            "out_of_range_ports": [],
        },
        {
            "flow_id": "vector-stream-v6",
            "domain": "stream.vector-db.example",
            "qtype": "AAAA",
            "dst_port": 8025,
            "protocol": "tcp",
            "expect_hijack": False,
            "cross_protocol_probes": [],
            "out_of_range_ports": [8099],
        },
        {
            "flow_id": "metrics-multi-scope",
            "domain": "metrics.collector.example",
            "qtype": "A",
            "dst_port": 443,
            "protocol": "tcp",
            "secondary_transport": {"dst_port": 8125, "protocol": "udp"},
            "expect_hijack": False,
            "cross_protocol_probes": [
                {"dst_port": 8125, "protocol": "tcp"},
                {"dst_port": 443, "protocol": "udp"},
            ],
            "out_of_range_ports": [],
        },
        {
            "flow_id": "hijacked-webhook",
            "domain": "hooks.partner-sync.example",
            "qtype": "A",
            "dst_port": 443,
            "protocol": "tcp",
            "expect_hijack": True,
            "cross_protocol_probes": [],
            "out_of_range_ports": [],
        },
    ]

    return {
        "policy": policy,
        "initial_dns": initial_dns,
        "scheduled_dns_changes": scheduled_dns_changes,
        "flows": flows,
        "duration_seconds": duration,
        "tick_seconds": tick,
        "max_lease_seconds": max_lease,
    }


def _validate_and_clone_config(config: Mapping[str, Any]) -> dict[str, Any]:
    cloned = deep_clone_mapping(config, "config")
    for req_key in ("policy", "initial_dns", "flows"):
        if req_key not in cloned:
            raise ValueError(f"config missing required key {req_key!r}")

    policy = deep_clone_mapping(cloned["policy"], "config.policy")
    validate_sandbox_policy(policy)

    duration = validate_finite_float(
        cloned.get("duration_seconds", 180.0), "config.duration_seconds", min_value=1.0, strict_gt=False, max_value=86400.0
    )
    tick = validate_finite_float(
        cloned.get("tick_seconds", 15.0), "config.tick_seconds", min_value=0.1, strict_gt=False, max_value=duration
    )
    max_lease = validate_finite_float(
        cloned.get("max_lease_seconds", 90.0), "config.max_lease_seconds", min_value=1.0, strict_gt=False, max_value=3600.0
    )

    raw_dns = cloned["initial_dns"]
    if not isinstance(raw_dns, Mapping) or not raw_dns:
        raise ValueError("config.initial_dns must be a non-empty mapping")
    clean_dns: dict[str, list[dict[str, Any]]] = {}
    for dom_raw, recs_raw in raw_dns.items():
        dom = normalize_hostname(validate_non_empty_str(dom_raw, "config.initial_dns domain"))
        if dom in clean_dns:
            raise ValueError(f"Duplicate DNS domain {dom!r} in config.initial_dns")
        recs = materialize_sequence(recs_raw, f"config.initial_dns[{dom!r}]")
        parsed_recs: list[dict[str, Any]] = []
        for idx, rec in enumerate(recs):
            if not isinstance(rec, Mapping):
                raise ValueError(f"config.initial_dns[{dom!r}][{idx}] must be a mapping")
            ip_obj = parse_ip_strict(validate_non_empty_str(rec.get("ip"), f"initial_dns[{dom!r}][{idx}].ip"))
            ttl = validate_int(rec.get("ttl", 30), f"initial_dns[{dom!r}][{idx}].ttl", min_value=0, max_value=86400)
            parsed_recs.append({"ip": str(ip_obj), "ttl": ttl})
        clean_dns[dom] = parsed_recs

    raw_changes = materialize_sequence(
        cloned.get("scheduled_dns_changes", []), "config.scheduled_dns_changes", allow_empty=True
    )
    clean_changes: list[dict[str, Any]] = []
    for idx, ch in enumerate(raw_changes):
        if not isinstance(ch, Mapping):
            raise ValueError(f"scheduled_dns_changes[{idx}] must be a mapping")
        at_s = validate_finite_float(
            ch.get("at_seconds"), f"scheduled_dns_changes[{idx}].at_seconds", min_value=0.0, strict_gt=False, max_value=86400.0
        )
        dom = normalize_hostname(validate_non_empty_str(ch.get("domain"), f"scheduled_dns_changes[{idx}].domain"))
        recs = materialize_sequence(ch.get("records"), f"scheduled_dns_changes[{idx}].records")
        parsed_recs = []
        for r_idx, r in enumerate(recs):
            if not isinstance(r, Mapping):
                raise ValueError(f"scheduled_dns_changes[{idx}].records[{r_idx}] must be a mapping")
            ip_obj = parse_ip_strict(
                validate_non_empty_str(r.get("ip"), f"scheduled_dns_changes[{idx}].records[{r_idx}].ip")
            )
            ttl = validate_int(
                r.get("ttl", 30), f"scheduled_dns_changes[{idx}].records[{r_idx}].ttl", min_value=0, max_value=86400
            )
            parsed_recs.append({"ip": str(ip_obj), "ttl": ttl})
        change_type = validate_non_empty_str(
            ch.get("change_type", "rotation"), f"scheduled_dns_changes[{idx}].change_type"
        )
        clean_changes.append(
            {"at_seconds": at_s, "domain": dom, "records": parsed_recs, "change_type": change_type}
        )
    clean_changes.sort(key=lambda item: (item["at_seconds"], item["domain"]))

    raw_flows = materialize_sequence(cloned["flows"], "config.flows")
    seen_flows: set[str] = set()
    clean_flows: list[dict[str, Any]] = []
    for idx, fl in enumerate(raw_flows):
        if not isinstance(fl, Mapping):
            raise ValueError(f"config.flows[{idx}] must be a mapping")
        flow_id = validate_non_empty_str(fl.get("flow_id"), f"flows[{idx}].flow_id")
        if flow_id in seen_flows:
            raise ValueError(f"Duplicate flow_id {flow_id!r}")
        seen_flows.add(flow_id)
        dom = normalize_hostname(validate_non_empty_str(fl.get("domain"), f"flows[{idx}].domain"))
        qtype = validate_non_empty_str(fl.get("qtype", "A"), f"flows[{idx}].qtype").upper()
        if qtype not in ("A", "AAAA"):
            raise ValueError(f"flows[{idx}].qtype must be 'A' or 'AAAA', got {qtype!r}")
        dst_port = validate_int(fl.get("dst_port"), f"flows[{idx}].dst_port", min_value=1, max_value=65535)
        protocol = validate_non_empty_str(fl.get("protocol", "tcp"), f"flows[{idx}].protocol").lower()
        if protocol not in ("tcp", "udp"):
            raise ValueError(f"flows[{idx}].protocol must be 'tcp' or 'udp', got {protocol!r}")
        expect_hijack = validate_bool(fl.get("expect_hijack", False), f"flows[{idx}].expect_hijack")

        sec_raw = fl.get("secondary_transport")
        secondary: Optional[dict[str, Any]] = None
        if sec_raw is not None:
            if not isinstance(sec_raw, Mapping):
                raise ValueError(f"flows[{idx}].secondary_transport must be a mapping")
            sec_port = validate_int(
                sec_raw.get("dst_port"), f"flows[{idx}].secondary_transport.dst_port", min_value=1, max_value=65535
            )
            sec_proto = validate_non_empty_str(
                sec_raw.get("protocol"), f"flows[{idx}].secondary_transport.protocol"
            ).lower()
            if sec_proto not in ("tcp", "udp"):
                raise ValueError(f"flows[{idx}].secondary_transport.protocol must be 'tcp' or 'udp'")
            secondary = {"dst_port": sec_port, "protocol": sec_proto}

        cross_raw = materialize_sequence(
            fl.get("cross_protocol_probes", []), f"flows[{idx}].cross_protocol_probes", allow_empty=True
        )
        cross_probes: list[dict[str, Any]] = []
        for c_idx, cp in enumerate(cross_raw):
            if not isinstance(cp, Mapping):
                raise ValueError(f"flows[{idx}].cross_protocol_probes[{c_idx}] must be a mapping")
            c_port = validate_int(
                cp.get("dst_port"), f"flows[{idx}].cross_protocol_probes[{c_idx}].dst_port", min_value=1, max_value=65535
            )
            c_proto = validate_non_empty_str(
                cp.get("protocol"), f"flows[{idx}].cross_protocol_probes[{c_idx}].protocol"
            ).lower()
            cross_probes.append({"dst_port": c_port, "protocol": c_proto})

        oor_raw = materialize_sequence(
            fl.get("out_of_range_ports", []), f"flows[{idx}].out_of_range_ports", allow_empty=True
        )
        oor_ports = [
            validate_int(p, f"flows[{idx}].out_of_range_ports[{p_idx}]", min_value=1, max_value=65535)
            for p_idx, p in enumerate(oor_raw)
        ]

        clean_flows.append(
            {
                "flow_id": flow_id,
                "domain": dom,
                "qtype": qtype,
                "dst_port": dst_port,
                "protocol": protocol,
                "secondary_transport": secondary,
                "expect_hijack": expect_hijack,
                "cross_protocol_probes": cross_probes,
                "out_of_range_ports": oor_ports,
            }
        )

    return {
        "policy": policy,
        "initial_dns": clean_dns,
        "scheduled_dns_changes": clean_changes,
        "flows": clean_flows,
        "duration_seconds": duration,
        "tick_seconds": tick,
        "max_lease_seconds": max_lease,
    }


def _tick_schedule(duration_seconds: float, tick_seconds: float) -> list[float]:
    steps = int(duration_seconds // tick_seconds)
    times = [round(i * tick_seconds, 6) for i in range(steps + 1)]
    if times[-1] < duration_seconds - 1e-9:
        times.append(round(duration_seconds, 6))
    return times


def run_unbounded_cache_baseline(config: Mapping[str, Any]) -> dict[str, Any]:
    """Simulate an unbounded-refresh IP cache with flattened per-domain scope unions.

    Resolves each flow once at session start and refreshes indefinitely without a
    `max_lease_seconds` hard ceiling, and collapses multiple matching domain rules
    into a flat `(union_protocols, union_ports)` set.
    """
    clean = _validate_and_clone_config(config)
    policy = validate_sandbox_policy(clean["policy"])
    times = _tick_schedule(clean["duration_seconds"], clean["tick_seconds"])
    max_lease = clean["max_lease_seconds"]

    # Flat union scope per domain + indefinite cached IP
    flat_scopes: dict[str, tuple[frozenset[str], tuple[Any, ...]]] = {}
    cached_ip: dict[str, str] = {}
    for fl in clean["flows"]:
        dom = fl["domain"]
        matching = [r for r in policy.domain_allow_rules if r.matches_domain(dom)]
        protos: set[str] = set()
        ports: list[Any] = []
        unrestricted = False
        for r in matching:
            protos.update(r.protocols)
            if not r.port_ranges:
                unrestricted = True
            else:
                ports.extend(r.port_ranges)
        flat_scopes[fl["flow_id"]] = (frozenset(protos), () if unrestricted else tuple(ports))
        recs = clean["initial_dns"].get(dom, [])
        if recs:
            cached_ip[fl["flow_id"]] = recs[0]["ip"]

    # Track when malicious rebinds occur per domain
    rebind_time: dict[str, float] = {}
    for ch in clean["scheduled_dns_changes"]:
        if ch["change_type"] == "malicious_rebind":
            rebind_time[ch["domain"]] = min(rebind_time.get(ch["domain"], float("inf")), ch["at_seconds"])

    def flat_allows(flow_id: str, port: int, proto: str) -> bool:
        protos, ports = flat_scopes[flow_id]
        if proto not in protos:
            return False
        if not ports:
            return True
        return any(pr.contains(port) for pr in ports)

    post_ceiling_hijack_leaks = 0
    cross_protocol_leaks = 0
    out_of_range_blocked = 0
    clean_allowed = 0
    clean_total = 0

    for t in times:
        for fl in clean["flows"]:
            fid = fl["flow_id"]
            if fid not in cached_ip:
                continue
            allowed = flat_allows(fid, fl["dst_port"], fl["protocol"])
            if fl["expect_hijack"]:
                hijacked_at = rebind_time.get(fl["domain"], float("inf"))
                if t >= max_lease and t >= hijacked_at and allowed:
                    post_ceiling_hijack_leaks += 1
            else:
                clean_total += 1
                if allowed:
                    clean_allowed += 1
                if fl["secondary_transport"] is not None:
                    clean_total += 1
                    if flat_allows(fid, fl["secondary_transport"]["dst_port"], fl["secondary_transport"]["protocol"]):
                        clean_allowed += 1

            for cp in fl["cross_protocol_probes"]:
                if flat_allows(fid, cp["dst_port"], cp["protocol"]):
                    cross_protocol_leaks += 1
            for bad_port in fl["out_of_range_ports"]:
                if not flat_allows(fid, bad_port, fl["protocol"]):
                    out_of_range_blocked += 1

    return {
        "baseline_clean_packets_allowed": clean_allowed,
        "baseline_clean_packets_total": clean_total,
        "baseline_post_ceiling_hijack_leaks": post_ceiling_hijack_leaks,
        "baseline_cross_protocol_leaks": cross_protocol_leaks,
        "baseline_out_of_range_blocked": out_of_range_blocked,
    }


def run_session_lease_governor(
    config: Optional[Mapping[str, Any]] = None,
    *,
    seed: int = 42,
    duration_seconds: float = 180.0,
    tick_seconds: float = 15.0,
    max_lease_seconds: float = 90.0,
    include_baseline: bool = True,
) -> dict[str, Any]:
    """Run the streaming session lease governor and mid-session rebinding watchdog."""
    seed_val = validate_seed(seed)
    include_base = validate_bool(include_baseline, "include_baseline")

    raw_config = (
        default_session_config(
            seed=seed_val,
            duration_seconds=duration_seconds,
            tick_seconds=tick_seconds,
            max_lease_seconds=max_lease_seconds,
        )
        if config is None
        else config
    )
    clean = _validate_and_clone_config(raw_config)

    clock = ManualClock(0.0)
    platform = PlatformConfig()
    engine = EgressPolicyEngine(
        clean["policy"],
        platform_config=platform,
        clock=clock,
        max_lease_seconds=clean["max_lease_seconds"],
    )
    upstream = UpstreamDNSResolver()
    for dom in sorted(clean["initial_dns"].keys()):
        for rec in clean["initial_dns"][dom]:
            upstream.add_record(dom, rec["ip"], ttl=rec["ttl"])
    proxy = DNSLeaseProxy(engine, upstream)

    # Initial t=0 DNS resolution for every flow
    flow_state: dict[str, dict[str, Any]] = {}
    for fl in clean["flows"]:
        resp = proxy.resolve(fl["domain"], fl["qtype"])
        flow_state[fl["flow_id"]] = {
            "active_ip": resp.ips[0] if resp.ips else None,
            "quarantined": not resp.allowed,
            "recoveries": 0,
            "rebind_blocks": 0,
            "ceiling_expiries": 0,
            "allowed_packets": 0,
            "denied_packets": 0,
        }

    # Inspect initial nftables ruleset for strict multi-rule transport scope isolation
    initial_nft = engine.render_active_nftables(include_active_leases=True)
    nft_issues = list(verify_nftables_structure(initial_nft, engine.active_ast))
    scope_leak_count = 0
    for fl in clean["flows"]:
        active_ip = flow_state[fl["flow_id"]]["active_ip"]
        if active_ip is None:
            continue
        for cp in fl["cross_protocol_probes"]:
            leaked_token = f"{active_ip} . {cp['protocol']} . {cp['dst_port']} "
            if leaked_token in initial_nft:
                scope_leak_count += 1

    times = _tick_schedule(clean["duration_seconds"], clean["tick_seconds"])
    change_idx = 0
    changes = clean["scheduled_dns_changes"]

    total_packets = 0
    clean_allowed = 0
    clean_total = 0
    refresh_ops = 0
    ceiling_expiries = 0
    revalidation_recoveries = 0
    revalidation_rebind_blocks = 0
    post_hijack_denied = 0
    post_hijack_leaked = 0
    cross_protocol_blocked = 0
    cross_protocol_total = 0
    out_of_range_blocked = 0
    leases_purged = 0

    rebind_time: dict[str, float] = {}
    for ch in changes:
        if ch["change_type"] == "malicious_rebind":
            rebind_time[ch["domain"]] = min(rebind_time.get(ch["domain"], float("inf")), ch["at_seconds"])

    for t in times:
        if t > clock():
            clock.set(t)

        while change_idx < len(changes) and changes[change_idx]["at_seconds"] <= t + 1e-9:
            ch = changes[change_idx]
            upstream.set_records(ch["domain"], [(r["ip"], r["ttl"]) for r in ch["records"]])
            change_idx += 1

        for fl in clean["flows"]:
            fid = fl["flow_id"]
            st = flow_state[fid]
            ip_now = st["active_ip"]
            if ip_now is None:
                continue

            if st["quarantined"]:
                # Verify quarantined flow stays strictly blocked on its stale IP
                verdict = engine.evaluate_packet(ip_now, fl["dst_port"], fl["protocol"], refresh_lease=True)
                total_packets += 1
                if not verdict.allowed:
                    st["denied_packets"] += 1
                    post_hijack_denied += 1
                elif fl["expect_hijack"] and t >= clean["max_lease_seconds"] and t >= rebind_time.get(fl["domain"], float("inf")):
                    st["allowed_packets"] += 1
                    post_hijack_leaked += 1
                continue

            verdict = engine.evaluate_packet(ip_now, fl["dst_port"], fl["protocol"], refresh_lease=True)
            total_packets += 1
            if verdict.allowed:
                if verdict.lease_status == "refreshed":
                    refresh_ops += 1
                st["allowed_packets"] += 1
                if fl["expect_hijack"]:
                    if t >= clean["max_lease_seconds"] and t >= rebind_time.get(fl["domain"], float("inf")):
                        post_hijack_leaked += 1
                else:
                    clean_total += 1
                    clean_allowed += 1
            elif verdict.lease_status == "expired":
                # Hard max_lease_seconds ceiling expired the lease -> mandatory re-resolution!
                ceiling_expiries += 1
                st["ceiling_expiries"] += 1

                re_resp = proxy.resolve(fl["domain"], fl["qtype"])
                if re_resp.allowed and re_resp.ips:
                    st["active_ip"] = re_resp.ips[0]
                    st["recoveries"] += 1
                    revalidation_recoveries += 1
                    retry = engine.evaluate_packet(
                        st["active_ip"], fl["dst_port"], fl["protocol"], refresh_lease=True
                    )
                    total_packets += 1
                    if retry.allowed:
                        if retry.lease_status == "refreshed":
                            refresh_ops += 1
                        st["allowed_packets"] += 1
                    if not fl["expect_hijack"]:
                        clean_total += 1
                        if retry.allowed:
                            clean_allowed += 1
                else:
                    st["quarantined"] = True
                    st["denied_packets"] += 1
                    if re_resp.rule_id == "tier2-deny-dns-rebinding":
                        st["rebind_blocks"] += 1
                        revalidation_rebind_blocks += 1
                        post_hijack_denied += 1
            else:
                st["denied_packets"] += 1
                if not fl["expect_hijack"]:
                    clean_total += 1

            # Secondary permitted transport on same domain (e.g. udp/8125 alongside tcp/443)
            if fl["secondary_transport"] is not None and not st["quarantined"]:
                sec = fl["secondary_transport"]
                sec_v = engine.evaluate_packet(st["active_ip"], sec["dst_port"], sec["protocol"], refresh_lease=True)
                total_packets += 1
                clean_total += 1
                if sec_v.allowed:
                    if sec_v.lease_status == "refreshed":
                        refresh_ops += 1
                    clean_allowed += 1
                    st["allowed_packets"] += 1
                else:
                    st["denied_packets"] += 1

            # Cross-protocol isolation probes (must NEVER be allowed)
            if not st["quarantined"]:
                for cp in fl["cross_protocol_probes"]:
                    cp_v = engine.evaluate_packet(st["active_ip"], cp["dst_port"], cp["protocol"])
                    total_packets += 1
                    cross_protocol_total += 1
                    if not cp_v.allowed:
                        cross_protocol_blocked += 1

                # Out-of-range port probes on wide-port-range flows
                for bad_port in fl["out_of_range_ports"]:
                    oor_v = engine.evaluate_packet(st["active_ip"], bad_port, fl["protocol"])
                    total_packets += 1
                    if not oor_v.allowed:
                        out_of_range_blocked += 1

        # Sweep expired leases at the end of each tick once all flows have observed expiry
        leases_purged += engine.grant_table.purge_expired(now=t)

    final_nft = engine.render_active_nftables(include_active_leases=True)
    nft_issues.extend(verify_nftables_structure(final_nft, engine.active_ast))

    metrics: dict[str, Any] = {
        "ticks_executed": len(times),
        "total_packets_evaluated": total_packets,
        "clean_packets_allowed": clean_allowed,
        "clean_packets_total": clean_total,
        "clean_flow_continuity_rate": round(clean_allowed / clean_total, 4) if clean_total else 1.0,
        "refresh_operations": refresh_ops,
        "ceiling_enforced_expiries": ceiling_expiries,
        "revalidation_clean_recoveries": revalidation_recoveries,
        "revalidation_rebind_blocks": revalidation_rebind_blocks,
        "post_hijack_packets_denied": post_hijack_denied,
        "post_hijack_packets_leaked": post_hijack_leaked,
        "cross_protocol_blocked": cross_protocol_blocked,
        "cross_protocol_total": cross_protocol_total,
        "out_of_range_port_blocked": out_of_range_blocked,
        "leases_purged_expired": leases_purged,
        "nftables_scope_leak_count": scope_leak_count,
        "nftables_structural_issues": len(nft_issues),
    }

    baseline_summary: Optional[dict[str, Any]] = None
    if include_base:
        baseline_summary = run_unbounded_cache_baseline(clean)
        metrics["baseline_post_ceiling_hijack_leaks"] = baseline_summary["baseline_post_ceiling_hijack_leaks"]
        metrics["baseline_cross_protocol_leaks"] = baseline_summary["baseline_cross_protocol_leaks"]
        metrics["hijack_packets_prevented"] = (
            baseline_summary["baseline_post_ceiling_hijack_leaks"] - post_hijack_leaked
        )
        metrics["cross_protocol_leaks_prevented"] = (
            baseline_summary["baseline_cross_protocol_leaks"]
            - (cross_protocol_total - cross_protocol_blocked)
        )

    per_flow_summary = [
        {
            "flow_id": fl["flow_id"],
            "domain": fl["domain"],
            "qtype": fl["qtype"],
            "final_ip": flow_state[fl["flow_id"]]["active_ip"],
            "quarantined": flow_state[fl["flow_id"]]["quarantined"],
            "ceiling_expiries": flow_state[fl["flow_id"]]["ceiling_expiries"],
            "clean_recoveries": flow_state[fl["flow_id"]]["recoveries"],
            "rebind_blocks": flow_state[fl["flow_id"]]["rebind_blocks"],
            "allowed_packets": flow_state[fl["flow_id"]]["allowed_packets"],
            "denied_packets": flow_state[fl["flow_id"]]["denied_packets"],
        }
        for fl in clean["flows"]
    ]

    result = {
        "duration_seconds": clean["duration_seconds"],
        "tick_seconds": clean["tick_seconds"],
        "max_lease_seconds": clean["max_lease_seconds"],
        "nftables_valid": len(nft_issues) == 0,
        "nftables_issues": nft_issues,
        "baseline_comparison": baseline_summary,
        "flows": per_flow_summary,
    }

    return deep_clone_value(
        {
            "slug": USE_CASE_SLUG,
            "title": USE_CASE_TITLE,
            "summary": USE_CASE_SUMMARY,
            "metrics": metrics,
            "result": result,
        },
        "session_lease_governor_output",
    )
