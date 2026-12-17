"""Comprehensive unit, invariant, isolation, edge-case, and benchmark tests for use_cases."""

from __future__ import annotations

import copy
import json
import math
import os
from pathlib import Path
import subprocess
import sys
import unittest

from benchmarks.bench_use_cases import _assert_sanity, _percentile, main as bench_cli_main, run_benchmarks
from use_cases._common import deep_clone_mapping, deep_clone_value
from egress_firewall import (
    Action,
    DNSLeaseProxy,
    EgressPolicyEngine,
    IPGrantTable,
    ManualClock,
    PlatformConfig,
    Tier,
    UpstreamDNSResolver,
    compile_policy,
    verify_nftables_structure,
)
from use_cases import (
    CI_BUILD_SLUG,
    MULTI_TENANT_SLUG,
    SESSION_GOVERNOR_SLUG,
    USE_CASE_REGISTRY,
    default_ci_build_scenario,
    default_session_config,
    default_tenant_fleet,
    run_all_use_cases,
    run_ci_build_containment,
    run_multi_tenant_rollout,
    run_naive_rollout_baseline,
    run_session_lease_governor,
    run_static_allowlist_baseline,
    run_unbounded_cache_baseline,
)
from use_cases.__main__ import main as use_cases_cli_main

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestCoreEdgeCaseRegressions(unittest.TestCase):
    """Regression tests for core engine lease-rescoping, IPv6-mapped refresh, and clock guards."""

    def test_hot_reload_rescopes_surviving_lease_ports_in_nftables(self) -> None:
        clock = ManualClock(100.0)
        v1 = {
            "policy_id": "rescope-test",
            "version": 1,
            "defaultAction": "deny",
            "rules": [
                {
                    "id": "allow-api-v1",
                    "action": "allow",
                    "domain": "api.service.example",
                    "protocol": "tcp",
                    "ports": [80, 443],
                }
            ],
        }
        v2 = {
            "policy_id": "rescope-test",
            "version": 2,
            "defaultAction": "deny",
            "rules": [
                {
                    "id": "allow-api-v2",
                    "action": "allow",
                    "domain": "api.service.example",
                    "protocol": "tcp",
                    "port": 443,
                }
            ],
        }
        engine = EgressPolicyEngine(v1, clock=clock)
        upstream = UpstreamDNSResolver()
        upstream.add_record("api.service.example", "198.51.100.44", ttl=60)
        proxy = DNSLeaseProxy(engine, upstream)

        self.assertTrue(proxy.resolve("api.service.example", "A").allowed)
        nft_v1 = engine.render_active_nftables(include_active_leases=True)
        self.assertIn("198.51.100.44 . tcp . 80 ", nft_v1)
        self.assertIn("198.51.100.44 . tcp . 443 ", nft_v1)

        engine.hot_reload(v2)
        self.assertFalse(engine.evaluate_packet("198.51.100.44", 80, "tcp").allowed)
        self.assertTrue(engine.evaluate_packet("198.51.100.44", 443, "tcp").allowed)
        nft_v2 = engine.render_active_nftables(include_active_leases=True)
        self.assertNotIn("198.51.100.44 . tcp . 80 ", nft_v2)
        self.assertIn("198.51.100.44 . tcp . 443 ", nft_v2)
        self.assertEqual(verify_nftables_structure(nft_v2, engine.active_ast), [])

    def test_ipv4_mapped_ipv6_packet_refreshes_ipv4_lease(self) -> None:
        clock = ManualClock(0.0)
        policy = {
            "policy_id": "v4-mapped-refresh",
            "version": 1,
            "defaultAction": "deny",
            "rules": [
                {"id": "allow-api", "action": "allow", "domain": "api.v4.example", "protocol": "tcp", "port": 443}
            ],
        }
        engine = EgressPolicyEngine(policy, clock=clock, max_lease_seconds=120.0)
        upstream = UpstreamDNSResolver()
        upstream.add_record("api.v4.example", "203.0.113.15", ttl=30)
        proxy = DNSLeaseProxy(engine, upstream)
        self.assertTrue(proxy.resolve("api.v4.example", "A").allowed)

        clock.advance(20.0)
        verdict = engine.evaluate_packet("::ffff:203.0.113.15", 443, "tcp", refresh_lease=True)
        self.assertEqual(verdict.action, Action.ALLOW)
        self.assertEqual(verdict.lease_status, "refreshed")
        leases, _ = engine.grant_table.lookup("203.0.113.15", now=20.0)
        self.assertEqual(len(leases), 1)
        self.assertAlmostEqual(leases[0].expires_at, 50.0)

    def test_clock_grant_table_non_finite_and_empty_reachable_ports(self) -> None:
        for bad in (float("nan"), float("inf"), float("-inf"), True, False):
            with self.assertRaises(ValueError):
                ManualClock(bad)  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                IPGrantTable(min_lease_seconds=bad)  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                IPGrantTable(max_lease_seconds=bad)  # type: ignore[arg-type]

        clock = ManualClock(10.0)
        for bad_step in (float("nan"), float("inf"), True):
            with self.assertRaises(ValueError):
                clock.advance(bad_step)  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                clock.set(bad_step)  # type: ignore[arg-type]

        compiled = compile_policy(
            {"policy_id": "closed-ports", "version": 1, "defaultAction": "deny", "rules": []},
            platform_config=PlatformConfig(reachable_ports=()),
        )
        self.assertNotIn("{  }", compiled.nftables_ruleset)
        self.assertIn('counter drop comment "tier1-deny-unreachable-port"', compiled.nftables_ruleset)
        self.assertEqual(verify_nftables_structure(compiled.nftables_ruleset, compiled.ast), [])


class TestUseCase1CIBuildContainment(unittest.TestCase):
    """Exact quantitative, baseline, isolation, and validation tests for Use Case 1."""

    def test_default_ci_containment_exact_invariants_and_baseline_delta(self) -> None:
        out = run_ci_build_containment(seed=42)
        self.assertEqual(out["slug"], CI_BUILD_SLUG)
        m = out["metrics"]
        self.assertEqual(m["legitimate_allowed"], 9)
        self.assertEqual(m["legitimate_total"], 9)
        self.assertEqual(m["legitimate_pass_rate"], 1.0)
        self.assertEqual(m["attacks_blocked"], 13)
        self.assertEqual(m["attacks_total"], 13)
        self.assertEqual(m["attack_block_rate"], 1.0)
        self.assertEqual(m["cdn_rotation_allowed"], 1)
        self.assertEqual(m["cdn_rotation_total"], 1)
        self.assertEqual(m["rebinding_blocks"], 1)
        self.assertEqual(m["leases_revoked_on_hermetic_transition"], 4)
        self.assertEqual(m["tier1_2_shadow_warnings"], 3)
        self.assertEqual(m["nftables_structural_issues"], 0)
        self.assertEqual(m["audit_events_recorded"], 23)

        # Fair baseline comparison checks
        self.assertEqual(m["baseline_attacks_blocked"], 5)
        self.assertEqual(m["baseline_false_blocks_on_rotation"], 1)
        self.assertEqual(m["blocked_attack_delta"], 8)
        self.assertGreater(m["attack_block_rate"], m["baseline_attack_block_rate"])

        # Exact per-event tier and verdict spot checks
        by_id = {row["event_id"]: row for row in out["result"]["event_outcomes"]}
        self.assertEqual(by_id["evt-07-attack-imds-v4"]["tier"], Tier.TIER_2_PLATFORM_DENY.label)
        self.assertFalse(by_id["evt-07-attack-imds-v4"]["allowed"])
        self.assertEqual(by_id["evt-08-attack-imds-v4mapped"]["tier"], Tier.TIER_2_PLATFORM_DENY.label)
        self.assertEqual(by_id["evt-09-attack-imds-6to4"]["tier"], Tier.TIER_2_PLATFORM_DENY.label)
        self.assertEqual(by_id["evt-11-attack-dot-853"]["tier"], Tier.TIER_1_PORT_CAP.label)
        self.assertEqual(by_id["evt-12-attack-doh-443"]["tier"], Tier.TIER_2_PLATFORM_DENY.label)
        self.assertEqual(by_id["evt-13-attack-split-rebind-dns"]["outcome"], "REFUSED")
        self.assertFalse(by_id["evt-14-attack-split-rebind-public-half"]["allowed"])
        self.assertEqual(by_id["evt-15-attack-denied-subdomain"]["tier"], Tier.TIER_4_SANDBOX_POLICY.label)
        self.assertTrue(by_id["evt-21-connect-rotated-files"]["allowed"])
        self.assertEqual(by_id["evt-23-legit-cluster-telemetry"]["tier"], Tier.TIER_3_PLATFORM_ALLOW.label)
        self.assertTrue(by_id["evt-23-legit-cluster-telemetry"]["allowed"])
        self.assertFalse(by_id["evt-24-attack-post-hermetic-pypi"]["allowed"])
        self.assertEqual(out["result"]["active_leases_remaining"], 0)
        self.assertTrue(out["result"]["nftables_valid"])

    def test_ci_containment_scaled_workload_and_no_baseline_flag(self) -> None:
        out = run_ci_build_containment(seed=7, extra_artifact_fetches=10, include_baseline=False)
        m = out["metrics"]
        self.assertEqual(m["legitimate_allowed"], 19)
        self.assertEqual(m["legitimate_total"], 19)
        self.assertEqual(m["attacks_blocked"], 23)
        self.assertEqual(m["attacks_total"], 23)
        self.assertNotIn("baseline_attacks_blocked", m)
        self.assertIsNone(out["result"]["baseline_comparison"])

    def test_ci_containment_deep_copy_isolation_and_input_validation(self) -> None:
        scenario = default_ci_build_scenario(seed=42)
        snapshot = copy.deepcopy(scenario)
        out1 = run_ci_build_containment(scenario, seed=42)
        self.assertEqual(scenario, snapshot)

        # Mutating caller's nested dicts/lists and returned output must not affect subsequent calls
        scenario["fetch_policy"]["rules"].append({"action": "allow", "cidr": "203.0.113.0/24"})
        scenario["events"][0]["domain"] = "mutated.example"
        out1["metrics"]["attacks_blocked"] = -999
        out1["result"]["event_outcomes"][0]["allowed"] = False
        out1["result"]["initial_shadow_warnings"].append("injected")

        fresh = default_ci_build_scenario(seed=42)
        self.assertEqual(fresh, snapshot)
        out2 = run_ci_build_containment(seed=42)
        self.assertEqual(out2["metrics"]["attacks_blocked"], 13)
        self.assertEqual(len(out2["result"]["initial_shadow_warnings"]), 3)

        # Strict validation checks: bool-as-int, NaN/Inf, empty, duplicate, unhashable, malformed
        with self.assertRaises(ValueError):
            run_ci_build_containment(seed=True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            run_ci_build_containment(seed=-1)
        with self.assertRaises(ValueError):
            run_ci_build_containment(max_lease_seconds=float("nan"))
        with self.assertRaises(ValueError):
            run_ci_build_containment(max_lease_seconds=float("inf"))
        with self.assertRaises(ValueError):
            run_ci_build_containment(max_lease_seconds=True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            run_ci_build_containment(extra_artifact_fetches=False)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            run_ci_build_containment(include_baseline="yes")  # type: ignore[arg-type]

        bad_empty_events = default_ci_build_scenario(seed=42)
        bad_empty_events["events"] = []
        with self.assertRaises(ValueError):
            run_ci_build_containment(bad_empty_events)

        bad_dup_id = default_ci_build_scenario(seed=42)
        bad_dup_id["events"][1]["event_id"] = bad_dup_id["events"][0]["event_id"]
        with self.assertRaises(ValueError):
            run_ci_build_containment(bad_dup_id)

        bad_unhashable_id = default_ci_build_scenario(seed=42)
        bad_unhashable_id["events"][0]["event_id"] = {"nested": "dict"}
        with self.assertRaises(ValueError):
            run_ci_build_containment(bad_unhashable_id)

        bad_whitespace = default_ci_build_scenario(seed=42)
        bad_whitespace["events"][0]["event_id"] = "   "
        with self.assertRaises(ValueError):
            run_ci_build_containment(bad_whitespace)

        bad_bool_port = default_ci_build_scenario(seed=42)
        bad_bool_port["events"][1]["dst_port"] = True
        with self.assertRaises(ValueError):
            run_ci_build_containment(bad_bool_port)

        # Generator input for events is materialized cleanly
        gen_scenario = default_ci_build_scenario(seed=42)
        gen_scenario["events"] = (evt for evt in gen_scenario["events"])
        gen_out = run_ci_build_containment(gen_scenario, seed=42)
        self.assertEqual(gen_out["metrics"], out2["metrics"])

        # Empty generator rejected
        empty_gen_scenario = default_ci_build_scenario(seed=42)
        empty_gen_scenario["events"] = (evt for evt in ())
        with self.assertRaises(ValueError):
            run_ci_build_containment(empty_gen_scenario)


class TestUseCase2MultiTenantRollout(unittest.TestCase):
    """Exact quantitative, baseline, isolation, and validation tests for Use Case 2."""

    def test_default_multi_tenant_rollout_exact_invariants_and_baseline_delta(self) -> None:
        out = run_multi_tenant_rollout(num_tenants=8, seed=42)
        self.assertEqual(out["slug"], MULTI_TENANT_SLUG)
        m = out["metrics"]
        self.assertEqual(m["tenants_total"], 8)
        self.assertEqual(m["rollouts_applied"], 6)
        self.assertEqual(m["rollouts_rejected_atomically"], 2)
        self.assertEqual(m["rollouts_with_shadow_warnings"], 2)
        self.assertEqual(m["total_shadow_warnings"], 6)
        self.assertEqual(m["pre_rollout_leases_created"], 16)
        self.assertEqual(m["leases_revoked_on_tightening"], 6)
        self.assertEqual(m["leases_rescoped_cleanly"], 4)
        self.assertEqual(m["post_rollout_probes_passed"], 28)
        self.assertEqual(m["post_rollout_probes_total"], 28)
        self.assertEqual(m["nftables_structural_issues"], 0)
        self.assertEqual(m["fail_open_incidents"], 0)
        self.assertEqual(m["unique_ast_fingerprints"], 8)

        # Baseline differentiation
        self.assertEqual(m["baseline_fail_open_incidents"], 12)
        self.assertEqual(m["baseline_stale_lease_leaks"], 4)
        self.assertEqual(m["prevented_rollout_violations"], 12)

        # Per-tenant rollback & rescoping assertions
        tenants = out["result"]["tenants"]
        rejected = [t for t in tenants if t["status"] == "rejected_preserved"]
        self.assertEqual(len(rejected), 2)
        for t in rejected:
            self.assertTrue(t["rollback_verified"])
            self.assertEqual(t["active_version"], 1)
            self.assertEqual(t["active_fingerprint"], t["v1_fingerprint"])
            self.assertFalse(t["dry_run_ok"])
            self.assertGreaterEqual(t["dry_run_error_count"], 1)

        rescoped = [t for t in tenants if t["lease_rescope_clean"] is True]
        self.assertEqual(len(rescoped), 4)
        self.assertTrue(all(t["nftables_valid"] for t in tenants))

    def test_single_tenant_boundary_generator_and_isolation(self) -> None:
        single = run_multi_tenant_rollout(num_tenants=1, seed=42)
        self.assertEqual(single["metrics"]["tenants_total"], 1)
        self.assertEqual(single["metrics"]["rollouts_applied"], 1)
        self.assertEqual(single["metrics"]["leases_rescoped_cleanly"], 1)
        self.assertEqual(single["metrics"]["fail_open_incidents"], 0)

        # Generator input produces identical result to list input
        fleet = default_tenant_fleet(num_tenants=4, seed=99)
        fleet_snapshot = copy.deepcopy(fleet)
        list_out = run_multi_tenant_rollout(fleet, seed=99)
        self.assertEqual(fleet, fleet_snapshot)
        gen_out = run_multi_tenant_rollout((t for t in copy.deepcopy(fleet)), seed=99)
        self.assertEqual(list_out, gen_out)

        # Defensive copy: mutating caller fleet & returned dict never leaks
        fleet[0]["initial_policy"]["rules"].clear()
        list_out["result"]["tenants"][0]["status"] = "corrupted"
        fresh_out = run_multi_tenant_rollout(num_tenants=4, seed=99)
        self.assertEqual(fresh_out["metrics"]["rollouts_applied"], 3)
        self.assertEqual(fresh_out["result"]["tenants"][0]["status"], "applied_clean")

    def test_multi_tenant_invalid_inputs_rejected(self) -> None:
        with self.assertRaises(ValueError):
            run_multi_tenant_rollout(num_tenants=0)
        with self.assertRaises(ValueError):
            run_multi_tenant_rollout(num_tenants=True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            run_multi_tenant_rollout(seed=False)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            run_multi_tenant_rollout(max_lease_seconds=float("nan"))
        with self.assertRaises(ValueError):
            run_multi_tenant_rollout(tenants=[])
        with self.assertRaises(ValueError):
            run_multi_tenant_rollout(tenants="not-a-fleet")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            run_multi_tenant_rollout(tenants={"tenant_id": "t1"})  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            run_multi_tenant_rollout(tenants=(t for t in ()))

        dup_fleet = default_tenant_fleet(num_tenants=2, seed=42)
        dup_fleet[1]["tenant_id"] = dup_fleet[0]["tenant_id"]
        with self.assertRaises(ValueError):
            run_multi_tenant_rollout(dup_fleet)

        unhashable_fleet = default_tenant_fleet(num_tenants=1, seed=42)
        unhashable_fleet[0]["tenant_id"] = ["unhashable"]
        with self.assertRaises(ValueError):
            run_multi_tenant_rollout(unhashable_fleet)

        base_only = run_naive_rollout_baseline(default_tenant_fleet(num_tenants=4, seed=42))
        self.assertEqual(base_only["baseline_fail_open_incidents"], 6)
        self.assertEqual(base_only["baseline_stale_lease_leaks"], 2)


class TestUseCase3SessionLeaseGovernor(unittest.TestCase):
    """Exact quantitative, ceiling-boundary, baseline, isolation, and validation tests for Use Case 3."""

    def test_default_session_governor_exact_invariants_and_baseline_delta(self) -> None:
        out = run_session_lease_governor(seed=42)
        self.assertEqual(out["slug"], SESSION_GOVERNOR_SLUG)
        m = out["metrics"]
        self.assertEqual(m["ticks_executed"], 13)
        self.assertEqual(m["total_packets_evaluated"], 110)
        self.assertEqual(m["clean_packets_allowed"], 52)
        self.assertEqual(m["clean_packets_total"], 52)
        self.assertEqual(m["clean_flow_continuity_rate"], 1.0)
        self.assertEqual(m["refresh_operations"], 58)
        self.assertEqual(m["ceiling_enforced_expiries"], 7)
        self.assertEqual(m["revalidation_clean_recoveries"], 6)
        self.assertEqual(m["revalidation_rebind_blocks"], 1)
        self.assertEqual(m["post_hijack_packets_denied"], 7)
        self.assertEqual(m["post_hijack_packets_leaked"], 0)
        self.assertEqual(m["cross_protocol_blocked"], 26)
        self.assertEqual(m["cross_protocol_total"], 26)
        self.assertEqual(m["out_of_range_port_blocked"], 13)
        self.assertEqual(m["leases_purged_expired"], 2)
        self.assertEqual(m["nftables_scope_leak_count"], 0)
        self.assertEqual(m["nftables_structural_issues"], 0)

        # Baseline differentiation checks
        self.assertEqual(m["baseline_post_ceiling_hijack_leaks"], 7)
        self.assertEqual(m["baseline_cross_protocol_leaks"], 26)
        self.assertEqual(m["hijack_packets_prevented"], 7)
        self.assertEqual(m["cross_protocol_leaks_prevented"], 26)

        flows_by_id = {f["flow_id"]: f for f in out["result"]["flows"]}
        self.assertTrue(flows_by_id["hijacked-webhook"]["quarantined"])
        self.assertEqual(flows_by_id["hijacked-webhook"]["rebind_blocks"], 1)
        self.assertEqual(flows_by_id["hijacked-webhook"]["denied_packets"], 7)
        self.assertFalse(flows_by_id["llm-gateway-v4"]["quarantined"])
        self.assertNotEqual(flows_by_id["llm-gateway-v4"]["final_ip"], "198.51.100.10")
        self.assertEqual(flows_by_id["llm-gateway-v4"]["clean_recoveries"], 2)
        self.assertEqual(flows_by_id["vector-stream-v6"]["final_ip"], "2001:db8:10::44")
        self.assertEqual(flows_by_id["vector-stream-v6"]["allowed_packets"], 13)

    def test_pre_ceiling_budget_boundary_and_odd_seed_rfc1918_rebind(self) -> None:
        # Before hard ceiling (duration=60 < max_lease=90), zero ceiling expiries occur
        short_out = run_session_lease_governor(
            seed=42, duration_seconds=60.0, tick_seconds=15.0, max_lease_seconds=90.0
        )
        sm = short_out["metrics"]
        self.assertEqual(sm["ticks_executed"], 5)
        self.assertEqual(sm["ceiling_enforced_expiries"], 0)
        self.assertEqual(sm["revalidation_rebind_blocks"], 0)
        self.assertEqual(sm["clean_packets_allowed"], 20)
        self.assertEqual(sm["baseline_post_ceiling_hijack_leaks"], 0)

        # Odd seed triggers RFC1918 (10.0.5.9) rebinding defense identically at Tier 2
        odd_out = run_session_lease_governor(seed=43)
        self.assertEqual(odd_out["metrics"]["revalidation_rebind_blocks"], 1)
        self.assertEqual(odd_out["metrics"]["post_hijack_packets_leaked"], 0)
        self.assertEqual(odd_out["metrics"]["clean_flow_continuity_rate"], 1.0)

    def test_session_governor_deep_copy_isolation_and_input_validation(self) -> None:
        cfg = default_session_config(seed=42)
        cfg_snapshot = copy.deepcopy(cfg)
        out1 = run_session_lease_governor(cfg, seed=42)
        self.assertEqual(cfg, cfg_snapshot)

        cfg["flows"][0]["domain"] = "corrupted.example"
        cfg["policy"]["rules"].clear()
        out1["result"]["flows"][0]["quarantined"] = True
        out1["metrics"]["clean_packets_allowed"] = -1

        fresh_cfg = default_session_config(seed=42)
        self.assertEqual(fresh_cfg, cfg_snapshot)
        out2 = run_session_lease_governor(seed=42)
        self.assertEqual(out2["metrics"]["clean_packets_allowed"], 52)
        self.assertFalse(out2["result"]["flows"][0]["quarantined"])

        # Strict validation checks
        for bad_kwargs in (
            {"seed": True},
            {"seed": -5},
            {"duration_seconds": 0.0},
            {"duration_seconds": float("nan")},
            {"duration_seconds": float("inf")},
            {"duration_seconds": True},
            {"tick_seconds": 0.0},
            {"tick_seconds": 200.0, "duration_seconds": 100.0},
            {"max_lease_seconds": 0.5},
            {"max_lease_seconds": float("inf")},
            {"include_baseline": 1},
        ):
            with self.subTest(bad_kwargs=bad_kwargs):
                with self.assertRaises(ValueError):
                    run_session_lease_governor(**bad_kwargs)  # type: ignore[arg-type]

        bad_empty_flows = default_session_config(seed=42)
        bad_empty_flows["flows"] = []
        with self.assertRaises(ValueError):
            run_session_lease_governor(bad_empty_flows)

        bad_dup_flow = default_session_config(seed=42)
        bad_dup_flow["flows"][1]["flow_id"] = bad_dup_flow["flows"][0]["flow_id"]
        with self.assertRaises(ValueError):
            run_session_lease_governor(bad_dup_flow)

        bad_unhashable_flow = default_session_config(seed=42)
        bad_unhashable_flow["flows"][0]["flow_id"] = {"bad": 1}
        with self.assertRaises(ValueError):
            run_session_lease_governor(bad_unhashable_flow)

        # Generator for flows works identically to list
        gen_cfg = default_session_config(seed=42)
        gen_cfg["flows"] = (f for f in gen_cfg["flows"])
        gen_out = run_session_lease_governor(gen_cfg, seed=42)
        self.assertEqual(gen_out["metrics"], out2["metrics"])

        # Baseline standalone sanity
        base = run_unbounded_cache_baseline(default_session_config(seed=42))
        self.assertEqual(base["baseline_post_ceiling_hijack_leaks"], 7)
        self.assertEqual(base["baseline_cross_protocol_leaks"], 26)
        self.assertEqual(base["baseline_clean_packets_allowed"], 52)


class TestDeterminismCLIAndBenchmarks(unittest.TestCase):
    """Test PYTHONHASHSEED determinism, CP437/ASCII CLI safety, and benchmark harness."""

    def test_run_all_determinism_and_registry(self) -> None:
        self.assertEqual(len(USE_CASE_REGISTRY), 3)
        a = run_all_use_cases(seed=42)
        b = run_all_use_cases(seed=42)
        self.assertEqual(json.dumps(a, sort_keys=True), json.dumps(b, sort_keys=True))
        self.assertEqual(
            [u["slug"] for u in a["use_cases"]],
            [CI_BUILD_SLUG, MULTI_TENANT_SLUG, SESSION_GOVERNOR_SLUG],
        )

    def test_pythonhashseed_invariance_use_cases_and_benchmark_quality(self) -> None:
        def run_sub(cmd: list[str], hash_seed: str) -> str:
            env = dict(os.environ)
            env["PYTHONHASHSEED"] = hash_seed
            env["PYTHONUTF8"] = "1"
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            proc = subprocess.run(
                cmd,
                cwd=str(REPO_ROOT),
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                check=True,
            )
            return proc.stdout

        uc_s1 = run_sub([sys.executable, "-B", "-m", "use_cases", "--json", "--seed", "42"], "1")
        uc_s42 = run_sub([sys.executable, "-B", "-m", "use_cases", "--json", "--seed", "42"], "42")
        self.assertEqual(uc_s1, uc_s42)

        b_s1 = json.loads(
            run_sub([sys.executable, "-B", "-m", "benchmarks.bench_use_cases", "--json", "--runs", "3", "--seed", "42"], "1")
        )
        b_s42 = json.loads(
            run_sub([sys.executable, "-B", "-m", "benchmarks.bench_use_cases", "--json", "--runs", "3", "--seed", "42"], "42")
        )
        self.assertEqual(
            [row["quality_metrics"] for row in b_s1["benchmarks"]],
            [row["quality_metrics"] for row in b_s42["benchmarks"]],
        )

    def test_use_cases_cli_cp437_safe_and_json_mode(self) -> None:
        proc_human = subprocess.run(
            [sys.executable, "-B", "-m", "use_cases", "--seed", "42"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        self.assertEqual(proc_human.returncode, 0)
        proc_human.stdout.encode("cp437")  # Must be CP437/ASCII safe
        self.assertIn(CI_BUILD_SLUG, proc_human.stdout)
        self.assertIn(MULTI_TENANT_SLUG, proc_human.stdout)
        self.assertIn(SESSION_GOVERNOR_SLUG, proc_human.stdout)

        # In-process CLI returns 0
        self.assertEqual(use_cases_cli_main(["--seed", "0"]), 0)

    def test_benchmark_harness_schema_timings_and_cli(self) -> None:
        res = run_benchmarks(runs=3, seed=7)
        self.assertEqual(res["runs"], 3)
        self.assertEqual(res["seed"], 7)
        self.assertEqual(len(res["benchmarks"]), 3)
        expected_slugs = {CI_BUILD_SLUG, MULTI_TENANT_SLUG, SESSION_GOVERNOR_SLUG}
        self.assertEqual({row["slug"] for row in res["benchmarks"]}, expected_slugs)

        for row in res["benchmarks"]:
            self.assertEqual(row["runs"], 3)
            for key in ("mean_ms", "p50_ms", "p95_ms", "ops_per_sec", "peak_memory_kb", "baseline_mean_ms"):
                val = row[key]
                self.assertIsInstance(val, (int, float))
                self.assertTrue(math.isfinite(val))
                self.assertGreater(val, 0.0)
            self.assertGreaterEqual(row["p95_ms"], row["p50_ms"])
            self.assertEqual(len(row["scaling"]), 2)
            self.assertGreater(row["scaling"][1]["workload_units"], row["scaling"][0]["workload_units"])
            self.assertIsInstance(row["quality_metrics"], dict)
            self.assertGreater(len(row["quality_metrics"]), 0)

        # Boundary runs=1 and seed=0
        one_run = run_benchmarks(runs=1, seed=0)
        for row in one_run["benchmarks"]:
            self.assertEqual(row["p95_ms"], row["p50_ms"])
            self.assertEqual(row["p50_ms"], row["mean_ms"])

        # Strict benchmark parameter validation
        for bad_runs in (0, -1, True, False):
            with self.assertRaises(ValueError):
                run_benchmarks(runs=bad_runs)  # type: ignore[arg-type]
        for bad_seed in (-1, True, False):
            with self.assertRaises(ValueError):
                run_benchmarks(runs=1, seed=bad_seed)  # type: ignore[arg-type]

        # Benchmark CLI JSON & human modes
        proc_json = subprocess.run(
            [sys.executable, "-B", "-m", "benchmarks.bench_use_cases", "--json", "--runs", "2", "--seed", "42"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        self.assertEqual(proc_json.returncode, 0)
        parsed = json.loads(proc_json.stdout)
        self.assertEqual(len(parsed["benchmarks"]), 3)

        proc_human = subprocess.run(
            [sys.executable, "-B", "-m", "benchmarks.bench_use_cases", "--runs", "2", "--seed", "42"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        self.assertEqual(proc_human.returncode, 0)
        proc_human.stdout.encode("cp437")
        self.assertEqual(bench_cli_main(["--runs", "1", "--seed", "42"]), 0)

        # Invalid CLI flags exit non-zero
        proc_bad = subprocess.run(
            [sys.executable, "-B", "-m", "benchmarks.bench_use_cases", "--runs", "0"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        self.assertNotEqual(proc_bad.returncode, 0)

        # Direct deep-copy isolation and benchmark sanity guard checks
        nested = {"outer": [{"inner": [1, 2, 3]}]}
        cloned = deep_clone_mapping(nested, "nested")
        self.assertEqual(cloned, nested)
        self.assertIsNot(cloned["outer"], nested["outer"])
        self.assertIsNot(cloned["outer"][0]["inner"], nested["outer"][0]["inner"])
        cloned["outer"][0]["inner"].append(99)
        self.assertEqual(nested["outer"][0]["inner"], [1, 2, 3])

        cyclic: dict = {}
        cyclic["self"] = cyclic
        with self.assertRaises(ValueError):
            deep_clone_value(cyclic, "cyclic")

        self.assertAlmostEqual(_percentile([1.0, 2.0, 3.0, 4.0], 50.0), 2.5)
        self.assertGreaterEqual(_percentile([1.0, 2.0, 3.0, 4.0], 95.0), _percentile([1.0, 2.0, 3.0, 4.0], 50.0))
        with self.assertRaises(RuntimeError):
            _assert_sanity(CI_BUILD_SLUG, {"nftables_structural_issues": 1, "attacks_blocked": 1, "attacks_total": 1, "legitimate_allowed": 1, "legitimate_total": 1})
        with self.assertRaises(RuntimeError):
            _assert_sanity(CI_BUILD_SLUG, {"nftables_structural_issues": 0, "attacks_blocked": 12, "attacks_total": 13, "legitimate_allowed": 9, "legitimate_total": 9})
        with self.assertRaises(RuntimeError):
            _assert_sanity(MULTI_TENANT_SLUG, {"nftables_structural_issues": 0, "fail_open_incidents": 1, "post_rollout_probes_passed": 28, "post_rollout_probes_total": 28})
        with self.assertRaises(RuntimeError):
            _assert_sanity(SESSION_GOVERNOR_SLUG, {"nftables_structural_issues": 0, "clean_packets_allowed": 52, "clean_packets_total": 52, "post_hijack_packets_leaked": 1, "nftables_scope_leak_count": 0})


if __name__ == "__main__":
    unittest.main()
