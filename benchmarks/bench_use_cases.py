"""Offline benchmark harness for `egress_firewall` practical use cases.

Measures wall-clock latency (`mean_ms`, `p50_ms`, `p95_ms`), throughput
(`ops_per_sec`), isolated `tracemalloc` peak memory (`peak_memory_kb`),
symmetric baseline timing, multi-scale throughput, and deterministic
security-quality metrics across all three practical use cases.

Usage:
    python -m benchmarks.bench_use_cases
    python -m benchmarks.bench_use_cases --json --runs 20 --seed 42
"""

from __future__ import annotations

import argparse
import gc
import json
import math
import sys
import time
import tracemalloc
from typing import Any, Callable, Optional, Sequence

from use_cases import (
    CI_BUILD_SLUG,
    MULTI_TENANT_SLUG,
    SESSION_GOVERNOR_SLUG,
    default_ci_build_scenario,
    default_session_config,
    default_tenant_fleet,
    run_ci_build_containment,
    run_multi_tenant_rollout,
    run_naive_rollout_baseline,
    run_session_lease_governor,
    run_static_allowlist_baseline,
    run_unbounded_cache_baseline,
)
from use_cases._common import validate_int, validate_seed


def _percentile(sorted_values: Sequence[float], pct: float) -> float:
    """Compute monotone linear-interpolated percentile over non-empty sorted values."""
    n = len(sorted_values)
    if n == 1:
        return float(sorted_values[0])
    rank = (pct / 100.0) * (n - 1)
    lo = int(math.floor(rank))
    hi = min(n - 1, int(math.ceil(rank)))
    frac = rank - lo
    return float(sorted_values[lo] + frac * (sorted_values[hi] - sorted_values[lo]))


def _time_callable(fn: Callable[[], Any], runs: int) -> dict[str, float]:
    """Measure wall-clock timings over `runs` iterations with `tracemalloc` off."""
    # Single warm-up outside timed loop
    fn()

    samples_ms: list[float] = []
    for _ in range(runs):
        t0 = time.perf_counter()
        fn()
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        # Guard against zero-delta clock granularity on ultra-fast runs
        samples_ms.append(max(elapsed_ms, 1e-4))

    ordered = sorted(samples_ms)
    mean_raw = sum(ordered) / len(ordered)
    p50_raw = _percentile(ordered, 50.0)
    p95_raw = max(p50_raw, _percentile(ordered, 95.0))
    ops_raw = 1000.0 / mean_raw

    return {
        "mean_ms": round(mean_raw, 4),
        "p50_ms": round(p50_raw, 4),
        "p95_ms": round(p95_raw, 4),
        "ops_per_sec": round(ops_raw, 2),
    }


def _measure_peak_memory_kb(fn: Callable[[], Any]) -> float:
    """Measure isolated single-run peak traced allocation in KiB outside timing loops."""
    gc.collect()
    already_tracing = tracemalloc.is_tracing()
    if not already_tracing:
        tracemalloc.start()
    try:
        tracemalloc.reset_peak()
        fn()
        _, peak_bytes = tracemalloc.get_traced_memory()
    finally:
        if not already_tracing:
            tracemalloc.stop()
    return round(max(peak_bytes, 1) / 1024.0, 3)


def _assert_sanity(slug: str, metrics: dict[str, Any]) -> None:
    """Verify core security and structural invariants before reporting timings."""
    if metrics.get("nftables_structural_issues", 0) != 0:
        raise RuntimeError(f"{slug}: unexpected nftables structural issues: {metrics}")
    if slug == CI_BUILD_SLUG:
        if metrics["attacks_blocked"] != metrics["attacks_total"]:
            raise RuntimeError(f"{slug}: failed to block all attacks: {metrics}")
        if metrics["legitimate_allowed"] != metrics["legitimate_total"]:
            raise RuntimeError(f"{slug}: false block on legitimate traffic: {metrics}")
    elif slug == MULTI_TENANT_SLUG:
        if metrics["fail_open_incidents"] != 0:
            raise RuntimeError(f"{slug}: fail-open incident detected: {metrics}")
        if metrics["post_rollout_probes_passed"] != metrics["post_rollout_probes_total"]:
            raise RuntimeError(f"{slug}: post-rollout probe failure: {metrics}")
    elif slug == SESSION_GOVERNOR_SLUG:
        if metrics["clean_packets_allowed"] != metrics["clean_packets_total"]:
            raise RuntimeError(f"{slug}: clean session continuity broken: {metrics}")
        if metrics["post_hijack_packets_leaked"] != 0 or metrics["nftables_scope_leak_count"] != 0:
            raise RuntimeError(f"{slug}: hijack or scope leak detected: {metrics}")


def run_benchmarks(*, runs: int = 20, seed: int = 42) -> dict[str, Any]:
    """Execute latency, memory, scaling, and baseline benchmarks for all 3 use cases."""
    runs_val = validate_int(runs, "runs", min_value=1, max_value=10000)
    seed_val = validate_seed(seed)
    scale_runs = max(1, min(runs_val, 5))

    # Pre-build all fixtures outside timed loops so setup never pollutes timings
    ci_fixture = default_ci_build_scenario(seed=seed_val, extra_artifact_fetches=0)
    ci_fixture_large = default_ci_build_scenario(seed=seed_val, extra_artifact_fetches=40)

    fleet_small = default_tenant_fleet(num_tenants=8, seed=seed_val)
    fleet_large = default_tenant_fleet(num_tenants=24, seed=seed_val)

    session_small = default_session_config(seed=seed_val, duration_seconds=180.0, tick_seconds=15.0, max_lease_seconds=90.0)
    session_large = default_session_config(seed=seed_val, duration_seconds=540.0, tick_seconds=15.0, max_lease_seconds=90.0)

    benchmarks: list[dict[str, Any]] = []

    # 1. CI/CD Build Runner Containment
    ci_full = run_ci_build_containment(ci_fixture, seed=seed_val, include_baseline=True)
    _assert_sanity(CI_BUILD_SLUG, ci_full["metrics"])
    ci_large_check = run_ci_build_containment(ci_fixture_large, seed=seed_val, include_baseline=False)
    _assert_sanity(CI_BUILD_SLUG, ci_large_check["metrics"])
    ci_sol_fn = lambda: run_ci_build_containment(ci_fixture, seed=seed_val, include_baseline=False)
    ci_base_fn = lambda: run_static_allowlist_baseline(ci_fixture)
    ci_large_fn = lambda: run_ci_build_containment(ci_fixture_large, seed=seed_val, include_baseline=False)

    ci_stats = _time_callable(ci_sol_fn, runs_val)
    ci_base_stats = _time_callable(ci_base_fn, runs_val)
    ci_large_stats = _time_callable(ci_large_fn, scale_runs)
    ci_peak_kb = _measure_peak_memory_kb(ci_sol_fn)

    benchmarks.append(
        {
            "slug": CI_BUILD_SLUG,
            "runs": runs_val,
            "mean_ms": ci_stats["mean_ms"],
            "p50_ms": ci_stats["p50_ms"],
            "p95_ms": ci_stats["p95_ms"],
            "ops_per_sec": ci_stats["ops_per_sec"],
            "peak_memory_kb": ci_peak_kb,
            "baseline_name": "static_boot_ip_allowlist",
            "baseline_mean_ms": ci_base_stats["mean_ms"],
            "scaling": [
                {
                    "label": "standard_25_events",
                    "workload_units": len(ci_fixture["events"]),
                    "runs": runs_val,
                    "mean_ms": ci_stats["mean_ms"],
                    "p95_ms": ci_stats["p95_ms"],
                    "ops_per_sec": ci_stats["ops_per_sec"],
                },
                {
                    "label": "scaled_105_events",
                    "workload_units": len(ci_fixture_large["events"]),
                    "runs": scale_runs,
                    "mean_ms": ci_large_stats["mean_ms"],
                    "p95_ms": ci_large_stats["p95_ms"],
                    "ops_per_sec": ci_large_stats["ops_per_sec"],
                },
            ],
            "quality_metrics": dict(ci_full["metrics"]),
        }
    )

    # 2. Multi-Tenant Policy Fleet Rollout
    mt_full = run_multi_tenant_rollout(fleet_small, seed=seed_val, include_baseline=True)
    _assert_sanity(MULTI_TENANT_SLUG, mt_full["metrics"])
    mt_large_check = run_multi_tenant_rollout(fleet_large, seed=seed_val, include_baseline=False)
    _assert_sanity(MULTI_TENANT_SLUG, mt_large_check["metrics"])
    mt_sol_fn = lambda: run_multi_tenant_rollout(fleet_small, seed=seed_val, include_baseline=False)
    mt_base_fn = lambda: run_naive_rollout_baseline(fleet_small)
    mt_large_fn = lambda: run_multi_tenant_rollout(fleet_large, seed=seed_val, include_baseline=False)

    mt_stats = _time_callable(mt_sol_fn, runs_val)
    mt_base_stats = _time_callable(mt_base_fn, runs_val)
    mt_large_stats = _time_callable(mt_large_fn, scale_runs)
    mt_peak_kb = _measure_peak_memory_kb(mt_sol_fn)

    benchmarks.append(
        {
            "slug": MULTI_TENANT_SLUG,
            "runs": runs_val,
            "mean_ms": mt_stats["mean_ms"],
            "p50_ms": mt_stats["p50_ms"],
            "p95_ms": mt_stats["p95_ms"],
            "ops_per_sec": mt_stats["ops_per_sec"],
            "peak_memory_kb": mt_peak_kb,
            "baseline_name": "naive_sequential_overwrite",
            "baseline_mean_ms": mt_base_stats["mean_ms"],
            "scaling": [
                {
                    "label": "fleet_8_tenants",
                    "workload_units": len(fleet_small),
                    "runs": runs_val,
                    "mean_ms": mt_stats["mean_ms"],
                    "p95_ms": mt_stats["p95_ms"],
                    "ops_per_sec": mt_stats["ops_per_sec"],
                },
                {
                    "label": "fleet_24_tenants",
                    "workload_units": len(fleet_large),
                    "runs": scale_runs,
                    "mean_ms": mt_large_stats["mean_ms"],
                    "p95_ms": mt_large_stats["p95_ms"],
                    "ops_per_sec": mt_large_stats["ops_per_sec"],
                },
            ],
            "quality_metrics": dict(mt_full["metrics"]),
        }
    )

    # 3. Long-Lived Streaming Session Lease Governor
    sg_full = run_session_lease_governor(session_small, seed=seed_val, include_baseline=True)
    _assert_sanity(SESSION_GOVERNOR_SLUG, sg_full["metrics"])
    sg_large_check = run_session_lease_governor(session_large, seed=seed_val, include_baseline=False)
    _assert_sanity(SESSION_GOVERNOR_SLUG, sg_large_check["metrics"])
    sg_sol_fn = lambda: run_session_lease_governor(session_small, seed=seed_val, include_baseline=False)
    sg_base_fn = lambda: run_unbounded_cache_baseline(session_small)
    sg_large_fn = lambda: run_session_lease_governor(session_large, seed=seed_val, include_baseline=False)

    sg_stats = _time_callable(sg_sol_fn, runs_val)
    sg_base_stats = _time_callable(sg_base_fn, runs_val)
    sg_large_stats = _time_callable(sg_large_fn, scale_runs)
    sg_peak_kb = _measure_peak_memory_kb(sg_sol_fn)

    benchmarks.append(
        {
            "slug": SESSION_GOVERNOR_SLUG,
            "runs": runs_val,
            "mean_ms": sg_stats["mean_ms"],
            "p50_ms": sg_stats["p50_ms"],
            "p95_ms": sg_stats["p95_ms"],
            "ops_per_sec": sg_stats["ops_per_sec"],
            "peak_memory_kb": sg_peak_kb,
            "baseline_name": "unbounded_ip_cache_flat_scope",
            "baseline_mean_ms": sg_base_stats["mean_ms"],
            "scaling": [
                {
                    "label": "session_180s_13_ticks",
                    "workload_units": sg_full["metrics"]["total_packets_evaluated"],
                    "runs": runs_val,
                    "mean_ms": sg_stats["mean_ms"],
                    "p95_ms": sg_stats["p95_ms"],
                    "ops_per_sec": sg_stats["ops_per_sec"],
                },
                {
                    "label": "session_540s_37_ticks",
                    "workload_units": int(sg_large_check["metrics"]["total_packets_evaluated"]),
                    "runs": scale_runs,
                    "mean_ms": sg_large_stats["mean_ms"],
                    "p95_ms": sg_large_stats["p95_ms"],
                    "ops_per_sec": sg_large_stats["ops_per_sec"],
                },
            ],
            "quality_metrics": dict(sg_full["metrics"]),
        }
    )

    return {
        "seed": seed_val,
        "runs": runs_val,
        "benchmarks": benchmarks,
    }


def _parse_positive_int(raw: str) -> int:
    try:
        val = int(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"Expected integer, got {raw!r}") from exc
    if val < 1:
        raise argparse.ArgumentTypeError(f"Value must be >= 1, got {val}")
    return val


def _parse_non_negative_int(raw: str) -> int:
    try:
        val = int(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"Expected integer, got {raw!r}") from exc
    if val < 0:
        raise argparse.ArgumentTypeError(f"Value must be >= 0, got {val}")
    return val


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m benchmarks.bench_use_cases",
        description="Run offline performance, memory, and security-quality benchmarks.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit structured JSON benchmark output.",
    )
    parser.add_argument(
        "--runs",
        type=_parse_positive_int,
        default=20,
        help="Timed iterations per use case (default: 20).",
    )
    parser.add_argument(
        "--seed",
        type=_parse_non_negative_int,
        default=42,
        help="Deterministic PRNG seed (default: 42).",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    payload = run_benchmarks(runs=args.runs, seed=args.seed)

    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
        return 0

    print("=" * 96)
    print(f"EGRESS POLICY FIREWALL - OFFLINE BENCHMARKS (runs={payload['runs']}, seed={payload['seed']})")
    print("=" * 96)
    header = f"{'Use Case':<36} {'Mean(ms)':>9} {'P50(ms)':>9} {'P95(ms)':>9} {'Ops/s':>9} {'PeakKB':>9} {'Base(ms)':>9}"
    print(header)
    print("-" * 96)
    for row in payload["benchmarks"]:
        print(
            f"{row['slug']:<36} "
            f"{row['mean_ms']:>9.3f} "
            f"{row['p50_ms']:>9.3f} "
            f"{row['p95_ms']:>9.3f} "
            f"{row['ops_per_sec']:>9.1f} "
            f"{row['peak_memory_kb']:>9.1f} "
            f"{row['baseline_mean_ms']:>9.3f}"
        )
    print("-" * 96)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
