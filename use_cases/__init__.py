"""Practical offline use cases for `egress_firewall`."""

from __future__ import annotations

from typing import Any

from ._common import validate_seed
from .ci_build_runner_containment import (
    USE_CASE_SLUG as CI_BUILD_SLUG,
    USE_CASE_SUMMARY as CI_BUILD_SUMMARY,
    USE_CASE_TITLE as CI_BUILD_TITLE,
    default_ci_build_scenario,
    run_ci_build_containment,
    run_static_allowlist_baseline,
)
from .long_lived_session_lease_governor import (
    USE_CASE_SLUG as SESSION_GOVERNOR_SLUG,
    USE_CASE_SUMMARY as SESSION_GOVERNOR_SUMMARY,
    USE_CASE_TITLE as SESSION_GOVERNOR_TITLE,
    default_session_config,
    run_session_lease_governor,
    run_unbounded_cache_baseline,
)
from .multi_tenant_policy_rollout import (
    USE_CASE_SLUG as MULTI_TENANT_SLUG,
    USE_CASE_SUMMARY as MULTI_TENANT_SUMMARY,
    USE_CASE_TITLE as MULTI_TENANT_TITLE,
    default_tenant_fleet,
    run_multi_tenant_rollout,
    run_naive_rollout_baseline,
)

USE_CASE_REGISTRY: tuple[dict[str, str], ...] = (
    {
        "slug": CI_BUILD_SLUG,
        "title": CI_BUILD_TITLE,
        "summary": CI_BUILD_SUMMARY,
        "module": f"use_cases/{CI_BUILD_SLUG}.py",
    },
    {
        "slug": MULTI_TENANT_SLUG,
        "title": MULTI_TENANT_TITLE,
        "summary": MULTI_TENANT_SUMMARY,
        "module": f"use_cases/{MULTI_TENANT_SLUG}.py",
    },
    {
        "slug": SESSION_GOVERNOR_SLUG,
        "title": SESSION_GOVERNOR_TITLE,
        "summary": SESSION_GOVERNOR_SUMMARY,
        "module": f"use_cases/{SESSION_GOVERNOR_SLUG}.py",
    },
)


def run_all_use_cases(*, seed: int = 42) -> dict[str, Any]:
    """Execute all three practical use cases deterministically offline."""
    seed_val = validate_seed(seed)
    return {
        "seed": seed_val,
        "use_cases": [
            run_ci_build_containment(seed=seed_val),
            run_multi_tenant_rollout(seed=seed_val),
            run_session_lease_governor(seed=seed_val),
        ],
    }


__all__ = [
    "CI_BUILD_SLUG",
    "MULTI_TENANT_SLUG",
    "SESSION_GOVERNOR_SLUG",
    "USE_CASE_REGISTRY",
    "default_ci_build_scenario",
    "default_session_config",
    "default_tenant_fleet",
    "run_all_use_cases",
    "run_ci_build_containment",
    "run_multi_tenant_rollout",
    "run_naive_rollout_baseline",
    "run_session_lease_governor",
    "run_static_allowlist_baseline",
    "run_unbounded_cache_baseline",
]
