"""CLI runner for practical use cases (`python -m use_cases [--json] [--seed N]`)."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Optional, Sequence

from . import run_all_use_cases
from ._common import validate_seed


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
        prog="python -m use_cases",
        description="Run practical offline egress-policy-firewall use cases.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit structured JSON output.",
    )
    parser.add_argument(
        "--seed",
        type=_parse_non_negative_int,
        default=42,
        help="Deterministic PRNG seed (non-negative integer, default: 42).",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    seed_val = validate_seed(args.seed)
    payload = run_all_use_cases(seed=seed_val)

    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
        return 0

    print("=" * 80)
    print(f"EGRESS POLICY FIREWALL - PRACTICAL USE CASES (seed={seed_val})")
    print("=" * 80)
    for uc in payload["use_cases"]:
        print(f"[{uc['slug']}] {uc['title']}")
        print(f"  Summary : {uc['summary']}")
        metrics_pairs = ", ".join(f"{k}={v}" for k, v in sorted(uc["metrics"].items()))
        print(f"  Metrics : {metrics_pairs}")
        print("-" * 80)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
