"""Shared strict validation and defensive-copy utilities for practical use cases."""

from __future__ import annotations

import copy
import math
from collections.abc import Iterable, Iterator, Mapping
from typing import Any, Optional


def validate_seed(seed: Any) -> int:
    """Validate that `seed` is a non-negative integer (rejecting booleans)."""
    if isinstance(seed, bool) or not isinstance(seed, int) or seed < 0:
        raise ValueError(f"seed must be a non-negative integer, got {seed!r}")
    return seed


def validate_int(
    value: Any,
    name: str,
    *,
    min_value: int = 1,
    max_value: Optional[int] = None,
) -> int:
    """Validate an integer parameter strictly, rejecting booleans and out-of-range values."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer, got {value!r}")
    if value < min_value:
        raise ValueError(f"{name} must be >= {min_value}, got {value}")
    if max_value is not None and value > max_value:
        raise ValueError(f"{name} must be <= {max_value}, got {value}")
    return value


def validate_finite_float(
    value: Any,
    name: str,
    *,
    min_value: float = 0.0,
    strict_gt: bool = True,
    max_value: Optional[float] = None,
) -> float:
    """Validate a finite numeric parameter strictly, rejecting booleans, NaN, and Inf."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a finite number, got {value!r}")
    num = float(value)
    if not math.isfinite(num):
        raise ValueError(f"{name} must be finite, got {value!r}")
    if strict_gt:
        if num <= min_value:
            raise ValueError(f"{name} must be > {min_value}, got {value}")
    else:
        if num < min_value:
            raise ValueError(f"{name} must be >= {min_value}, got {value}")
    if max_value is not None and num > max_value:
        raise ValueError(f"{name} must be <= {max_value}, got {value}")
    return num


def validate_bool(value: Any, name: str) -> bool:
    """Validate that `value` is strictly a boolean."""
    if not isinstance(value, bool):
        raise ValueError(f"{name} must be a bool, got {type(value).__name__}")
    return value


def validate_non_empty_str(value: Any, name: str) -> str:
    """Validate that `value` is a non-empty, non-whitespace string."""
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a string, got {type(value).__name__}")
    stripped = value.strip()
    if not stripped:
        raise ValueError(f"{name} must not be empty or whitespace-only")
    return stripped


def deep_clone_value(value: Any, name: str, *, _depth: int = 0) -> Any:
    """Return a deep defensive copy of `value`, safely materializing iterators."""
    if _depth > 32:
        raise ValueError(f"{name} exceeds maximum nesting depth")
    if isinstance(value, Iterator):
        return [deep_clone_value(item, f"{name}[{idx}]", _depth=_depth + 1) for idx, item in enumerate(value)]
    if isinstance(value, Mapping):
        cloned_map: dict[Any, Any] = {}
        for k, v in value.items():
            cloned_map[deep_clone_value(k, f"{name}.key", _depth=_depth + 1)] = deep_clone_value(
                v, f"{name}[{k!r}]", _depth=_depth + 1
            )
        return cloned_map
    if isinstance(value, list):
        return [deep_clone_value(item, f"{name}[{idx}]", _depth=_depth + 1) for idx, item in enumerate(value)]
    if isinstance(value, tuple):
        return tuple(deep_clone_value(item, f"{name}[{idx}]", _depth=_depth + 1) for idx, item in enumerate(value))
    try:
        return copy.deepcopy(value)
    except Exception as exc:
        raise ValueError(f"{name} could not be defensively copied: {exc}") from exc


def deep_clone_mapping(mapping: Any, name: str) -> dict[str, Any]:
    """Validate a Mapping and return a deep-copied plain dict with string keys checked."""
    if not isinstance(mapping, Mapping):
        raise ValueError(f"{name} must be a mapping, got {type(mapping).__name__}")
    cloned: dict[str, Any] = {}
    for key, val in mapping.items():
        if not isinstance(key, str):
            raise ValueError(f"{name} keys must be strings, got {type(key).__name__}")
        cloned[key] = deep_clone_value(val, f"{name}[{key!r}]")
    return cloned


def materialize_sequence(
    items: Any,
    name: str,
    *,
    allow_empty: bool = False,
) -> list[Any]:
    """Materialize an iterable (including generators) into a deep-copied list.

    Rejects None, strings, bytes, mappings, and non-iterables.
    """
    if items is None or isinstance(items, (str, bytes, bytearray, Mapping)) or not isinstance(items, Iterable):
        raise ValueError(f"{name} must be a non-string sequence or iterable, got {type(items).__name__}")
    materialized = [deep_clone_value(entry, f"{name}[{idx}]") for idx, entry in enumerate(items)]
    if not allow_empty and not materialized:
        raise ValueError(f"{name} must not be empty")
    return materialized
