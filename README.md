# Fail-Closed DNS-Bound Network Egress Policy Engine for Sandboxes

Five-tier fail-closed sandbox egress policy evaluator with bounded-lease DNS-to-IP allow sets, DoT/DoH anti-bypass rules, and hot-reload validation.

Inspired by and referencing the [OpenSandbox Network Egress Architecture](https://open-sandbox.ai/architecture/network/egress).

---

## Problem Statement

Untrusted code and autonomous agent sandboxes require outbound network policy enforcement that cannot be bypassed by:

- **Direct raw IP connections** skipping hostname inspection,
- **Encrypted DNS tunneling** over DNS-over-TLS (`TCP/UDP 853`) or public DNS-over-HTTPS (`TCP/UDP 443` to `1.1.1.1`, `8.8.8.8`, `9.9.9.9`, etc.),
- **DNS rebinding attacks** where an allowed external hostname resolves to cloud instance metadata (`169.254.169.254`, `fd00:ec2::254`) or private VPC networks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`),
- **Permissive per-request or per-sandbox overrides** attempting to punch holes in cluster-wide metadata/VPC protections, or
- **Partial hot-reload updates** leaving a transient fail-open window when a malformed policy overlay is pushed.

---

## Core Architecture

### 1. Strict 5-Tier Fail-Closed Precedence

Every outbound packet is evaluated strictly top-to-bottom across five tiers (`egress_firewall/policy.py`):

| Tier | Name | Scope & Precedence Invariant |
| :--- | :--- | :--- |
| **Tier 1** | **Port Cap & Anti-Bypass** | Unconditionally blocks port `853` (DNS-over-TLS), disallowed L4 protocols (anything outside `tcp`/`udp`), and destination ports above the platform port ceiling (default `49151`). Never overridable by sandbox rules. |
| **Tier 2** | **Platform Deny Floor** | Non-overridable deny floor blocking cloud instance metadata (`169.254.169.254/32`, `fd00:ec2::254/128`), link-local (`169.254.0.0/16`, `fe80::/10`), loopback (`127.0.0.0/8`, `::1/128`), RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), RFC 4193 IPv6 ULA (`fc00::/7`), reserved/multicast ranges, IPv4-embedded IPv6 transition addresses (`::ffff:0:0/96`, 6to4, Teredo), and configured public DoH resolver IPs on port `443`. |
| **Tier 3** | **Platform Allow Floor** | Operator-defined cluster-essential endpoints (such as the sandbox policy DNS proxy `100.64.0.53:53` and telemetry gateway `100.64.0.10:443`) so sandbox policies cannot sever control-plane plumbing. |
| **Tier 4** | **Per-Sandbox `networkPolicy`** | Tenant CIDR, port, exact domain (`api.github.com`), and wildcard subdomain (`*.example.com`) rules. Within Tier 4, **`deny` strictly beats `allow`** regardless of declaration order. Domain allows unlock packets only when backed by an active DNS-coupled bounded-TTL IP grant scoped to the rule's permitted ports and protocols. |
| **Tier 5** | **Sandbox `defaultAction`** | Unmatched traffic follows `defaultAction`, which defaults to `DENY`. This includes public IPs without a matching rule or active DNS lease. Malformed inputs and internal evaluator exceptions fail closed. |

### 2. DNS-Coupled Bounded-Lease IP Grant Table & Rebinding Defense

1. Sandboxes resolve hostnames exclusively through `DNSLeaseProxy` (`egress_firewall/dns_lease.py`).
2. Denied domains receive `REFUSED` (or configurable `NXDOMAIN`) immediately without upstream lookup.
3. For allowed domains, **every** `A` / `AAAA` record in the upstream RRset is validated against the **Tier-2 Platform Deny Floor** before any grant is committed. If *any* record in a single or split-answer RRset resolves to `169.254.169.254`, `10.0.0.5`, `192.168.1.1`, loopback, or IPv6 ULA/IMDS, the entire response is rejected atomically with **zero IP grants inserted**.
4. Before returning the DNS answer, the proxy inserts all validated public IPs into `IPGrantTable` atomically. A lease granted at $`t_0`$ expires at $`t_0 + \mathrm{TTL}_{\mathrm{clamped}}`$. The proxy clamps the TTL between `min_lease_seconds` and `max_lease_seconds`.
5. Active connections can use `refresh_lease()` to extend a live lease up to $`t_0 + L_{\max}`$, where $`L_{\max}`$ is `max_lease_seconds`. Once expired, leases cannot be revived without re-resolving through the DNS policy proxy.

### 3. Transactional Hot-Reload & Deterministic `nftables` Compilation

- `validate_sandbox_policy()` (`egress_firewall/policy.py`) and `compile_policy()` (`egress_firewall/compiler.py`) validate candidate JSON/dict overlays (strict CIDR prefixes via `ipaddress.ip_network`, port ranges `1..65535`, domain syntax, unknown-field rejection, and `defaultAction`) into an immutable `PolicyAST` with SHA-256 fingerprinting and Tier 1–2 dominance warnings.
- `render_nftables_ruleset()` compiles the `PolicyAST` and active leases into a deterministic `table inet sandbox_egress` ruleset with `ipaddress.collapse_addresses` interval sets and dynamic `flags dynamic, timeout` lease sets.
- `EgressPolicyEngine.hot_reload()` compiles candidate overlays off-path first: if validation fails on any rule, it raises `PolicyValidationError` while preserving the active policy snapshot intact with **zero fail-open window**. When a valid reload removes or denies a previously allowed domain, orphaned dynamic IP leases for that domain are revoked inside the same atomic swap transaction.

---

## Architecture Diagram

![DNS grants, ordered packet checks and validated updates control sandbox egress.](docs/architecture.svg)

---

## CODE MAP

| File | Responsibility |
| :--- | :--- |
| `egress_firewall/__init__.py` | Public package surface exporting the 5-tier policy engine, DNS proxy, lease store, AST/`nftables` compiler, and verifier APIs. |
| `egress_firewall/policy.py` | Five-tier CIDR/port/domain rule model, strict schema validator, DoT/DoH & IPv6-transition anti-bypass floors, structured `AuditLogger`, and transactional `EgressPolicyEngine` hot-reload manager. |
| `egress_firewall/dns_lease.py` | Deterministic `ManualClock`, `UpstreamDNSResolver`, `IPGrantTable` with bounded-TTL active-connection refresh, and `DNSLeaseProxy` with atomic all-or-nothing Tier-2 DNS-rebinding defense. |
| `egress_firewall/compiler.py` | `PolicyAST` compiler with CIDR interval collapsing and dominance warnings, deterministic `nftables` set/chain renderer, structural ruleset verifier, and `EgressSimulationVerifier`. |
| `egress_firewall/cli.py` | Runnable CLI executing a 19-step attack & lease-lifecycle verification trace, `--print-nftables` renderer, `--print-audit` JSONL exporter, and `--policy-file` validator. |
| `egress_firewall/__main__.py` | Module execution entrypoint enabling `python -m egress_firewall`. |
| `tests/__init__.py` | Unit test package marker. |
| `tests/test_firewall.py` | `unittest` suite verifying Tier 1–2 non-overridable precedence, DoT/DoH & DNS-rebinding blocks, bounded-TTL lease expiry & refresh bounds, atomic hot-reload rollback, and `nftables` compilation. |
| `tests/test_use_cases.py` | Unit, invariant, baseline-differentiation, defensive-copy isolation, edge-case validation, `PYTHONHASHSEED` determinism, and benchmark harness tests across all practical use cases. |
| `use_cases/__init__.py` | Public registry and unified runner (`run_all_use_cases`) for the three offline practical use cases. |
| `use_cases/__main__.py` | CLI entrypoint (`python -m use_cases [--json] [--seed N]`) executing all practical use cases offline. |
| `use_cases/_common.py` | Strict input validation (booleans, non-finite floats, duplicates, whitespace) and deep defensive copying helpers. |
| `use_cases/ci_build_runner_containment.py` | Multi-stage CI/CD build runner supply-chain containment (`fetch-deps` to `hermetic-test`) with CDN rotation, split-RRset rebinding defense, DoT/DoH blocking, and static boot-time IP allowlist baseline comparison. |
| `use_cases/multi_tenant_policy_rollout.py` | Multi-tenant sandbox fleet GitOps rollout controller exercising canary dry-runs, atomic rollback on malformed overlays, Tier 1–2 shadow advisories, lease revocation/rescoping, and `nftables` verification. |
| `use_cases/long_lived_session_lease_governor.py` | Discrete-event streaming agent session governor exercising bounded lease refresh, hard ceiling expiry, mid-session DNS rebinding detection on re-resolution, and multi-rule transport scope isolation. |
| `benchmarks/__init__.py` | Offline benchmark package export (`run_benchmarks`). |
| `benchmarks/bench_use_cases.py` | Wall-clock (`time.perf_counter`) latency/throughput, isolated `tracemalloc` peak memory, multi-scale, and baseline comparison harness (`python -m benchmarks.bench_use_cases`). |

---

## Practical Use Cases

Three standalone offline workflows under `use_cases/` exercise `EgressPolicyEngine`, `DNSLeaseProxy`, `IPGrantTable`, `ManualClock`, `compile_policy`, and `verify_nftables_structure` on realistic sandbox security workloads:

1. **CI/CD Build Runner Supply-Chain Egress Containment (`use_cases/ci_build_runner_containment.py`)**:
   Enforces five-tier fail-closed egress across `fetch-deps` and `hermetic-test` build stages. Exercises dual-stack IPv4/IPv6 registry resolution, mid-build CDN IP rotation, split-RRset DNS rebinding rejection (`tier2-deny-dns-rebinding` with zero partial grants), IPv4/IPv4-mapped/6to4 IMDS SSRF and DoT/DoH blocking despite untrusted PR policy overrides, and atomic `hot_reload()` lease revocation upon entering `hermetic-test` while keeping Tier-3 cluster telemetry reachable. Compared against a boot-time static IP allowlist baseline (`run_static_allowlist_baseline`).
2. **Multi-Tenant Sandbox Fleet Policy Rollout & Drift Auditor (`use_cases/multi_tenant_policy_rollout.py`)**:
   Audits GitOps v2 policy rollouts across a fleet of isolated agent sandboxes (`finance`, `research`, `code-review`, `support`) with live DNS leases. Runs off-path `dry_run_reload()`, transactional `hot_reload()` with atomic rollback on malformed overlays, Tier 1–2 shadow-rule advisory accounting, automatic revocation of removed-domain leases and transport rescoping of narrowed-port leases in both packet verdicts and compiled `nftables` sets, and post-rollout security probes. Compared against a non-transactional sequential rule-overwrite baseline (`run_naive_rollout_baseline`).
3. **Long-Lived Agent Streaming Session Lease Governor & Rebinding Watchdog (`use_cases/long_lived_session_lease_governor.py`)**:
   Drives concurrent persistent agent flows (LLM HTTPS gateway, IPv6 wide-port-range gRPC vector stream, dual-rule `tcp/443` + `udp/8125` metrics collector, and a partner webhook hijacked mid-session) over a deterministic `ManualClock` timeline. Verifies active-connection lease refresh up to `max_lease_seconds`, mandatory re-resolution on ceiling expiry catching mid-session DNS rebinding while cleanly recovering rotated public endpoints, and zero cross-protocol leakage (`tcp/8125`, `udp/443`) in runtime checks and `nftables`. Compared against an unbounded-cache flat-scope baseline (`run_unbounded_cache_baseline`).

Run all three practical use cases offline:

```bash
python -m use_cases
python -m use_cases --json --seed 42
```

---

## Benchmarks

Run the deterministic offline benchmark suite (wall-clock latency via `time.perf_counter()` with fixture setup excluded from timed loops, peak memory measured in an isolated `tracemalloc` pass, symmetric baseline timings, and multi-scale checks):

```bash
python -m benchmarks.bench_use_cases
python -m benchmarks.bench_use_cases --json --runs 20 --seed 42
```

Measured locally on Windows (Python 3.13, stdlib-only, `--runs 20 --seed 42`, deterministic quality metrics verified invariant across `PYTHONHASHSEED`):

| Use Case | Workload | Mean (ms) | P50 (ms) | P95 (ms) | Ops/s | Peak Mem (KiB) | Baseline Mean (ms) | Deterministic Security Outcome vs. Baseline |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| `ci_build_runner_containment` | 25 events (scaled: 105 events = 7.86 ms) | 2.65 | 2.54 | 3.22 | 376.8 | 79.8 | 1.81 | 13/13 attacks blocked vs. 5/13 static baseline; 0 vs. 1 CDN-rotation false blocks; 4 leases revoked on hermetic transition |
| `multi_tenant_policy_rollout` | 8 tenants (scaled: 24 tenants = 30.44 ms) | 11.39 | 9.95 | 15.48 | 87.8 | 156.8 | 3.55 | 0 vs. 12 fail-open incidents (4 stale-lease leaks prevented); 2/2 malformed rollouts rolled back atomically; 4/4 leases rescoped cleanly |
| `long_lived_session_lease_governor` | 180s / 110 pkts (scaled: 540s / 314 pkts = 13.62 ms) | 6.31 | 5.85 | 9.10 | 158.5 | 101.4 | 0.63 | 100% clean continuity (52/52); 0 vs. 7 post-hijack packet leaks; 0 vs. 26 cross-protocol leaks; 0 `nftables` scope leaks |

*Note: Wall-clock latency varies with CPU load and platform, while `quality_metrics` are strictly deterministic for a given `--seed`.*

---

## Run & Test Instructions

Requires **Python 3.10+** with zero third-party packages (`stdlib` only).

### Run the End-to-End Security & Lease Simulation

```bash
python -m egress_firewall
```

Print the compiled `nftables` (`table inet sandbox_egress`) ruleset and structured JSONL audit log:

```bash
python -m egress_firewall --print-nftables
python -m egress_firewall --print-audit
```

Validate and dry-run compile a custom JSON sandbox policy overlay:

```bash
python -m egress_firewall --policy-file path/to/policy.json --print-nftables
```

### Run the Unit Test Suite

```bash
python -m unittest discover -s tests -v
```

---

## References

- OpenSandbox Network Egress Architecture: <https://open-sandbox.ai/architecture/network/egress>
