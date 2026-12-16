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
| **Tier 5** | **Sandbox `defaultAction`** | Fail-closed `DENY` by default. Malformed IPs, invalid ports/protocols, un-leased raw public IP connects, expired DNS leases, and internal evaluator exceptions all fail closed to `DENY`. |

### 2. DNS-Coupled Bounded-Lease IP Grant Table & Rebinding Defense

1. Sandboxes resolve hostnames exclusively through `DNSLeaseProxy` (`egress_firewall/dns_lease.py`).
2. Denied domains receive `REFUSED` (or configurable `NXDOMAIN`) immediately without upstream lookup.
3. For allowed domains, **every** `A` / `AAAA` record in the upstream RRset is validated against the **Tier-2 Platform Deny Floor** before any grant is committed. If *any* record in a single or split-answer RRset resolves to `169.254.169.254`, `10.0.0.5`, `192.168.1.1`, loopback, or IPv6 ULA/IMDS, the entire response is rejected atomically with **zero IP grants inserted**.
4. Validated public IPs are atomically inserted into `IPGrantTable` with a bounded expiration (`clock + clamped_ttl`, capped by `max_lease_seconds`) *before* returning the DNS answer.
5. Active connections can extend live leases via `refresh_lease()`, strictly bounded by `granted_at + max_lease_seconds`. Once expired, leases cannot be revived without re-resolving through the DNS policy proxy.

### 3. Transactional Hot-Reload & Deterministic `nftables` Compilation

- `validate_sandbox_policy()` and `compile_policy()` (`egress_firewall/compiler.py`) validate candidate JSON/dict overlays (strict CIDR prefixes via `ipaddress.ip_network`, port ranges `1..65535`, domain syntax, unknown-field rejection, and `defaultAction`) into an immutable `PolicyAST` with SHA-256 fingerprinting and Tier 1–2 dominance warnings.
- `render_nftables_ruleset()` compiles the `PolicyAST` and active leases into a deterministic `table inet sandbox_egress` ruleset with `ipaddress.collapse_addresses` interval sets and dynamic `flags dynamic, timeout` lease sets.
- `EgressPolicyEngine.hot_reload()` compiles candidate overlays off-path first: if validation fails on any rule, it raises `PolicyValidationError` while preserving the active policy snapshot intact with **zero fail-open window**. When a valid reload removes or denies a previously allowed domain, orphaned dynamic IP leases for that domain are revoked inside the same atomic swap transaction.

---

## Architecture Diagram

```mermaid
flowchart TD
    DNSReq["Sandbox Outbound DNS Query (A / AAAA)"] --> DNSProxy["DNSLeaseProxy (Domain Policy + Tier-2 Rebinding Guard)"]
    DNSProxy -->|"Denied or Rebinding IP (169.254.169.254 / RFC1918)"| DNSReject["REFUSED / NXDOMAIN + Zero Grants"]
    DNSProxy -->|"Allowed Public A/AAAA RRset"| GrantTable["Bounded-Lease IP Grant Table (clock + TTL <= max_lease_seconds)"]

    PktReq["Sandbox Outbound TCP / UDP Packet"] --> T1["Tier 1: Port Cap & Anti-Bypass (Block Port 853 DoT, Non-TCP/UDP, Port > Ceiling)"]
    T1 -->|"Blocked"| AuditDeny["DENY Verdict + Structured Audit Log"]
    T1 -->|"Pass"| T2["Tier 2: Platform Deny Floor (RFC1918, Loopback, Link-Local, IMDS, DoH :443)"]
    T2 -->|"Blocked (Non-Overridable)"| AuditDeny
    T2 -->|"Pass"| T3["Tier 3: Platform Allow Floor (Cluster DNS Proxy & Telemetry)"]
    T3 -->|"Matched"| AuditAllow["ALLOW Verdict + Structured Audit Log"]
    T3 -->|"Pass"| T4Deny["Tier 4a: Sandbox Explicit DENY Rules (Port / CIDR / Domain)"]
    T4Deny -->|"Matched (Deny Beats Allow)"| AuditDeny
    T4Deny -->|"Pass"| T4Allow["Tier 4b: Static CIDR ALLOW + Scoped Active DNS Lease Lookup"]
    GrantTable -.->|"Active Non-Expired Lease"| T4Allow
    T4Allow -->|"Matched"| AuditAllow
    T4Allow -->|"No Lease / Expired"| T5["Tier 5: Sandbox defaultAction (Fail-Closed DENY)"]
    T5 -->|"Default DENY"| AuditDeny

    HotReload["Candidate JSON / Dict Policy Overlay"] --> Compiler["Dry-Run Validator & PolicyAST Compiler"]
    Compiler -->|"Validation Error"| Rollback["Atomic Reject (Active Snapshot Preserved)"]
    Compiler -->|"Validated Snapshot"| NftOut["Deterministic nftables Ruleset (table inet sandbox_egress)"]
```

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
