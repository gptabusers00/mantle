# Architecture

This document covers (1) the request flow, (2) the check catalogue, (3) the Mantle gas model, and (4) the assumptions behind every estimate.

## Request flow

```mermaid
sequenceDiagram
  participant UI as Frontend
  participant API as FastAPI /api/analyze
  participant Fetch as source_fetcher
  participant Static as static_analyzer
  participant LLM as llm_client
  participant Gas as gas_model
  participant Cache as on-disk cache

  UI->>API: POST /api/analyze { sample | address | source }
  alt address provided
    API->>Fetch: fetch_by_address(addr, network)
    Fetch->>Fetch: Mantlescan getsourcecode
    Fetch-->>API: source + contract name
  else sample provided
    API->>Fetch: load_sample(name)
    Fetch-->>API: source from /samples
  end
  API->>Static: analyze_source(src)
  Static-->>API: List[Finding]
  alt mode=live and key set
    API->>Cache: lookup by sha256(src+model)
    Cache-->>API: hit?  yes → return enrichment
    Cache-->>API: miss → continue
    API->>LLM: enrich(src, findings)
    LLM-->>API: explanation/exploit/fix per finding
    API->>Cache: store
  else mode=demo
    API->>Cache: load samples/cached_reports/{name}.json
    Cache-->>API: hand-authored LLM enrichment
  end
  API->>Gas: summarize(findings)
  Gas-->>API: GasSummary (MNT, USD)
  API-->>UI: Report
```

## Components

### Backend (Python 3.11 + FastAPI)

| File | Responsibility |
|---|---|
| `backend/app/main.py` | FastAPI app, mounts API + static frontend |
| `backend/app/api/routes.py` | `/api/health`, `/api/samples`, `/api/sample/{name}`, `/api/analyze` |
| `backend/app/config.py` | Loads env into a frozen `Settings` dataclass with safe defaults |
| `backend/app/core/static_analyzer.py` | The deterministic engine — 25 check functions |
| `backend/app/core/source_utils.py` | Comment/string stripping, function-span extraction, snippets |
| `backend/app/core/llm_client.py` | Provider-agnostic (Anthropic / OpenAI), disk-cached |
| `backend/app/core/source_fetcher.py` | Mantlescan + Blockscout fallback + bundled samples |
| `backend/app/core/gas_model.py` | The Mantle L2 cost model (see below) |
| `backend/app/core/report_builder.py` | Orchestrates analyzer + enrichment + gas summary |
| `backend/app/models/schemas.py` | Pydantic models for the public API |

### Frontend

Single-file HTML + small vanilla JS + Tailwind CDN. No build step.

- `frontend/index.html` — markup + Tailwind theme
- `frontend/app.js` — tab switching, API calls, finding renderer
- `frontend/styles.css` — severity colors, code-block typography

### Why no Solidity compiler?

Running `solc` per request would add 1–2s latency and a 30MB+ container. The check coverage we get from comment-stripped regex over Solidity source is sufficient for the finding classes we care about, and the LLM layer compensates for context the regex misses. If we hit precision limits we can swap to a real parser (e.g. `tree-sitter-solidity`) behind the same `analyze_source(src) -> List[Finding]` contract.

## Check catalogue

### Security (SEC-001…SEC-013)

| ID | Severity | Catches |
|---|---|---|
| SEC-001 | High | `tx.origin` used for authorization |
| SEC-002 | Critical | Reentrancy — external call before state update |
| SEC-003 | Medium | Unchecked return value from low-level `.call{}()` |
| SEC-004 | High | Weak randomness via `block.timestamp` / `prevrandao` / `blockhash` |
| SEC-005 | Critical | Missing access control on externally-callable state-changing functions |
| SEC-006 | Critical | `delegatecall` to a user-supplied target |
| SEC-007 | High | `selfdestruct` (EIP-6780 + operational risk) |
| SEC-008 | High | Denial-of-service: revert inside a loop blocks the batch |
| SEC-009 | Medium | Single-step `transferOwnership` (no two-step accept) |
| SEC-010 | High | Use of deprecated `latestAnswer` |
| SEC-011 | High | `latestRoundData` consumed without `updatedAt` / `answeredInRound` checks |
| SEC-012 | High | Single-block DEX reserve ratio used as a price oracle |
| SEC-013 | Medium | Swap exposes user to unlimited slippage |

### Gas (GAS-001…GAS-008)

| ID | Severity | Catches | Approx. savings |
|---|---|---|---|
| GAS-001 | Gas | Long `require` string instead of custom error | ~50 gas / call |
| GAS-002 | Gas | External-facing `memory` parameter should be `calldata` | ~200 gas / call |
| GAS-003 | Gas | State variable written inside a loop | ~2,000 gas / loop |
| GAS-004 | Gas | Loop counter could use `unchecked { ++i; }` | ~30 gas / iteration |
| GAS-005 | Gas | Redundant `== true` / `== false` | ~15 gas |
| GAS-006 | Gas | Redundant zero initialization | ~10 gas |
| GAS-007 | Gas | `public` function that could be `external` | ~120 gas / call |
| GAS-008 | Gas | State-variable order wastes a storage slot | ~2,100 gas / cold path |

### Mantle-specific (MNT-001…MNT-004)

| ID | Severity | Catches |
|---|---|---|
| MNT-001 | Critical | Hard-coded Ethereum-mainnet token address (WETH, stETH, USDT, USDC, DAI) — wrong on Mantle (chain 5000) |
| MNT-002 | High | `block.number` arithmetic used as a clock — fragile across L2 block cadence |
| MNT-003 | Medium | Hard-coded `gas:` field in a low-level call — fragile vs L2 opcode pricing + EigenDA DA costs |
| MNT-004 | Low | Contract appears to be a router/staking/vault but does not reference any Mantle ecosystem asset (MNT/WMNT/mETH/fBTC/USDY) |

## The Mantle gas model

Mantle is an EVM-equivalent L2 that posts data availability to **EigenDA** (Mantle Network is built on the OP Stack with EigenDA as the DA layer). User-visible fees therefore have two components:

1. **L2 execution gas** — paid in MNT. Opcode prices follow the standard EVM schedule. The L2 sequencer sets a base fee that has historically been on the order of 0.01–0.05 gwei — orders of magnitude cheaper than Ethereum L1.
2. **L1/DA data cost** — every L2 transaction has a per-byte data component that ultimately reflects EigenDA + L1 batch posting prices. This is what makes calldata-heavy patterns more expensive *in absolute terms* than memory on an L2, even though gas accounting is identical to L1.

The model lives in [`backend/app/core/gas_model.py`](backend/app/core/gas_model.py) and exposes a `MantleGasParams` dataclass with knobs:

| Knob | Default | What it represents | Source |
|---|---|---|---|
| `mantle_base_fee_gwei` | `0.02` | L2 base fee in gwei | [Mantle fee mechanism](https://docs.mantle.xyz/network/system-information/fee-mechanism), [l2fees.info](https://l2fees.info/) |
| `mnt_price_usd` | `0.60` | Spot MNT/USD reference for the human-readable USD column | Conservative placeholder; override at runtime if you want live data |
| `data_cost_per_byte_gwei` | `8.0` | Per-byte DA surcharge amortizing EigenDA + L1 batch posting | EigenDA architecture overview, L2 fee posts |
| `l1_base_fee_gwei` | `20.0` | Reference Ethereum L1 base fee for the "how much would this cost on L1?" comparison | Public mempool norms |

The model then converts each gas finding's `estimated_gas_savings` into MNT-per-1k-calls and (for the comparison column) USD-per-1k-calls on both Mantle and Ethereum L1. The point isn't to be an oracle — it's to express savings in the chain's own unit, with the assumption set visible to anyone who wants to audit it. Override at runtime by editing the dataclass values or by exposing them in `.env`.

## Caching strategy

Three layers, all on disk, all keyed by content hash:

1. **LLM cache** (`backend/app/cache/`, gitignored) — keyed by `sha256(source + model + finding_count)`. Stores the raw LLM JSON so re-runs are free.
2. **Sample report cache** (`samples/cached_reports/`, checked in) — hand-authored LLM enrichments for the five bundled samples. This is what makes demo mode work without any key. The report builder prefers this over a live LLM call when the source name matches a bundled sample.
3. **Static-analyzer output** — recomputed every request (it's cheap, sub-100ms).

## Security posture of this tool itself

- No private keys.
- No outbound network in demo mode.
- The only network calls in live mode are: Mantlescan REST (read-only, no signing) and the configured LLM endpoint.
- The cache is local-only. Don't share `backend/app/cache/` if you ran the live mode over proprietary contracts.
