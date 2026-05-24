# MantleAudit

> **An AI-assisted smart-contract auditor and gas optimizer, specialized for the Mantle L2.**
> Paste a Solidity file or a Mantle contract address. Get a structured report with severity-graded security findings, gas savings priced in MNT, and a third pillar of *Mantle-specific* checks (hard-coded mainnet addresses, block-time assumptions, EigenDA calldata costs).

Built for **[The Turing Test Hackathon 2026](https://dorahacks.io/hackathon/the-turing-test-hackathon-2026)** — AI DevTools track (sponsor: Tencent Cloud).

---

## Why this exists

Smart-contract exploits cost the industry billions per year. Generic LLM-based auditors miss the parts that matter on a specific chain — Mantle has its own gas accounting (modular DA via EigenDA), its own ecosystem assets (MNT, mETH, fBTC, USDY), and its own threat model (fast sequencer, cheap calldata).

MantleAudit is what you'd want as a Mantle developer:

1. **It actually works without an API key.** The deterministic static analyzer ships with the repo and runs offline. The LLM layer enriches findings with explanations and fixes when a key is set — but the demo path needs zero keys, zero RPC, zero wallet.
2. **It's Mantle-aware.** Three full categories of checks (`MNT-001`…`MNT-004`) target Mantle-specific failure modes that generic auditors don't have.
3. **It costs gas in the chain's actual unit.** The gas model is calibrated for Mantle L2 pricing (≈0.02 gwei base fee) and converts gas → MNT → USD with assumptions transparently documented.

## One-command demo (no keys, no network)

```bash
# macOS / Linux
./run.sh

# Windows
.\run.ps1

# Docker
docker compose up
```

Open <http://localhost:8000>. Pick a bundled sample → click **Analyze** → read a full security + gas + Mantle-specific report. No `.env` file required.

## What you'll see

5 bundled vulnerable contracts (each with a pre-computed LLM-enriched report):

| Sample | Showcases |
|---|---|
| `VulnerableBank` | Reentrancy, tx.origin, missing access control, DoS-by-revert, weak randomness, unchecked low-level calls |
| `GasGuzzler` | Storage packing, calldata vs memory, custom errors, unchecked counters, public→external, state writes in loop |
| `AccessBroken` | Unprotected setters, tx.origin authorization, delegatecall to user input, selfdestruct, single-step ownership |
| `OracleNaive` | Deprecated `latestAnswer`, unchecked staleness, spot DEX price oracle, missing slippage |
| `MantleStaking` | **Mantle-specific**: hard-coded Ethereum-mainnet WETH/stETH, block.number used as a clock, hard-coded gas limit, missing ecosystem token support |

44 findings total across the 5 samples. Every finding is produced by the deterministic engine first — the LLM only enriches.

## Architecture

```mermaid
flowchart LR
  A[Address or Source] -->|Mantlescan API| B[Source Fetcher]
  A -->|paste| B
  B --> C[Static Analyzer<br/>regex + AST heuristics]
  C --> D[Findings: Critical → Gas]
  D --> E[LLM Layer<br/>explanations + fixes]
  D --> F[Mantle Gas Model<br/>price savings in MNT]
  E --> G[Report Builder]
  F --> G
  G --> H[Single-page UI]

  subgraph Demo Mode
    I[Bundled Samples]
    J[Cached LLM Reports]
  end
  I --> B
  J --> E
```

See [ARCHITECTURE.md](ARCHITECTURE.md) for the full picture, the gas model, and the assumptions behind every cost number.

## Going live (optional)

```bash
cp .env.example .env
# Edit .env — set LLM_API_KEY=sk-..., optionally set MANTLESCAN_API_KEY=...
MANTLEAUDIT_MODE=live ./run.sh
```

With `MANTLEAUDIT_MODE=live`:
- The LLM layer hits your provider (Anthropic by default; OpenAI-compatible endpoints via `LLM_BASE_URL`).
- `address` lookups fetch real verified source from Mantlescan.
- Results are cached on disk by content hash so repeat runs are free.

If a live API is unavailable the app falls back to the deterministic-only report — never crashes, never hangs.

## How this maps to the judging criteria

This project was built against the [hackathon scorecard](https://dorahacks.io/hackathon/the-turing-test-hackathon-2026). Each judging line is addressed by a concrete artifact in this repo:

| Criterion | Pts | How MantleAudit earns it |
|---|---|---|
| **Technical (A)** | 15 | Full FastAPI backend + analyzer + LLM layer + Mantle gas model + single-page UI. Typed Pydantic schemas, 15 passing tests including an end-to-end smoke test through the HTTP API. No stubs — the static analyzer produces 44 findings across 5 samples on its own. |
| **Ecosystem fit (A)** | 10 | Reads verified source from Mantlescan by address. Mantle-specific gas model with the L2 base fee and EigenDA per-byte cost called out. Three dedicated check categories (MNT-001…MNT-004) referencing MNT, WMNT, mETH, fBTC, USDY. |
| **Business potential (A)** | 10 | Free open-source web tool → paid CI/CD integration (GitHub Action, "fail build on critical findings") → team tier (org dashboards, history, custom rules) → API (wallet integrations show security score on the connect screen). See [GTM](#business-model--gtm). |
| **Innovation (A)** | 10 | Two ideas in combination that nobody is doing for Mantle: (1) deterministic L2-aware static analysis instead of "ask an LLM to look at this", (2) a Mantle gas model that prices each finding in MNT at L2 rates. The cached-report pattern lets the demo run anywhere without keys — meaningfully different from "open the OpenAI API" auditors. |
| **UX (A)** | 5 | Paste / pick / type — three input modes, one button, dark UI, severity badges, collapsible findings, code diffs, all on one page. No wallet connect, no signup, no waiting. |
| **DevTools quality (B)** | 50 | The track-specific 50 points reward developer usefulness, correctness of the audit/gas analysis, *Mantle-specific value*, polish, working demo, and clear docs. Addressed by: real coverage of the OWASP-style finding classes; gas savings expressed in the chain's own unit; the MNT-prefixed checks that nothing else has; the one-command zero-key demo; this README + [DEMO.md](DEMO.md) + [ARCHITECTURE.md](ARCHITECTURE.md). |

## Business model & GTM

| Tier | Audience | Pricing model |
|---|---|---|
| **Free CLI/web** | Solo devs, hackathon teams | Open source, self-hosted or on `mantleaudit.dev` |
| **CI integration** | Startups deploying to Mantle | GitHub Action, ~$29/mo per repo, fails the build on configurable severities |
| **Team tier** | DAOs, mid-market protocols | $499/mo, org dashboards, finding history, custom rule packs |
| **API** | Wallets, explorers, RPC providers | Per-call pricing, "show me the audit score for this contract" before users sign |

Mantle distribution: a free auditor that's good enough to use on every commit becomes the default tool, and the upsells follow the audit volume. The team tier and the wallet API are the natural revenue lines.

## What's in the repo

```
mantleaudit/
├── README.md              ← you are here
├── DEMO.md                ← one-command run + demo-video script
├── ARCHITECTURE.md        ← diagrams + the Mantle gas model + check catalogue
├── X_THREAD.md            ← submission thread (English, #MantleAIHackathon)
├── .env.example           ← every key documented (none required for demo)
├── docker-compose.yml
├── run.sh / run.ps1       ← one-command boot (Linux/Mac/Windows)
├── pyproject.toml
├── requirements.txt
├── backend/
│   ├── Dockerfile
│   └── app/
│       ├── main.py        ← FastAPI app
│       ├── config.py
│       ├── api/routes.py
│       ├── core/
│       │   ├── static_analyzer.py   ← deterministic checks (SEC/GAS/MNT)
│       │   ├── gas_model.py         ← Mantle L2 cost model
│       │   ├── llm_client.py        ← provider-agnostic LLM
│       │   ├── source_fetcher.py    ← Mantlescan + Blockscout fallback
│       │   ├── report_builder.py    ← orchestration
│       │   ├── cache.py
│       │   └── source_utils.py
│       ├── models/schemas.py        ← Pydantic
│       └── cache/                   ← LLM cache (gitignored)
├── frontend/
│   ├── index.html         ← single-page UI
│   ├── app.js
│   └── styles.css
├── samples/
│   ├── contracts/         ← 5 vulnerable Solidity contracts
│   └── cached_reports/    ← pre-computed LLM enrichment per sample
└── tests/                 ← pytest unit + e2e
```

## Limitations & honest disclaimer

MantleAudit is a defensive developer tool. Static analysis + LLM enrichment **assist** review; they do not **replace** professional audit before mainnet deployment. The static analyzer uses regex + AST heuristics rather than a full Solidity compiler — it catches the common cases and is intentionally false-positive-tolerant. The LLM layer can confabulate; treat its output as a senior engineer's first-pass review, not a guarantee.

No transactions are sent. No private keys exist anywhere in this codebase. The only network use is read-only Mantlescan API calls (in live mode) and the LLM API (if you set a key).

## Running the tests

```bash
pip install -r requirements.txt
pytest -q
# 15 passed
```

## License

MIT.
