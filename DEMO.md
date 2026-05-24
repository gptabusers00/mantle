# Demo guide

## One command, no keys

```bash
# Linux / macOS
./run.sh

# Windows PowerShell
.\run.ps1

# Docker
docker compose up
```

Open <http://localhost:8000>. The "mode" pill in the top right will say `demo · cached`.

If anything errors, run with the explicit env:

```bash
PYTHONPATH=. MANTLEAUDIT_MODE=demo python -m uvicorn backend.app.main:app --port 8000
```

## What to show in the recording (≈90s)

The hackathon submission asks for a short demo video. Here's a script that hits every judging-criteria beat in under 90 seconds.

**0:00 — 0:10  | Open**
> "MantleAudit. Paste a Solidity contract or a Mantle address — get back a security + gas audit specialized for the Mantle L2."
> [Show the UI's hero text.]

**0:10 — 0:30  | One-click sample**
> Click the `VulnerableBank` sample card.
> [Report renders in <1 second.]
> "10 findings on a 65-line contract — a critical reentrancy, an unprotected `setOwner`, a tx.origin authorization, a denial-of-service in the distribution loop. Each finding has the affected lines, an exploit scenario, and a code-level fix."

**0:30 — 0:50  | Mantle-specific**
> Click the `MantleStaking` sample card.
> [Show the "Mantle profile" panel and the MNT-prefixed findings.]
> "This is the part nobody else does. MantleAudit flags hard-coded Ethereum-mainnet WETH and stETH addresses — they don't exist on Mantle chain 5000. It flags reward math that assumes 12-second Ethereum block times, which over-pays on Mantle's fast L2."

**0:50 — 1:10 | Gas in chain units**
> Click the `GasGuzzler` sample card.
> [Point at the "≈ MNT saved per 1,000 calls" number.]
> "Gas savings are computed at Mantle's actual base fee, in MNT. Storage packing, calldata vs memory, custom errors — all priced in the chain's own unit, not generic Ethereum gas."

**1:10 — 1:25 | Paste-your-own**
> Switch to the "Paste source" tab. Paste a small snippet with `tx.origin` + `block.timestamp`.
> Hit Analyze.
> [Report renders.]
> "Works on any Solidity source. No wallet, no signup, no API key for the demo path. Drop in your own contract, get the same report."

**1:25 — 1:35 | Close**
> "MantleAudit. 44 findings on 5 sample contracts, three categories of Mantle-specific checks, one command to run. Open source."
> [Show GitHub URL on screen.]

## What to mention in voice-over but not necessarily show

- The deterministic static analyzer runs without any LLM. Reproducible, auditable, no token bills.
- Set `LLM_API_KEY=` in `.env` and `MANTLEAUDIT_MODE=live` and the LLM layer enriches every finding with custom explanations and code-level fixes for your specific contract. The demo uses pre-cached enrichments so reviewers don't need a key.
- For live `address` lookups, MantleAudit reads verified source from Mantlescan's Etherscan-style API (with a Blockscout fallback).

## Sample addresses to try (live mode)

When you flip to live mode you can paste any verified Mantle contract address. A safe one to try: any USDC/WMNT pool address on Mantle that has verified source — Mantlescan will return it and the analyzer will run.

## Troubleshooting

- **`address `lookups fail in demo**: expected — demo mode assumes offline. Use a bundled sample or paste source.
- **Port 8000 in use**: edit `PORT=` in `.env` or pass `--port 8001` to uvicorn.
- **`pytest` complains about web3 plugins**: the repo's `pyproject.toml` already excludes those. If you bypass it, set `PYTEST_DISABLE_PLUGIN_AUTOLOAD=1`.
