# X submission thread — draft

Tag every tweet with `#MantleAIHackathon`. Recommended tags: `@0xMantle` `@TencentCloud` `@TuringTestETH` (replace with the real handles before posting).

---

**1/7**
Introducing **MantleAudit** — an AI smart-contract auditor and gas optimizer specialized for the @0xMantle L2.

Paste a contract address or Solidity source → get a structured report with security findings, gas savings priced in MNT, and Mantle-specific checks nobody else does.

#MantleAIHackathon

[Attach: 30-second screencap — pick a sample → report renders]

---

**2/7**
The problem: generic LLM-based auditors are chain-agnostic. They miss the stuff that actually matters on Mantle.

Hard-coded mainnet WETH? Block-count reward math that assumes 12s Ethereum cadence? Cheap-calldata patterns that change cost calculus on an EigenDA-backed L2? None of those show up in a generic auditor.

#MantleAIHackathon

---

**3/7**
MantleAudit ships with three pillars of checks:

▸ Security — reentrancy, tx.origin, missing access control, weak randomness, oracle staleness, spot-price oracles, missing slippage, delegatecall to user input, selfdestruct, single-step ownership, DoS-in-loop.

▸ Gas — storage packing, calldata vs memory, custom errors, unchecked counters, public→external, state-write-in-loop. Every saving is priced in MNT at L2 rates.

▸ Mantle-specific — hard-coded mainnet addresses, block.number used as a clock, hard-coded gas limits, missing ecosystem-token support.

44 findings across 5 vulnerable sample contracts.

#MantleAIHackathon

[Attach: screenshot of the Mantle Profile panel]

---

**4/7**
Demo runs with ONE command. No API key. No wallet. No private keys anywhere — read-only by design.

```
docker compose up
# or
./run.sh
```

The deterministic static analyzer runs offline. The LLM layer is optional — flip `MANTLEAUDIT_MODE=live` and add a key to get fresh enrichments on your own contracts.

#MantleAIHackathon

---

**5/7**
Architecture in one image:

source → static analyzer → findings → LLM enrichment → Mantle gas model → report

The gas model is documented and calibrated for Mantle (≈0.02 gwei base fee, EigenDA per-byte). Assumptions are visible in the code so anyone can audit the auditor.

#MantleAIHackathon

[Attach: ARCHITECTURE.md mermaid diagram]

---

**6/7**
Why I think this can ship as a product, not just a hackathon demo:

▸ Free web tool — open source, self-hosted.
▸ CI/CD integration — GitHub Action fails the build on critical findings.
▸ Team tier — org dashboards, custom rule packs.
▸ API — wallets and explorers can show an audit score on the contract page before users sign.

The first one is the trojan horse; everything else follows from audit volume.

#MantleAIHackathon

---

**7/7**
Built for The Turing Test Hackathon 2026, AI DevTools track (sponsored by @TencentCloud).

Repo + demo video + setup instructions: <link>

Try the bundled samples in your browser in 30 seconds. Feedback welcome — especially from auditors who deal with L2-specific footguns.

#MantleAIHackathon
