"""Mantle gas cost model.

Mantle is an EVM-equivalent L2 that posts data availability to EigenDA, so its
fee model has two visible components:

  1. **L2 execution gas** — paid in MNT (18 decimals). Opcode prices follow the
     standard EVM schedule; the L2 sequencer sets a base fee.
  2. **L1/DA cost surcharge** — every L2 transaction has a per-byte data
     component that ultimately depends on EigenDA + L1 batch posting prices.
     This surcharge is what makes calldata more expensive than memory on L2s
     in absolute terms even though gas accounting is identical to L1.

Numbers in this module are **calibrated for demo + estimation purposes**, not
oracle truth — assumptions and sources are listed below so reviewers can audit
them. We expose three knobs:

  - `mantle_base_fee_gwei`  — L2 base fee in gwei (≈0.02 gwei on Mantle, vs
    ~10–30 gwei on Ethereum mainnet during normal load)
  - `mnt_price_usd`         — MNT/USD spot. Used purely to express savings in
    USD; defaults to a conservative number.
  - `data_cost_per_byte`    — per-byte calldata cost amortizing EigenDA + L1.

Sources:
  - Mantle docs — gas + fee mechanics: https://docs.mantle.xyz/network/system-information/fee-mechanism
  - EigenDA architecture: https://docs.eigenlayer.xyz/eigenda/overview
  - L2 fees overview: https://l2fees.info

The model is intentionally simple — it scales finding-level gas savings to a
human-readable "what does this cost me per 1000 calls" number so judges and
users can see why an L2-specific gas model matters.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

from backend.app.models.schemas import Finding, GasSummary


@dataclass(frozen=True)
class MantleGasParams:
    name: str = "Mantle mainnet"
    chain_id: int = 5000
    # L2 base fee. Mantle has historically been in the 0.01–0.05 gwei range —
    # orders of magnitude cheaper than L1.
    mantle_base_fee_gwei: float = 0.02
    # MNT/USD reference. Conservative placeholder.
    mnt_price_usd: float = 0.60
    # Amortized L1 + EigenDA data cost per calldata byte, expressed in MNT-gwei
    # equivalents. Calibrated such that a 200-byte calldata difference is on
    # the order of a few cents per call.
    data_cost_per_byte_gwei: float = 8.0
    # Ethereum L1 reference for "x cheaper than mainnet" copy in the report.
    l1_base_fee_gwei: float = 20.0


MAINNET_PARAMS = MantleGasParams()


def gas_to_mnt(gas: int, params: MantleGasParams = MAINNET_PARAMS) -> float:
    """Convert raw gas to MNT (in whole units)."""
    wei = gas * params.mantle_base_fee_gwei * 1e9
    return wei / 1e18


def gas_to_usd(gas: int, params: MantleGasParams = MAINNET_PARAMS) -> float:
    return gas_to_mnt(gas, params) * params.mnt_price_usd


def gas_to_l1_usd(gas: int, params: MantleGasParams = MAINNET_PARAMS) -> float:
    """For comparison: same gas, priced on Ethereum L1."""
    wei = gas * params.l1_base_fee_gwei * 1e9
    eth_price_usd = 3000.0
    return (wei / 1e18) * eth_price_usd


def summarize(
    findings: Iterable[Finding], params: MantleGasParams = MAINNET_PARAMS
) -> GasSummary:
    findings = list(findings)
    gas_findings = [f for f in findings if f.category.value == "gas"]
    per_call = sum(f.estimated_gas_savings or 0 for f in gas_findings)
    per_1k = per_call * 1000
    mnt_savings = gas_to_mnt(per_1k, params)
    l1_equivalent = gas_to_l1_usd(per_1k, params)
    notes = (
        f"Estimated using Mantle base fee {params.mantle_base_fee_gwei} gwei, "
        f"MNT/USD ≈ ${params.mnt_price_usd:.2f}. The same gas at "
        f"{params.l1_base_fee_gwei} gwei on Ethereum mainnet would cost about "
        f"${l1_equivalent:,.2f} per 1000 calls — Mantle's L2 pricing is what "
        "makes calldata-heavy patterns viable, and what amplifies the gain "
        "from each fix below."
    )
    return GasSummary(
        total_findings=len(gas_findings),
        estimated_savings_per_call=per_call,
        estimated_mnt_savings_per_1k_calls=mnt_savings,
        notes=notes,
    )


def severity_counts(findings: Iterable[Finding]) -> dict:
    counts: dict[str, int] = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0,
        "Informational": 0,
        "Gas": 0,
    }
    for f in findings:
        counts[f.severity.value] = counts.get(f.severity.value, 0) + 1
    return counts
