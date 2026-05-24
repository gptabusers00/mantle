"""Unit tests for individual static checks against the bundled samples.

We don't assert on exact finding counts — that brittles across analyzer
improvements. We assert on coverage: each sample must surface at least one
finding for the issue classes it was authored to demonstrate.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from backend.app.config import SAMPLES_DIR
from backend.app.core.static_analyzer import analyze_source


def _load(name: str) -> str:
    return (SAMPLES_DIR / f"{name}.sol").read_text(encoding="utf-8")


def _ids(findings) -> set[str]:
    return {f.id for f in findings}


def test_vulnerable_bank_has_critical_findings():
    findings = analyze_source(_load("VulnerableBank"))
    ids = _ids(findings)
    # Reentrancy + missing access control + tx.origin must all fire.
    assert "SEC-002" in ids, "reentrancy missed"
    assert "SEC-005" in ids, "missing access control missed"
    assert "SEC-001" in ids, "tx.origin missed"
    assert "SEC-004" in ids, "weak randomness missed"
    assert "SEC-008" in ids, "DoS in loop missed"
    assert "SEC-003" in ids, "unchecked call missed"


def test_gas_guzzler_finds_gas_wastes():
    findings = analyze_source(_load("GasGuzzler"))
    ids = _ids(findings)
    # The gas analyzer should flag at least: long require, memory→calldata,
    # state write in loop, unchecked counter, public→external, zero-init,
    # storage packing.
    for must in ("GAS-001", "GAS-002", "GAS-003", "GAS-004", "GAS-006", "GAS-007", "GAS-008"):
        assert must in ids, f"{must} missed"
    assert sum(1 for f in findings if f.category.value == "gas") >= 8


def test_access_broken_finds_authz_issues():
    findings = analyze_source(_load("AccessBroken"))
    ids = _ids(findings)
    assert "SEC-006" in ids, "delegatecall on user input missed"
    assert "SEC-007" in ids, "selfdestruct missed"
    assert "SEC-009" in ids, "single-step ownership missed"
    assert "SEC-001" in ids or "SEC-005" in ids


def test_oracle_naive_finds_price_issues():
    findings = analyze_source(_load("OracleNaive"))
    ids = _ids(findings)
    assert "SEC-010" in ids, "latestAnswer missed"
    assert "SEC-011" in ids, "staleness check missed"
    assert "SEC-012" in ids, "spot DEX price missed"
    assert "SEC-013" in ids, "missing slippage missed"


def test_mantle_staking_finds_mantle_issues():
    findings = analyze_source(_load("MantleStaking"))
    ids = _ids(findings)
    assert "MNT-001" in ids, "hardcoded mainnet address missed"
    assert "MNT-002" in ids, "block.number as clock missed"
    # The reentrancy heuristic should also catch the unstake pattern via the
    # missing-access-control or reentrancy check.
    assert "SEC-002" in ids or "SEC-005" in ids


def test_findings_have_required_fields():
    for name in ("VulnerableBank", "GasGuzzler", "AccessBroken", "OracleNaive", "MantleStaking"):
        findings = analyze_source(_load(name))
        for f in findings:
            assert f.id, f"finding has no id in {name}"
            assert f.title, f"finding {f.id} has no title in {name}"
            assert f.recommendation, f"finding {f.id} has no recommendation in {name}"


def test_empty_contract_produces_no_findings():
    src = """
    // SPDX-License-Identifier: MIT
    pragma solidity ^0.8.20;
    contract Empty {}
    """
    findings = analyze_source(src)
    # Allow MNT-004 (ecosystem tokens) to fire only on staking/etc, so empty
    # contract should produce nothing.
    assert findings == [], f"Empty contract should produce no findings, got {[f.id for f in findings]}"
