"""End-to-end smoke test: hit the FastAPI app in demo mode and verify the
full report shape comes back."""

from __future__ import annotations

import os

import pytest
from fastapi.testclient import TestClient


@pytest.fixture(scope="module")
def client():
    os.environ["MANTLEAUDIT_MODE"] = "demo"
    from backend.app.main import app  # imported after env tweak

    return TestClient(app)


def test_health(client):
    r = client.get("/api/health")
    assert r.status_code == 200
    j = r.json()
    assert j["status"] == "ok"
    assert j["mode"] == "demo"


def test_list_samples(client):
    r = client.get("/api/samples")
    assert r.status_code == 200
    names = {s["name"] for s in r.json()["samples"]}
    assert {
        "VulnerableBank",
        "GasGuzzler",
        "AccessBroken",
        "OracleNaive",
        "MantleStaking",
    }.issubset(names)


def test_analyze_each_sample(client):
    for sample in (
        "VulnerableBank",
        "GasGuzzler",
        "AccessBroken",
        "OracleNaive",
        "MantleStaking",
    ):
        r = client.post("/api/analyze", json={"sample": sample})
        assert r.status_code == 200, r.text
        report = r.json()
        assert report["source_name"] == sample
        assert isinstance(report["findings"], list)
        assert len(report["findings"]) > 0, f"no findings for {sample}"
        # gas summary present
        assert "gas_summary" in report
        # mantle profile present
        assert "mantle_profile" in report


def test_analyze_paste_source(client):
    src = """
    // SPDX-License-Identifier: MIT
    pragma solidity ^0.8.20;
    contract X {
        function f() external view returns (uint256) {
            require(tx.origin == msg.sender, "long failure string explaining everything");
            return uint256(keccak256(abi.encodePacked(block.timestamp, msg.sender)));
        }
    }
    """
    r = client.post("/api/analyze", json={"source": src})
    assert r.status_code == 200
    findings = r.json()["findings"]
    ids = {f["id"] for f in findings}
    assert "SEC-001" in ids
    assert "SEC-004" in ids
    assert "GAS-001" in ids


def test_analyze_requires_input(client):
    r = client.post("/api/analyze", json={})
    assert r.status_code == 400
