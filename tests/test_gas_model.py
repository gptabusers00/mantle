from backend.app.core import gas_model
from backend.app.models.schemas import Category, Finding, GasSummary, Severity


def _gas_finding(savings: int) -> Finding:
    return Finding(
        id="GAS-X",
        title="x",
        severity=Severity.GAS,
        category=Category.GAS,
        description="x",
        recommendation="x",
        estimated_gas_savings=savings,
    )


def test_summarize_sums_gas_savings():
    findings = [_gas_finding(100), _gas_finding(200)]
    summary = gas_model.summarize(findings)
    assert isinstance(summary, GasSummary)
    assert summary.total_findings == 2
    assert summary.estimated_savings_per_call == 300
    assert summary.estimated_mnt_savings_per_1k_calls > 0


def test_summarize_ignores_non_gas_findings():
    sec = Finding(
        id="SEC-X",
        title="x",
        severity=Severity.HIGH,
        category=Category.SECURITY,
        description="x",
        recommendation="x",
    )
    summary = gas_model.summarize([sec, _gas_finding(50)])
    assert summary.total_findings == 1
    assert summary.estimated_savings_per_call == 50


def test_gas_to_mnt_monotonic():
    assert gas_model.gas_to_mnt(0) == 0
    assert gas_model.gas_to_mnt(21000) < gas_model.gas_to_mnt(100000)
