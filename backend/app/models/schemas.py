"""Pydantic schemas for MantleAudit findings, reports, and API I/O."""

from __future__ import annotations

from enum import Enum
from typing import List, Optional

from pydantic import BaseModel, Field


class Severity(str, Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Informational"
    GAS = "Gas"


class Category(str, Enum):
    SECURITY = "security"
    GAS = "gas"
    MANTLE = "mantle"


class Finding(BaseModel):
    id: str = Field(..., description="Stable check identifier, e.g. SEC-001")
    title: str
    severity: Severity
    category: Category
    description: str
    lines: List[int] = Field(default_factory=list)
    code_snippet: str = ""
    recommendation: str
    estimated_gas_savings: Optional[int] = Field(
        default=None,
        description="Approximate gas saved per call on Mantle. None when not applicable.",
    )
    references: List[str] = Field(default_factory=list)
    # The LLM layer fills these in live mode; in demo mode they come from
    # bundled cached reports.
    llm_explanation: Optional[str] = None
    llm_exploit_scenario: Optional[str] = None
    llm_fix_snippet: Optional[str] = None


class GasSummary(BaseModel):
    total_findings: int = 0
    estimated_savings_per_call: int = 0
    estimated_mnt_savings_per_1k_calls: float = 0.0
    notes: str = ""


class MantleProfile(BaseModel):
    """Mantle-specific scoring of a contract."""

    mantle_specific_findings: int = 0
    uses_ecosystem_tokens: bool = False
    detected_assumptions: List[str] = Field(default_factory=list)
    recommended_actions: List[str] = Field(default_factory=list)


class Report(BaseModel):
    source_name: str
    source_origin: str = Field(
        ..., description='"address" | "paste" | "sample"'
    )
    address: Optional[str] = None
    network: Optional[str] = None
    sha256: str
    findings: List[Finding]
    gas_summary: GasSummary
    mantle_profile: MantleProfile
    summary: str
    mode: str = Field(..., description='"demo" | "live"')
    llm_used: bool = False
    severity_counts: dict = Field(default_factory=dict)


class AnalyzeRequest(BaseModel):
    source: Optional[str] = Field(
        default=None, description="Raw Solidity source"
    )
    address: Optional[str] = Field(
        default=None, description="Mantle contract address (0x..)"
    )
    network: Optional[str] = Field(
        default="mantle",
        description='"mantle" or "mantle-sepolia"',
    )
    sample: Optional[str] = Field(
        default=None,
        description="Name of a bundled sample contract (without .sol)",
    )


class SampleInfo(BaseModel):
    name: str
    description: str
    file: str
    has_cached_report: bool


class SampleListResponse(BaseModel):
    samples: List[SampleInfo]
    mode: str
    llm_configured: bool
