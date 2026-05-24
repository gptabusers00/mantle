"""Combine deterministic findings + LLM enrichment + cached reports into the
shape the frontend consumes."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import List, Optional

from backend.app.config import CACHED_REPORTS_DIR, SETTINGS
from backend.app.core import gas_model, llm_client, source_utils
from backend.app.core.static_analyzer import analyze_source
from backend.app.models.schemas import (
    Category,
    Finding,
    MantleProfile,
    Report,
    Severity,
)

log = logging.getLogger("mantleaudit.report")


def _mantle_profile(findings: List[Finding]) -> MantleProfile:
    mantle_findings = [f for f in findings if f.category == Category.MANTLE]
    detected = sorted({f.title for f in mantle_findings})
    actions = sorted({f.recommendation for f in mantle_findings})
    return MantleProfile(
        mantle_specific_findings=len(mantle_findings),
        uses_ecosystem_tokens=not any(
            f.id == "MNT-004" for f in mantle_findings
        ),
        detected_assumptions=detected,
        recommended_actions=actions,
    )


def _summary(source_name: str, findings: List[Finding]) -> str:
    counts = gas_model.severity_counts(findings)
    high_pri = counts["Critical"] + counts["High"]
    gas = counts["Gas"]
    mantle_count = sum(
        1 for f in findings if f.category == Category.MANTLE
    )
    if not findings:
        return (
            f"`{source_name}` passed every static check. The LLM layer found "
            "nothing further to flag. Good baseline — still recommend manual "
            "review before mainnet."
        )
    return (
        f"`{source_name}`: {len(findings)} findings — "
        f"{high_pri} critical/high security, {gas} gas, "
        f"{mantle_count} Mantle-specific. "
        + (
            "Address the critical/high issues before deploying. "
            if high_pri
            else "No critical security issues detected — "
        )
        + "See the gas section for L2-priced savings projections."
    )


async def build_report(
    *,
    source: str,
    source_name: str,
    source_origin: str,
    address: Optional[str] = None,
    network: Optional[str] = None,
) -> Report:
    findings = analyze_source(source)

    # If we have a cached "live" enrichment on disk for this exact sample,
    # prefer it — that's how demo mode delivers an LLM-quality experience
    # without an API key.
    sample_cache_path = CACHED_REPORTS_DIR / f"{source_name}.json"
    if source_origin == "sample" and sample_cache_path.exists():
        try:
            cached = json.loads(sample_cache_path.read_text(encoding="utf-8"))
            findings = _merge_cached_enrichment(findings, cached)
            summary = cached.get("summary") or _summary(source_name, findings)
            llm_used = bool(cached.get("llm_used", False))
            return Report(
                source_name=source_name,
                source_origin=source_origin,
                address=address,
                network=network,
                sha256=source_utils.sha256_hex(source),
                findings=findings,
                gas_summary=gas_model.summarize(findings),
                mantle_profile=_mantle_profile(findings),
                summary=summary,
                mode=SETTINGS.mode,
                llm_used=llm_used,
                severity_counts=gas_model.severity_counts(findings),
            )
        except Exception as exc:
            log.warning("cached report parse failed for %s: %s", source_name, exc)

    summary = _summary(source_name, findings)
    llm_used = False
    if SETTINGS.llm_configured:
        try:
            result = await llm_client.enrich(source, findings)
            if result is not None:
                findings = result.enriched_findings
                summary = result.summary or summary
                llm_used = True
        except Exception as exc:
            log.warning("LLM enrichment failed: %s", exc)

    return Report(
        source_name=source_name,
        source_origin=source_origin,
        address=address,
        network=network,
        sha256=source_utils.sha256_hex(source),
        findings=findings,
        gas_summary=gas_model.summarize(findings),
        mantle_profile=_mantle_profile(findings),
        summary=summary,
        mode=SETTINGS.mode,
        llm_used=llm_used,
        severity_counts=gas_model.severity_counts(findings),
    )


def _merge_cached_enrichment(
    findings: List[Finding], cached: dict
) -> List[Finding]:
    cached_findings = {
        (f.get("id"), tuple(f.get("lines") or [])): f
        for f in cached.get("findings", []) or []
    }
    cached_by_id = {f.get("id"): f for f in cached.get("findings", []) or []}
    for finding in findings:
        match = cached_findings.get((finding.id, tuple(finding.lines)))
        if match is None:
            match = cached_by_id.get(finding.id)
        if match is None:
            continue
        finding.llm_explanation = match.get("llm_explanation") or finding.llm_explanation
        finding.llm_exploit_scenario = (
            match.get("llm_exploit_scenario") or finding.llm_exploit_scenario
        )
        finding.llm_fix_snippet = match.get("llm_fix_snippet") or finding.llm_fix_snippet
    return findings
