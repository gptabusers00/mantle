"""Provider-agnostic LLM client.

The LLM layer takes (source code, static findings) and produces, for each
finding: a plain-English explanation, an exploit scenario, and a code-level
fix. It is intentionally optional — in demo mode the bundled cached reports
already contain these fields so the demo does not need any key or network.

Two providers are supported out of the box:

  * `anthropic` — official Anthropic SDK (claude-opus-4-7 by default).
  * `openai`    — any OpenAI-compatible Chat Completions endpoint via httpx.

A custom `LLM_BASE_URL` works for either (Anthropic-style /v1/messages or
OpenAI-style /v1/chat/completions).
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from typing import List, Optional

from backend.app.config import SETTINGS
from backend.app.core import cache
from backend.app.core.source_utils import sha256_hex
from backend.app.models.schemas import Finding

log = logging.getLogger("mantleaudit.llm")


SYSTEM_PROMPT = (
    "You are MantleAudit, an expert smart contract security auditor "
    "specialized for the Mantle L2 network. You enrich deterministic findings "
    "from a static analyzer with concrete explanations and minimal-diff fixes. "
    "Be precise, terse, and focused on actionable advice. Never invent "
    "findings — only enrich the ones you are given. Always produce valid JSON "
    "matching the schema you are shown."
)


@dataclass
class EnrichResult:
    summary: str
    enriched_findings: List[Finding]


def _enrich_prompt(source: str, findings: List[Finding]) -> str:
    findings_brief = [
        {
            "id": f.id,
            "title": f.title,
            "severity": f.severity.value,
            "category": f.category.value,
            "lines": f.lines,
            "description": f.description,
            "recommendation": f.recommendation,
        }
        for f in findings
    ]
    return (
        "Source code:\n"
        "```solidity\n" + source + "\n```\n\n"
        "Deterministic findings produced by the static analyzer:\n"
        + json.dumps(findings_brief, indent=2)
        + "\n\nFor each finding, produce JSON with the following shape:\n"
        '{ "summary": "<2-3 sentence executive summary of the contract overall>",\n'
        '  "findings": [ { "id": "<echo>", "explanation": "<1-3 sentences>",\n'
        '                  "exploit_scenario": "<short narrative or N/A>",\n'
        '                  "fix_snippet": "<a minimal Solidity diff or replacement snippet>" }, ... ] }\n'
        "Respond with ONLY the JSON object. Do not invent additional findings. "
        "Keep snippets to <= 20 lines."
    )


async def _call_anthropic(prompt: str) -> str:
    import anthropic  # type: ignore

    client = anthropic.Anthropic(api_key=SETTINGS.llm_api_key, base_url=SETTINGS.llm_base_url or None)
    msg = client.messages.create(
        model=SETTINGS.llm_model,
        max_tokens=4000,
        system=SYSTEM_PROMPT,
        messages=[{"role": "user", "content": prompt}],
    )
    parts = []
    for block in msg.content:
        if getattr(block, "type", None) == "text":
            parts.append(block.text)
    return "".join(parts)


async def _call_openai(prompt: str) -> str:
    import httpx

    base = SETTINGS.llm_base_url or "https://api.openai.com/v1"
    headers = {
        "Authorization": f"Bearer {SETTINGS.llm_api_key}",
        "Content-Type": "application/json",
    }
    body = {
        "model": SETTINGS.llm_model,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": prompt},
        ],
        "temperature": 0.1,
    }
    async with httpx.AsyncClient(timeout=60) as cx:
        r = await cx.post(f"{base}/chat/completions", json=body, headers=headers)
        r.raise_for_status()
        data = r.json()
        return data["choices"][0]["message"]["content"]


async def enrich(
    source: str, findings: List[Finding]
) -> Optional[EnrichResult]:
    """Run the LLM enrichment step. Returns None when the LLM is unavailable
    or the call fails; callers should fall back to the deterministic-only
    report."""

    if not SETTINGS.llm_configured:
        return None
    if not findings:
        return EnrichResult(summary="No findings to enrich.", enriched_findings=[])

    key = sha256_hex(source + "::" + SETTINGS.llm_model + "::" + str(len(findings)))
    cached = cache.get(key)
    if cached is not None:
        return _parse_llm_payload(findings, cached)

    prompt = _enrich_prompt(source, findings)
    try:
        if SETTINGS.llm_provider == "anthropic":
            text = await _call_anthropic(prompt)
        else:
            text = await _call_openai(prompt)
    except Exception as exc:
        log.warning("LLM call failed: %s — falling back to deterministic report", exc)
        return None

    try:
        payload = json.loads(_extract_json(text))
    except Exception as exc:
        log.warning("LLM returned non-JSON: %s", exc)
        return None
    cache.put(key, payload)
    return _parse_llm_payload(findings, payload)


def _extract_json(text: str) -> str:
    """Pull the first JSON object out of an LLM response."""
    start = text.find("{")
    end = text.rfind("}")
    if start == -1 or end == -1 or end <= start:
        return text
    return text[start : end + 1]


def _parse_llm_payload(
    findings: List[Finding], payload: dict
) -> EnrichResult:
    by_id = {f.id: f for f in findings}
    enriched: List[Finding] = list(findings)
    for entry in payload.get("findings", []) or []:
        fid = entry.get("id")
        # LLMs sometimes attach a suffix to the id when there are multiple
        # findings sharing the same prefix — match on the prefix in that case.
        target = by_id.get(fid)
        if target is None and fid:
            # Try a prefix match
            for f in findings:
                if f.id.startswith(fid) or fid.startswith(f.id):
                    target = f
                    break
        if not target:
            continue
        target.llm_explanation = entry.get("explanation")
        target.llm_exploit_scenario = entry.get("exploit_scenario")
        target.llm_fix_snippet = entry.get("fix_snippet")
    return EnrichResult(
        summary=payload.get("summary", ""),
        enriched_findings=enriched,
    )
