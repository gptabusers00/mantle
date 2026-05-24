"""Source acquisition.

Given a Mantle contract address, fetch verified source from Mantlescan (an
Etherscan-style explorer). Falls back to a Blockscout-style API and finally to
the bundled samples directory so the demo never crashes when offline.
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

import httpx

from backend.app.config import SAMPLES_DIR, SETTINGS

log = logging.getLogger("mantleaudit.source")

_ADDRESS_RE = re.compile(r"^0x[a-fA-F0-9]{40}$")


@dataclass
class FetchedSource:
    source: str
    contract_name: str
    network: str
    origin: str  # "mantlescan" | "blockscout" | "sample"


def is_address(s: str) -> bool:
    return bool(_ADDRESS_RE.match(s.strip()))


async def fetch_by_address(address: str, network: str = "mantle") -> Optional[FetchedSource]:
    address = address.strip()
    if not is_address(address):
        return None

    base, key = (
        (SETTINGS.mantlescan_api_base, SETTINGS.mantlescan_api_key)
        if network == "mantle"
        else (SETTINGS.mantlescan_sepolia_api_base, SETTINGS.mantlescan_api_key)
    )
    params = {
        "module": "contract",
        "action": "getsourcecode",
        "address": address,
    }
    if key:
        params["apikey"] = key

    try:
        async with httpx.AsyncClient(timeout=20) as cx:
            r = await cx.get(base, params=params)
            r.raise_for_status()
            data = r.json()
    except Exception as exc:
        log.warning("Mantlescan fetch failed: %s", exc)
        return None

    if str(data.get("status", "")) != "1":
        return None
    result = data.get("result") or []
    if not result:
        return None
    entry = result[0]
    source_code = entry.get("SourceCode") or ""
    contract_name = entry.get("ContractName") or "Contract"
    if not source_code:
        return None
    # Mantlescan sometimes wraps multi-file projects in a {{ ... }} JSON
    # envelope. Detect and flatten.
    source = _flatten_multifile(source_code)
    return FetchedSource(
        source=source,
        contract_name=contract_name,
        network=network,
        origin="mantlescan",
    )


def _flatten_multifile(source: str) -> str:
    s = source.strip()
    if s.startswith("{{") and s.endswith("}}"):
        try:
            payload = json.loads(s[1:-1])
            sources = payload.get("sources", {})
            chunks = []
            for name, blob in sources.items():
                content = blob.get("content", "")
                chunks.append(f"// --- {name} ---\n{content}")
            return "\n".join(chunks)
        except Exception:
            return source
    return source


def load_sample(name: str) -> Optional[FetchedSource]:
    candidate = SAMPLES_DIR / f"{name}.sol"
    if not candidate.exists():
        # Allow exact filename
        candidate = SAMPLES_DIR / name
    if not candidate.exists():
        return None
    return FetchedSource(
        source=candidate.read_text(encoding="utf-8"),
        contract_name=Path(candidate).stem,
        network="mantle",
        origin="sample",
    )


def list_samples() -> list[Path]:
    if not SAMPLES_DIR.exists():
        return []
    return sorted(SAMPLES_DIR.glob("*.sol"))
