"""HTTP routes for the MantleAudit API."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException

from backend.app.config import SETTINGS
from backend.app.core import report_builder, source_fetcher
from backend.app.models.schemas import (
    AnalyzeRequest,
    Report,
    SampleInfo,
    SampleListResponse,
)


router = APIRouter(prefix="/api")


@router.get("/health")
def health() -> dict:
    return {
        "status": "ok",
        "mode": SETTINGS.mode,
        "llm_configured": SETTINGS.llm_configured,
        "mantle_chain_id": SETTINGS.mantle_chain_id,
    }


@router.get("/samples", response_model=SampleListResponse)
def list_samples() -> SampleListResponse:
    from backend.app.config import CACHED_REPORTS_DIR

    files = source_fetcher.list_samples()
    descriptions = {
        "VulnerableBank": "Classic vulnerable bank — reentrancy, tx.origin, missing access control, DoS.",
        "GasGuzzler": "Functionally correct contract with many gas wastes (loops, strings, packing).",
        "AccessBroken": "Assorted access-control mistakes including delegatecall and selfdestruct.",
        "OracleNaive": "Naive oracle / DEX-price patterns and missing slippage.",
        "MantleStaking": "Staking contract drafted with Ethereum-mainnet assumptions — Mantle-specific issues.",
    }
    samples = []
    for p in files:
        name = p.stem
        samples.append(
            SampleInfo(
                name=name,
                description=descriptions.get(
                    name, "Bundled sample contract."
                ),
                file=p.name,
                has_cached_report=(CACHED_REPORTS_DIR / f"{name}.json").exists(),
            )
        )
    return SampleListResponse(
        samples=samples,
        mode=SETTINGS.mode,
        llm_configured=SETTINGS.llm_configured,
    )


@router.get("/sample/{name}")
async def get_sample(name: str) -> dict:
    fetched = source_fetcher.load_sample(name)
    if fetched is None:
        raise HTTPException(status_code=404, detail="Unknown sample")
    return {
        "name": name,
        "source": fetched.source,
    }


@router.post("/analyze", response_model=Report)
async def analyze(req: AnalyzeRequest) -> Report:
    if req.sample:
        fetched = source_fetcher.load_sample(req.sample)
        if fetched is None:
            raise HTTPException(status_code=404, detail="Unknown sample")
        return await report_builder.build_report(
            source=fetched.source,
            source_name=req.sample,
            source_origin="sample",
            network=req.network,
        )
    if req.address:
        if SETTINGS.mode == "demo":
            # In demo mode we may be offline. Attempt fetch and fall back to
            # a clear error if the network is down.
            fetched = await source_fetcher.fetch_by_address(
                req.address, network=req.network or "mantle"
            )
            if fetched is None:
                raise HTTPException(
                    status_code=503,
                    detail=(
                        "Could not fetch source from Mantlescan (likely "
                        "offline in demo mode). Try a bundled sample, or "
                        "paste source code directly."
                    ),
                )
        else:
            fetched = await source_fetcher.fetch_by_address(
                req.address, network=req.network or "mantle"
            )
            if fetched is None:
                raise HTTPException(
                    status_code=404,
                    detail="No verified source found for that address.",
                )
        return await report_builder.build_report(
            source=fetched.source,
            source_name=fetched.contract_name,
            source_origin="address",
            address=req.address,
            network=fetched.network,
        )
    if req.source:
        return await report_builder.build_report(
            source=req.source,
            source_name="PastedSource",
            source_origin="paste",
        )
    raise HTTPException(
        status_code=400,
        detail="Provide one of: `sample`, `address`, or `source`.",
    )
