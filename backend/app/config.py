"""Runtime configuration. Read from environment with safe defaults so the demo
runs with zero keys.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Optional


REPO_ROOT = Path(__file__).resolve().parents[2]
SAMPLES_DIR = REPO_ROOT / "samples" / "contracts"
CACHED_REPORTS_DIR = REPO_ROOT / "samples" / "cached_reports"
LLM_CACHE_DIR = REPO_ROOT / "backend" / "app" / "cache"
FRONTEND_DIR = REPO_ROOT / "frontend"


def _env(name: str, default: Optional[str] = None) -> Optional[str]:
    value = os.environ.get(name)
    return value if value not in (None, "") else default


@dataclass(frozen=True)
class Settings:
    mode: str  # "demo" or "live"
    llm_provider: str
    llm_api_key: Optional[str]
    llm_model: str
    llm_base_url: Optional[str]
    mantle_rpc_url: str
    mantle_chain_id: int
    mantlescan_api_base: str
    mantlescan_api_key: Optional[str]
    mantle_sepolia_rpc_url: str
    mantle_sepolia_chain_id: int
    mantlescan_sepolia_api_base: str
    host: str
    port: int

    @property
    def llm_configured(self) -> bool:
        return self.mode == "live" and bool(self.llm_api_key)


def load_settings() -> Settings:
    return Settings(
        mode=_env("MANTLEAUDIT_MODE", "demo") or "demo",
        llm_provider=_env("LLM_PROVIDER", "anthropic") or "anthropic",
        llm_api_key=_env("LLM_API_KEY"),
        llm_model=_env("LLM_MODEL", "claude-opus-4-7") or "claude-opus-4-7",
        llm_base_url=_env("LLM_BASE_URL"),
        mantle_rpc_url=_env("MANTLE_RPC_URL", "https://rpc.mantle.xyz")
        or "https://rpc.mantle.xyz",
        mantle_chain_id=int(_env("MANTLE_CHAIN_ID", "5000") or "5000"),
        mantlescan_api_base=_env(
            "MANTLESCAN_API_BASE", "https://api.mantlescan.xyz/api"
        )
        or "https://api.mantlescan.xyz/api",
        mantlescan_api_key=_env("MANTLESCAN_API_KEY"),
        mantle_sepolia_rpc_url=_env(
            "MANTLE_SEPOLIA_RPC_URL", "https://rpc.sepolia.mantle.xyz"
        )
        or "https://rpc.sepolia.mantle.xyz",
        mantle_sepolia_chain_id=int(
            _env("MANTLE_SEPOLIA_CHAIN_ID", "5003") or "5003"
        ),
        mantlescan_sepolia_api_base=_env(
            "MANTLESCAN_SEPOLIA_API_BASE",
            "https://api-sepolia.mantlescan.xyz/api",
        )
        or "https://api-sepolia.mantlescan.xyz/api",
        host=_env("HOST", "0.0.0.0") or "0.0.0.0",
        port=int(_env("PORT", "8000") or "8000"),
    )


SETTINGS = load_settings()
