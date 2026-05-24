"""Tiny on-disk JSON cache keyed by content hash."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Optional

from backend.app.config import LLM_CACHE_DIR


def _ensure_dir() -> None:
    LLM_CACHE_DIR.mkdir(parents=True, exist_ok=True)


def get(key: str) -> Optional[Any]:
    _ensure_dir()
    path = LLM_CACHE_DIR / f"{key}.json"
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def put(key: str, value: Any) -> None:
    _ensure_dir()
    path = LLM_CACHE_DIR / f"{key}.json"
    path.write_text(json.dumps(value, indent=2), encoding="utf-8")
