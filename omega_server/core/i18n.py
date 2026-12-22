"""Lightweight bilingual (EN/ES) i18n helper backed by static JSON catalogs."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

SUPPORTED_LANGUAGES = ("en", "es")
_I18N_DIR = Path(__file__).resolve().parents[1] / "web" / "i18n"
_CACHE: dict[str, dict[str, str]] = {}


def normalize_lang(lang: str | None) -> str:
    raw = (lang or "en").strip().lower()
    if raw.startswith("es"):
        return "es"
    return "en"


def load_catalog(lang: str = "en") -> dict[str, str]:
    code = normalize_lang(lang)
    if code not in _CACHE:
        path = _I18N_DIR / f"{code}.json"
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            _CACHE[code] = {str(k): str(v) for k, v in data.items()} if isinstance(data, dict) else {}
        except (OSError, ValueError):
            _CACHE[code] = {}
    return _CACHE[code]


def t(key: str, lang: str = "en", **kwargs: Any) -> str:
    """Translate key in requested language with fallback to English and key name."""
    code = normalize_lang(lang)
    text = load_catalog(code).get(key) or load_catalog("en").get(key) or key
    if kwargs:
        try:
            return text.format(**kwargs)
        except (KeyError, ValueError):
            return text
    return text
