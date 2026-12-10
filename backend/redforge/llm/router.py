"""Model routing per agent specialization.

Rules enforced here:
* LLM output is *analysis*. It is stored as an ANALYSIS message, never as a
  finding, and never consulted for authorization decisions.
* If no model is reachable the caller receives ``LLMUnavailable`` and must
  record the analysis as unavailable instead of inventing text.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass

import httpx
from sqlalchemy.orm import Session

from ..config import get_settings
from ..models import ModelConfig

log = logging.getLogger("redforge.llm")


class LLMUnavailable(Exception):
    pass


@dataclass
class LLMResult:
    text: str
    provider: str
    model: str


@dataclass
class Route:
    provider: str
    model: str
    base_url: str | None = None
    temperature: float = 0.2
    max_tokens: int = 1500
    enabled: bool = True


# Default specialization routing. Operators override per agent in the UI (ModelConfig table).
# Reasoning-heavy roles get the larger model; high-volume summarisation gets the small one.
DEFAULT_PROFILES: dict[str, str] = {
    "orchestrator": "qwen3:14b",
    "attack_path": "qwen3:14b",
    "risk": "qwen3:14b",
    "reporting": "qwen3:14b",
    "analyst": "qwen3:14b",
    "red_team_emulation": "qwen3:14b",
}


def resolve_route(db: Session | None, agent: str) -> Route:
    s = get_settings()
    if db is not None:
        cfg = db.get(ModelConfig, agent) or db.get(ModelConfig, "*")
        if cfg is not None:
            return Route(cfg.provider, cfg.model, cfg.base_url, cfg.temperature, cfg.max_tokens, cfg.enabled)
    return Route(s.default_llm_provider, DEFAULT_PROFILES.get(agent, s.default_llm_model))


def _ollama(route: Route, system: str, prompt: str) -> str:
    url = (route.base_url or get_settings().ollama_url).rstrip("/") + "/api/chat"
    r = httpx.post(url, timeout=get_settings().llm_timeout, json={
        "model": route.model, "stream": False,
        "options": {"temperature": route.temperature, "num_predict": route.max_tokens},
        "messages": [{"role": "system", "content": system}, {"role": "user", "content": prompt}],
    })
    r.raise_for_status()
    text = r.json().get("message", {}).get("content", "")
    # Qwen3 emits <think> blocks; keep only the answer.
    if "</think>" in text:
        text = text.split("</think>", 1)[1]
    return text.strip()


def _huggingface(route: Route, system: str, prompt: str) -> str:
    s = get_settings()
    if route.base_url:  # self-hosted TGI exposes an OpenAI-compatible route
        return _openai_compat(route, system, prompt, api_key=s.hf_token)
    if not s.hf_token:
        raise LLMUnavailable("REDFORGE_HF_TOKEN not configured")
    r = httpx.post(f"{s.hf_api_url}/{route.model}", timeout=s.llm_timeout,
                   headers={"Authorization": f"Bearer {s.hf_token}"},
                   json={"inputs": f"{system}\n\n{prompt}",
                         "parameters": {"max_new_tokens": route.max_tokens, "temperature": max(route.temperature, 0.01),
                                        "return_full_text": False}})
    r.raise_for_status()
    data = r.json()
    if isinstance(data, list) and data:
        return str(data[0].get("generated_text", "")).strip()
    raise LLMUnavailable(f"unexpected Hugging Face response: {str(data)[:200]}")


def _openai_compat(route: Route, system: str, prompt: str, api_key: str | None = None) -> str:
    s = get_settings()
    key = api_key or s.openai_api_key
    base = (route.base_url or s.openai_base_url).rstrip("/")
    headers = {"Authorization": f"Bearer {key}"} if key else {}
    r = httpx.post(f"{base}/chat/completions", timeout=s.llm_timeout, headers=headers, json={
        "model": route.model, "temperature": route.temperature, "max_tokens": route.max_tokens,
        "messages": [{"role": "system", "content": system}, {"role": "user", "content": prompt}],
    })
    r.raise_for_status()
    return r.json()["choices"][0]["message"]["content"].strip()


PROVIDERS = {"ollama": _ollama, "huggingface": _huggingface, "openai": _openai_compat}


def complete(db: Session | None, agent: str, system: str, prompt: str) -> LLMResult:
    route = resolve_route(db, agent)
    if not route.enabled or route.provider == "none":
        raise LLMUnavailable(f"LLM disabled for agent '{agent}'")
    fn = PROVIDERS.get(route.provider)
    if fn is None:
        raise LLMUnavailable(f"unknown provider '{route.provider}'")
    try:
        text = fn(route, system, prompt)
    except LLMUnavailable:
        raise
    except Exception as exc:
        raise LLMUnavailable(f"{route.provider}/{route.model}: {type(exc).__name__}: {exc}") from exc
    if not text:
        raise LLMUnavailable(f"{route.provider}/{route.model} returned empty output")
    return LLMResult(text=text, provider=route.provider, model=route.model)


def provider_health() -> dict[str, dict]:
    s = get_settings()
    out: dict[str, dict] = {}
    try:
        r = httpx.get(s.ollama_url.rstrip("/") + "/api/tags", timeout=3)
        r.raise_for_status()
        out["ollama"] = {"available": True, "models": [m["name"] for m in r.json().get("models", [])]}
    except Exception as exc:
        out["ollama"] = {"available": False, "reason": f"{type(exc).__name__}: {exc}"[:200]}
    out["huggingface"] = {"available": bool(s.hf_token), "reason": None if s.hf_token else "no token configured"}
    out["openai"] = {"available": bool(s.openai_api_key), "reason": None if s.openai_api_key else "no API key configured"}
    return out
