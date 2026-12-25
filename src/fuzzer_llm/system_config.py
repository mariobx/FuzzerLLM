"""System configuration: machine-agnostic provider routing and DSPy LM construction."""

from __future__ import annotations

import ipaddress
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from pydantic import BaseModel
from pydantic_settings import BaseSettings, SettingsConfigDict

STAGE_DEFAULT_TIMEOUTS: dict[str, int] = {"router": 300, "synthesize": 600, "repair": 600}
STAGE_DEFAULT_TEMPERATURES: dict[str, float] = {"router": 0.0, "synthesize": 0.1, "repair": 0.1}
_REASONING_MODEL_TOKENS = ("deepseek", "kimi", "r1", "o1", "o3", "o4", "thinking", "reasoner")


def _default_max_tokens(asked_model: str, disable_thinking: bool) -> int:
    """Give reasoning models extra token headroom so thinking never truncates JSON."""
    if not disable_thinking:
        low = asked_model.lower()
        if any(tok in low for tok in _REASONING_MODEL_TOKENS):
            return 16384
    return 6144

DEFAULT_LOCAL_API_BASE = "http://127.0.0.1:11434/v1"
DEFAULT_LOCAL_API_KEY = "not-needed"
DEFAULT_OLLAMA_API_BASE = "http://localhost:11434"
DEFAULT_NOUS_API_BASE = "https://inference-api.nousresearch.com/v1"
DEFAULT_KIMI_API_BASE = "https://api.kimi.ai/coding/v1"

_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")


def _is_local_url(url: str | None) -> bool:
    if not url:
        return False
    host = (urlparse(url).hostname or "").lower()
    if host in _LOOPBACK_HOSTS:
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_loopback or ip.is_private or (ip.version == 4 and ip in _CGNAT_NETWORK)


class StageLLMConfig(BaseModel):
    """Resolved LLM configuration for a single pipeline stage."""

    stage: str
    model: str
    asked_model: str
    api_base: str | None = None
    api_key: str | None = None
    max_tokens: int = 6144
    timeout: int = 300
    temperature: float = 0.1
    is_local: bool = False
    disable_thinking: bool = False
    reasoning_effort: str | None = None


class SystemEnvironmentConfig(BaseSettings):
    """Environment-driven configuration for all pipeline LLM providers."""

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    fuzzer_llm_api_base: str = DEFAULT_LOCAL_API_BASE
    fuzzer_llm_api_key: str = DEFAULT_LOCAL_API_KEY
    local_api_base: str | None = None
    local_api_key: str | None = None
    ollama_api_base: str = DEFAULT_OLLAMA_API_BASE
    nous_api_base: str = DEFAULT_NOUS_API_BASE
    nous_api_key: str | None = None
    kimi_api_base: str = DEFAULT_KIMI_API_BASE
    kimi_api_key: str | None = None
    openai_api_key: str | None = None
    anthropic_api_key: str | None = None
    gemini_api_key: str | None = None
    atheris_llm_model: str | None = None
    fuzzer_llm_model: str | None = None
    fuzzer_llm_disable_thinking: bool = False

    def resolve_runtime_paths(self) -> dict[str, Path]:
        """Locate prompts/ and references/kb/ relative to the source tree."""
        here = Path(__file__).resolve()
        prompts_dir: Path | None = None
        kb_dir: Path | None = None
        for parent in here.parents:
            if prompts_dir is None and (parent / "prompts").is_dir():
                prompts_dir = parent / "prompts"
            if kb_dir is None and (parent / "references" / "kb").is_dir():
                kb_dir = parent / "references" / "kb"
        if prompts_dir is None:
            prompts_dir = here.parent / "_bundled_data" / "prompts"
        if kb_dir is None:
            kb_dir = here.parent / "_bundled_data" / "kb"
        return {"prompts_dir": prompts_dir, "kb_dir": kb_dir}

    def resolve_stage_llm_config(
        self,
        stage: str,
        *,
        model: str | None = None,
        global_model: str | None = None,
        api_base: str | None = None,
        api_key: str | None = None,
        max_tokens: int | None = None,
        timeout: int | None = None,
        temperature: float | None = None,
        disable_thinking: bool | None = None,
        reasoning_effort: str | None = None,
    ) -> StageLLMConfig:
        """Resolve a provider-prefixed model string into a StageLLMConfig.

        Supported prefixes:
          - ``local/<model>``: OpenAI-compatible server at ``--api-base`` / ``LOCAL_API_BASE`` / ``FUZZER_LLM_API_BASE``
          - ``openai-compat/<model>``: OpenAI-compatible endpoint (local or remote based on URL)
          - ``ollama/<model>``: Ollama chat endpoint
          - ``nous/<model>``, ``kimi/<model>``, ``openai/<model>``, ``anthropic/<model>``, ``gemini/<model>``
          - Any custom ``<namespace>/<model>``: routed as ``openai/<asked_model>`` when ``api_base`` is explicitly provided
        """
        asked_model = model or global_model or self.fuzzer_llm_model or self.atheris_llm_model
        if not asked_model:
            raise ValueError(
                f"No model configured for stage {stage!r}; pass model= or set FUZZER_LLM_MODEL"
            )

        prefix, sep, bare_model = asked_model.partition("/")
        default_local_base = api_base or self.local_api_base or self.fuzzer_llm_api_base
        default_local_key = api_key or self.local_api_key or self.fuzzer_llm_api_key

        routed_model = asked_model
        resolved_base: str | None = api_base
        resolved_key: str | None = api_key
        is_local = False

        if prefix == "local" and sep:
            routed_model = f"openai/{bare_model}"
            resolved_base = default_local_base
            resolved_key = default_local_key
            is_local = True
        elif prefix == "openai-compat" and sep:
            routed_model = f"openai/{bare_model}"
            resolved_base = default_local_base
            resolved_key = default_local_key
            is_local = _is_local_url(resolved_base)
        elif prefix == "ollama" and sep:
            routed_model = f"ollama_chat/{bare_model}"
            resolved_base = api_base or self.ollama_api_base
            resolved_key = None
            is_local = True
        elif prefix == "nous" and sep:
            routed_model = f"openai/{bare_model}"
            resolved_base = api_base or self.nous_api_base
            resolved_key = api_key or self.nous_api_key
            is_local = False
        elif prefix == "kimi" and sep:
            routed_model = f"openai/{bare_model}"
            resolved_base = api_base or self.kimi_api_base
            resolved_key = api_key or self.kimi_api_key
            is_local = False
        elif prefix == "openai" and sep:
            routed_model = f"openai/{bare_model}"
            resolved_base = api_base
            resolved_key = api_key or self.openai_api_key
            is_local = _is_local_url(resolved_base)
        elif prefix == "anthropic" and sep:
            routed_model = f"anthropic/{bare_model}"
            resolved_base = api_base
            resolved_key = api_key or self.anthropic_api_key
            is_local = False
        elif prefix == "gemini" and sep:
            routed_model = f"gemini/{bare_model}"
            resolved_base = api_base
            resolved_key = api_key or self.gemini_api_key
            is_local = False
        elif api_base:
            routed_model = f"openai/{asked_model}"
            resolved_base = api_base
            resolved_key = default_local_key if _is_local_url(api_base) else None
            is_local = _is_local_url(resolved_base)
        else:
            routed_model = asked_model
            resolved_base = None
            resolved_key = api_key
            is_local = False

        effective_disable_thinking = (
            self.fuzzer_llm_disable_thinking if disable_thinking is None else disable_thinking
        )
        return StageLLMConfig(
            stage=stage,
            model=routed_model,
            asked_model=asked_model,
            api_base=resolved_base,
            api_key=resolved_key,
            max_tokens=(
                max_tokens
                if max_tokens is not None
                else _default_max_tokens(asked_model, effective_disable_thinking)
            ),
            timeout=timeout if timeout is not None else STAGE_DEFAULT_TIMEOUTS.get(stage, 300),
            temperature=(
                float(temperature)
                if temperature is not None
                else STAGE_DEFAULT_TEMPERATURES.get(stage, 0.1)
            ),
            is_local=is_local,
            disable_thinking=effective_disable_thinking,
            reasoning_effort=reasoning_effort,
        )

    def get_llm_kwargs(self, cfg: StageLLMConfig) -> dict[str, Any]:
        """Build call kwargs for a stage config; response_format is never included."""
        kwargs: dict[str, Any] = {
            "model": cfg.model,
            "max_tokens": cfg.max_tokens,
            "timeout": cfg.timeout,
            "temperature": cfg.temperature,
        }
        if cfg.api_base is not None:
            kwargs["api_base"] = cfg.api_base
        if cfg.api_key is not None:
            kwargs["api_key"] = cfg.api_key
        if cfg.disable_thinking is True:
            kwargs["extra_body"] = {"chat_template_kwargs": {"enable_thinking": False}}
        if cfg.reasoning_effort is not None:
            kwargs["reasoning_effort"] = cfg.reasoning_effort
        return kwargs

    def build_dspy_lm(self, cfg: StageLLMConfig) -> Any:
        """Construct a dspy.LM for the given stage config (dspy imported lazily)."""
        import dspy

        kwargs: dict[str, Any] = {
            "temperature": cfg.temperature,
            "max_tokens": cfg.max_tokens,
            "timeout": cfg.timeout,
            "cache": False,
            "model_type": "chat",
        }
        if cfg.api_base is not None:
            kwargs["api_base"] = cfg.api_base
        if cfg.api_key is not None:
            kwargs["api_key"] = cfg.api_key
        if cfg.disable_thinking is True:
            kwargs["extra_body"] = {"chat_template_kwargs": {"enable_thinking": False}}
        if cfg.reasoning_effort is not None:
            kwargs["reasoning_effort"] = cfg.reasoning_effort
        return dspy.LM(cfg.model, **kwargs)


SYSTEM_CONFIG = SystemEnvironmentConfig()
