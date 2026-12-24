"""System configuration: provider endpoints, per-stage LLM routing, DSPy LM construction."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from pydantic import BaseModel
from pydantic_settings import BaseSettings, SettingsConfigDict

STAGE_DEFAULT_TIMEOUTS: dict[str, int] = {"router": 300, "synthesize": 600, "repair": 600}
STAGE_DEFAULT_TEMPERATURES: dict[str, float] = {"router": 0.0, "synthesize": 0.1, "repair": 0.1}

DEFAULT_NYX_API_BASE = "http://10.109.122.1:11435/v1"
DEFAULT_NYX_API_KEY = "local-ai-dash"
DEFAULT_OLLAMA_API_BASE = "http://localhost:11434"
DEFAULT_NOUS_API_BASE = "https://inference-api.nousresearch.com/v1"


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


class SystemEnvironmentConfig(BaseSettings):
    """Environment-driven configuration for all pipeline LLM providers."""

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    nyx_api_base: str = DEFAULT_NYX_API_BASE
    nyx_api_key: str = DEFAULT_NYX_API_KEY
    ananke_api_base: str | None = None
    ananke_api_key: str | None = None
    ollama_api_base: str = DEFAULT_OLLAMA_API_BASE
    nous_api_base: str = DEFAULT_NOUS_API_BASE
    nous_api_key: str | None = None
    openai_api_key: str | None = None
    anthropic_api_key: str | None = None
    gemini_api_key: str | None = None
    atheris_llm_model: str | None = None
    fuzzer_llm_model: str | None = None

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
        max_tokens: int | None = None,
        timeout: int | None = None,
        temperature: float | None = None,
        direct_ananke: bool = False,
    ) -> StageLLMConfig:
        """Resolve a provider-prefixed model string into a StageLLMConfig."""
        asked_model = model or global_model or self.fuzzer_llm_model or self.atheris_llm_model
        if not asked_model:
            raise ValueError(
                f"No model configured for stage {stage!r}; pass model= or set fuzzer_llm_model"
            )

        prefix, _, bare_model = asked_model.partition("/")
        routed_model = asked_model
        api_base: str | None = None
        api_key: str | None = None
        is_local = False

        if prefix == "nyx":
            routed_model = f"openai/{bare_model}"
            api_base = self.nyx_api_base
            api_key = self.nyx_api_key
            is_local = True
        elif prefix == "ananke":
            if direct_ananke and self.ananke_api_base:
                routed_model = f"openai/{bare_model}"
                api_base = self.ananke_api_base
                api_key = self.ananke_api_key or self.nyx_api_key
            else:
                routed_model = f"openai/ananke/{bare_model}"
                api_base = self.nyx_api_base
                api_key = self.nyx_api_key
            is_local = True
        elif prefix == "ollama":
            routed_model = f"ollama_chat/{bare_model}"
            api_base = self.ollama_api_base
            api_key = None
            is_local = True
        elif prefix == "nous":
            routed_model = f"openai/{bare_model}"
            api_base = self.nous_api_base
            api_key = self.nous_api_key
            is_local = False
        elif prefix == "openai":
            routed_model = f"openai/{bare_model}"
            api_base = None
            api_key = self.openai_api_key
            is_local = False
        elif prefix == "anthropic":
            routed_model = f"anthropic/{bare_model}"
            api_base = None
            api_key = self.anthropic_api_key
            is_local = False
        elif prefix == "gemini":
            routed_model = f"gemini/{bare_model}"
            api_base = None
            api_key = self.gemini_api_key
            is_local = False
        else:
            routed_model = asked_model
            api_base = None
            api_key = None
            is_local = False

        return StageLLMConfig(
            stage=stage,
            model=routed_model,
            asked_model=asked_model,
            api_base=api_base,
            api_key=api_key,
            max_tokens=max_tokens if max_tokens is not None else 6144,
            timeout=timeout if timeout is not None else STAGE_DEFAULT_TIMEOUTS.get(stage, 300),
            temperature=(
                temperature
                if temperature is not None
                else STAGE_DEFAULT_TEMPERATURES.get(stage, 0.1)
            ),
            is_local=is_local,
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
        return dspy.LM(cfg.model, **kwargs)


SYSTEM_CONFIG = SystemEnvironmentConfig()
