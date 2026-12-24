"""Thread-safe LLM cost and token accounting for pipeline targets and batches."""

from __future__ import annotations

import logging
import threading
from typing import Any

logger = logging.getLogger(__name__)

LOCAL_MODEL_PREFIXES = ("local/", "openai-compat/", "ollama/", "ollama_chat/")

DEFAULT_MODEL_PRICES_PER_MTOK: dict[str, tuple[float, float]] = {
    "claude-haiku-5.5": (0.10, 0.50),
    "gpt-6-luna": (0.10, 0.50),
    "deepseek-v4.1-flash-1214": (0.08, 0.30),
    "deepseek-v4.1-flash": (0.08, 0.30),
    "kimi-k2.5": (0.60, 2.50),
    "kimi-k2": (0.60, 2.50),
}


def estimate_model_cost(
    model_name: str,
    prompt_tokens: int,
    completion_tokens: int,
    *,
    price_overrides: dict[str, tuple[float, float]] | None = None,
) -> tuple[float, bool]:
    """Estimate cost using overrides or default rates via longest-key substring matching."""
    model_name_lower = model_name.lower()
    for table in (price_overrides or {}, DEFAULT_MODEL_PRICES_PER_MTOK):
        for key, (in_rate, out_rate) in sorted(table.items(), key=lambda x: len(x[0]), reverse=True):
            if key.lower() in model_name_lower:
                return (prompt_tokens * in_rate + completion_tokens * out_rate) / 1_000_000.0, True
    return 0.0, False


class CostBudgetExceededError(RuntimeError):
    """Raised when recorded spend strictly exceeds a configured cost limit."""


def _is_local_model(
    model_name: str,
    *,
    api_base: str | None = None,
    is_local: bool | None = None,
) -> bool:
    """Local providers (local, openai-compat, Ollama, or local api_base) never incur billed cost."""
    if is_local is not None:
        return bool(is_local)
    if model_name.startswith(LOCAL_MODEL_PREFIXES):
        return True
    if api_base:
        from fuzzer_llm.system_config import _is_local_url

        return _is_local_url(api_base)
    return False


def _usage_from_response(response: Any) -> tuple[int | None, int | None]:
    """Extract (prompt_tokens, completion_tokens) from a response object or dict."""
    usage = getattr(response, "usage", None)
    if usage is None and isinstance(response, dict):
        usage = response.get("usage")
    if usage is None:
        return None, None
    if isinstance(usage, dict):
        return usage.get("prompt_tokens"), usage.get("completion_tokens")
    return getattr(usage, "prompt_tokens", None), getattr(usage, "completion_tokens", None)


def _new_totals() -> dict[str, Any]:
    return {
        "calls": 0,
        "prompt_tokens": 0,
        "completion_tokens": 0,
        "total_tokens": 0,
        "cost_usd": 0.0,
        "unpriced_calls": 0,
        "by_stage": {},
    }


def _new_stage_entry() -> dict[str, Any]:
    return {
        "calls": 0,
        "prompt_tokens": 0,
        "completion_tokens": 0,
        "total_tokens": 0,
        "cost_usd": 0.0,
        "unpriced_calls": 0,
    }


def _accumulate(
    totals: dict[str, Any],
    *,
    stage: str,
    prompt_tokens: int,
    completion_tokens: int,
    cost_usd: float,
    unpriced_calls: int = 0,
) -> None:
    """Add one call's tokens/cost into a totals dict and its per-stage breakdown."""
    totals["calls"] += 1
    totals["prompt_tokens"] += prompt_tokens
    totals["completion_tokens"] += completion_tokens
    totals["total_tokens"] += prompt_tokens + completion_tokens
    totals["cost_usd"] = float(totals["cost_usd"]) + cost_usd
    totals["unpriced_calls"] += unpriced_calls
    by_stage: dict[str, Any] = totals["by_stage"]
    entry: dict[str, Any] = by_stage.setdefault(stage, _new_stage_entry())
    entry["calls"] += 1
    entry["prompt_tokens"] += prompt_tokens
    entry["completion_tokens"] += completion_tokens
    entry["total_tokens"] += prompt_tokens + completion_tokens
    entry["cost_usd"] = float(entry["cost_usd"]) + cost_usd
    entry["unpriced_calls"] += unpriced_calls


class PipelineCostTracker:
    """Track per-target and per-batch LLM call counts, token usage, and cost."""

    def __init__(
        self,
        max_target_cost_usd: float | None = None,
        max_batch_cost_usd: float | None = None,
        price_overrides: dict[str, tuple[float, float]] | None = None,
    ) -> None:
        self._lock = threading.Lock()
        self._max_target_cost_usd = max_target_cost_usd
        self._max_batch_cost_usd = max_batch_cost_usd
        self._price_overrides = price_overrides or {}
        self._target_id: str | None = None
        self._target: dict[str, Any] = _new_totals()
        self._batch: dict[str, Any] = _new_totals()
        self._targets_seen = 0

    def set_limits(
        self,
        *,
        max_target_cost_usd: float | None = None,
        max_batch_cost_usd: float | None = None,
    ) -> None:
        """Set cost limits; a None value leaves the existing limit unchanged."""
        with self._lock:
            if max_target_cost_usd is not None:
                self._max_target_cost_usd = max_target_cost_usd
            if max_batch_cost_usd is not None:
                self._max_batch_cost_usd = max_batch_cost_usd

    def reset_target(self, target_id: str) -> None:
        """Start tracking a new target: reset target counters, keep batch totals."""
        with self._lock:
            self._target = _new_totals()
            self._target_id = target_id
            self._targets_seen += 1

    def reset_batch(self) -> None:
        """Reset all batch-level accounting, including targets_seen."""
        with self._lock:
            self._batch = _new_totals()
            self._targets_seen = 0

    @staticmethod
    def _litellm_completion_cost(response: Any) -> float:
        """Best-effort priced cost via litellm; falls back to 0.0 on any failure."""
        try:
            import litellm

            return float(litellm.completion_cost(completion_response=response))
        except Exception as exc:  # noqa: BLE001 -- pricing lookup can fail for unknown models
            logger.debug("litellm.completion_cost failed; defaulting to 0.0: %s", exc)
            return 0.0

    @staticmethod
    def estimate_model_cost(
        model_name: str,
        prompt_tokens: int,
        completion_tokens: int,
        *,
        price_overrides: dict[str, tuple[float, float]] | None = None,
    ) -> tuple[float, bool]:
        """Delegate to module-level estimate_model_cost for convenience."""
        return estimate_model_cost(
            model_name,
            prompt_tokens,
            completion_tokens,
            price_overrides=price_overrides,
        )

    def record_llm_call(
        self,
        response: Any,
        *,
        role: str = "",
        model_name: str = "",
        stage: str = "",
        prompt_tokens: int | None = None,
        completion_tokens: int | None = None,
        cost_usd: float | None = None,
        api_base: str | None = None,
        is_local: bool | None = None,
    ) -> dict[str, Any]:
        """Record one LLM call against the active target and batch totals."""
        if prompt_tokens is None or completion_tokens is None:
            usage_prompt, usage_completion = _usage_from_response(response)
            if prompt_tokens is None:
                prompt_tokens = usage_prompt or 0
            if completion_tokens is None:
                completion_tokens = usage_completion or 0

        resolved_api_base = api_base
        if resolved_api_base is None and isinstance(response, dict):
            raw_base = response.get("api_base")
            if not raw_base and isinstance(response.get("kwargs"), dict):
                raw_base = response["kwargs"].get("api_base")
            if isinstance(raw_base, str) and raw_base:
                resolved_api_base = raw_base

        if _is_local_model(model_name, api_base=resolved_api_base, is_local=is_local):
            computed_cost = 0.0
            is_unpriced = False
        elif cost_usd is not None:
            computed_cost = float(cost_usd)
            is_unpriced = False
        else:
            computed_cost = self._litellm_completion_cost(response)
            if computed_cost > 0.0:
                is_unpriced = False
            else:
                estimated_cost, matched = self.estimate_model_cost(
                    model_name,
                    prompt_tokens,
                    completion_tokens,
                    price_overrides=self._price_overrides,
                )
                if matched:
                    computed_cost = estimated_cost
                    is_unpriced = False
                elif (prompt_tokens + completion_tokens) > 0:
                    computed_cost = 0.0
                    is_unpriced = True
                else:
                    computed_cost = 0.0
                    is_unpriced = False

        stage_key = stage or "unknown"
        with self._lock:
            entry: dict[str, Any] = {
                "target_id": self._target_id,
                "role": role,
                "model_name": model_name,
                "stage": stage,
                "prompt_tokens": prompt_tokens,
                "completion_tokens": completion_tokens,
                "total_tokens": prompt_tokens + completion_tokens,
                "cost_usd": computed_cost,
                "is_unpriced_cloud": is_unpriced,
            }
            _accumulate(
                self._target,
                stage=stage_key,
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                cost_usd=computed_cost,
                unpriced_calls=1 if is_unpriced else 0,
            )
            _accumulate(
                self._batch,
                stage=stage_key,
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                cost_usd=computed_cost,
                unpriced_calls=1 if is_unpriced else 0,
            )
            self._check_budget_locked()
        return entry

    def check_budget(self) -> None:
        """Raise CostBudgetExceededError if either limit is strictly exceeded."""
        with self._lock:
            self._check_budget_locked()

    def _check_budget_locked(self) -> None:
        if (
            self._max_target_cost_usd is not None
            and self._target["cost_usd"] > self._max_target_cost_usd
        ):
            raise CostBudgetExceededError(
                f"target cost {self._target['cost_usd']:.6f} USD exceeds limit "
                f"{self._max_target_cost_usd:.6f} USD"
            )
        if (
            self._max_batch_cost_usd is not None
            and self._batch["cost_usd"] > self._max_batch_cost_usd
        ):
            raise CostBudgetExceededError(
                f"batch cost {self._batch['cost_usd']:.6f} USD exceeds limit "
                f"{self._max_batch_cost_usd:.6f} USD"
            )

    def get_target_summary(self) -> dict[str, Any]:
        """Snapshot of the active target's accumulated totals."""
        with self._lock:
            return {
                "target_id": self._target_id,
                "calls": self._target["calls"],
                "prompt_tokens": self._target["prompt_tokens"],
                "completion_tokens": self._target["completion_tokens"],
                "total_tokens": self._target["total_tokens"],
                "cost_usd": self._target["cost_usd"],
                "unpriced_calls": self._target["unpriced_calls"],
                "by_stage": {k: dict(v) for k, v in self._target["by_stage"].items()},
            }

    def get_batch_summary(self) -> dict[str, Any]:
        """Snapshot of the batch's accumulated totals across all targets."""
        with self._lock:
            return {
                "calls": self._batch["calls"],
                "prompt_tokens": self._batch["prompt_tokens"],
                "completion_tokens": self._batch["completion_tokens"],
                "total_tokens": self._batch["total_tokens"],
                "cost_usd": self._batch["cost_usd"],
                "unpriced_calls": self._batch["unpriced_calls"],
                "targets_seen": self._targets_seen,
                "by_stage": {k: dict(v) for k, v in self._batch["by_stage"].items()},
            }


GLOBAL_COST_TRACKER = PipelineCostTracker()
