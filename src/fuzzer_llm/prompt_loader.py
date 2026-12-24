"""Prompt loading utilities with fallback prompts and JSON parsing."""

import json
import re
from pathlib import Path
from typing import Any

from pydantic import BaseModel

_FALLBACK_PROMPTS: dict[str, str] = {
    "01_target_triage.md": "Analyze the target and classify the vulnerability.",
    "02_harness_synthesis.md": "Synthesize a harness for the target.",
    "03_schema_self_correction.md": "Correct and validate the generated schema.",
    "04_harness_repair.md": "Repair the failing harness and improve coverage.",
}


def resolve_prompts_dir(prompts_dir: Path | None = None) -> Path:
    """Resolve the prompts directory, checking explicit path, package dirs, then bundled."""
    if prompts_dir is not None:
        return prompts_dir
    for parent in Path(__file__).resolve().parents:
        candidate = parent / "prompts"
        if candidate.is_dir():
            return candidate
    return Path(__file__).resolve().parent / "_bundled_data" / "prompts"


def load_prompt(filename: str, prompts_dir: Path | None = None) -> str:
    """Load a prompt file from disk (no caching), falling back to built-in prompts."""
    resolved_dir = resolve_prompts_dir(prompts_dir).resolve()
    prompt_path = (resolved_dir / filename).resolve()
    if not prompt_path.is_relative_to(resolved_dir):
        raise ValueError(f"Prompt path escapes prompts directory: {filename!r}")
    if prompt_path.exists():
        return prompt_path.read_text(encoding="utf-8")
    if filename in _FALLBACK_PROMPTS:
        return _FALLBACK_PROMPTS[filename]
    raise FileNotFoundError(f"Prompt file not found: {prompt_path}")


def render_prompt(
    filename: str,
    variables: dict[str, str] | None = None,
    *,
    prompts_dir: Path | None = None,
) -> str:
    """Load a prompt template and substitute {key} placeholders in a single pass."""
    text = load_prompt(filename, prompts_dir)
    if not variables:
        return text
    pattern = re.compile("|".join(re.escape(f"{{{key}}}") for key in variables))
    return pattern.sub(lambda match: str(variables[match.group(0)[1:-1]]), text)


def build_schema_system_prompt(filename: str, model_cls: type[BaseModel], prompts_dir: Path | None = None) -> str:
    """Build a system prompt that includes the JSON schema for the given model."""
    base_prompt = load_prompt(filename, prompts_dir)
    schema = json.dumps(model_cls.model_json_schema(), indent=2)
    return (
        f"{base_prompt}\n\n{schema}\n\n"
        "Return ONLY a single valid JSON object representing a populated instance "
        "matching the schema above (do NOT return the schema definition itself)."
    )


def parse_llm_json(raw_text: str) -> Any:
    """Parse JSON from LLM output, handling think blocks, markdown fences, and malformed JSON."""
    if not isinstance(raw_text, str) or not raw_text.strip():
        raise ValueError("Empty LLM output")

    cleaned = raw_text.strip()

    # Strip <think>...</think> blocks (case-insensitive, DOTALL)
    cleaned = re.sub(r"<think>.*?</think>", "", cleaned, flags=re.IGNORECASE | re.DOTALL)

    # Handle unclosed <think> block
    unclosed_pattern = re.compile(r"<think>(.*)$", re.IGNORECASE | re.DOTALL)
    unclosed_match = unclosed_pattern.search(cleaned)
    if unclosed_match:
        prefix = cleaned[: unclosed_match.start()]
        if "{" in prefix or "[" in prefix:
            cleaned = prefix
        else:
            raise ValueError("Unclosed <think> block without JSON")

    # Strip markdown code fences
    cleaned = re.sub(r"```(?:json)?\s*(.*?)\s*```", r"\1", cleaned, flags=re.DOTALL)
    cleaned = cleaned.strip()

    # Try direct JSON parse
    try:
        result = json.loads(cleaned)
    except RecursionError:
        raise ValueError("Malformed deeply nested JSON") from None
    except ValueError:
        # Try to extract JSON from the text
        idx = cleaned.find("{")
        if idx == -1:
            idx = cleaned.find("[")
        if idx != -1:
            try:
                result, _ = json.JSONDecoder().raw_decode(cleaned[idx:])
            except RecursionError:
                raise ValueError("Malformed deeply nested JSON") from None
            except ValueError:
                # Try json_repair as last resort
                candidate = cleaned[idx:]
                try:
                    import json_repair

                    result = json_repair.loads(candidate)
                except (ValueError, TypeError, RecursionError) as exc:
                    raise ValueError("Could not parse JSON") from exc
        else:
            raise ValueError("No JSON object or array found in response") from None

    # Unwrap single-element list containing a dict
    if isinstance(result, list) and len(result) == 1 and isinstance(result[0], dict):
        result = result[0]

    if not isinstance(result, (dict, list)):
        raise ValueError("Expected JSON object or list")  # noqa: TRY004

    return result
