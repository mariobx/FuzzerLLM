# AtherisLiteLLM v0.3.0

DSPy-powered, execution-verified, self-healing fuzzing harness generator for Python.

## Overview

`src/atheris_llm/` generates Atheris-based fuzzing harnesses for Python targets through a 6-stage pipeline:

1. **Introspect** — parse target modules, extract API surfaces, signatures, and dependency context.
2. **Plan** — DSPy programs decide harness structure, entry points, and input strategies.
3. **Generate** — emit concrete Atheris harnesses (`__AtherisFuzzOneInput` style) with seed corpus scaffolding.
4. **Verify** — execute generated harnesses in a sandbox to confirm they compile, import cleanly, and run.
5. **Fuzz** — drive verified harnesses with Atheris for a bounded duration (`--fuzz-seconds`).
6. **Self-heal** — on compile/runtime failures, feed execution traces back to the LLM and retry up to `--max-repairs` times, re-verifying after each repair.

Every harness is graded deterministically into a quality tier, and all LLM calls route through LiteLLM. Nothing is trained or fine-tuned at any stage.

## Non-goals

- No SFT, DPO, `<thinking>` token generation, RLVR, or any training pipelines.
- No live scraping of `raw.githubusercontent.com` (or any remote repo) at runtime.
- No `pip install` hacks, subprocess installs, or environment mutation inside generated harnesses. Generated harnesses import only the target package and Atheris.

## Installation

Requires Python >=3.11, <3.14 (`requires-python = ">=3.11, <3.14"`).

```bash
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -e ".[dev]"
```

## CLI

### `atherislitellm fuzz`

Generate, verify, fuzz, and self-heal harnesses for a set of targets.

| Flag | Meaning |
|---|---|
| `-s`, `--src-dir` | Local source directory to fuzz against. |
| `-u`, `--url` | Remote target URL (used for context, not runtime scraping). |
| `-o`, `--output-dir` | Root output directory for run artifacts. |
| `-r`, `--resume` | Resume a prior run: bare flag picks the latest run dir; pass a run dir or run index to target a specific one. |
| `-m`, `--model` | Primary model for generation/repair. |
| `--router-model` | Model used for routing/triage decisions. |
| `--synth-model` | Model used for harness synthesis. |
| `--repair-model` | Model used for self-healing repairs. |
| `--fuzz-seconds` | Per-harness fuzz budget. |
| `--max-repairs` | Max self-heal repair iterations per harness. |
| `--limit` | Cap number of targets processed. |
| `--smell` | Enable code-smell heuristics during introspection. |
| `--test-threshold` | Minimum verification pass ratio before fuzzing. |
| `--heuristic-triage` | Use heuristic crash triage instead of LLM triage. |
| `--max-cost-usd` | Hard cap on total run cost. |
| `--max-batch-cost-usd` | Per-batch cost cap. |
| `--visualize` | Emit run visualizations. |

### `atherislitellm view <run_dir>`

Serve the run dashboard.

| Flag | Meaning |
|---|---|
| `--host` | Bind host. |
| `--port` | Bind port. |
| `--no-open` | Do not auto-open a browser. |

### `atherislitellm doctor`

Diagnose environment and provider configuration.

| Flag | Meaning |
|---|---|
| `--ping-endpoint` | Ping a specific endpoint. |
| `--api-base` | Override API base. |

## Provider routing

Models are addressed as `provider/<model>`:

| Prefix | Behavior |
|---|---|
| `nyx/<model>` | Route via NYX provider. |
| `ananke/<model>` | Route via Ananke, defaulting through `NYX_API_BASE`; use `--direct-ananke` to bypass. |
| `ollama/<model>` | Local Ollama endpoint. |
| `nous/<model>` | Nous Research portal. |
| `openai/<model>` | OpenAI. |
| `anthropic/<model>` | Anthropic. |
| `gemini/<model>` | Google Gemini. |

## Output layout

Each target produces a 4-zone directory:

```
<output>/<target>/
├── harness/     # generated + repaired harness sources
├── crashes/     # crash artifacts and reproducers
├── context/     # introspection data, prompts, traces
└── metadata/    # tier, cost, run provenance
```

Deterministic quality tiers: `GOLD`, `SILVER`, `BRONZE`, `REJECTED`.

## Offline Atheris Knowledge Base

`references/atheris_kb/` ships fully offline:

- 5 rule guides (Atheris API conventions, fuzz entry patterns, seed corpus guidance, etc.).
- 6 verified runnable golden examples.

Retrieval is pure-Python BM25 — no network, no embeddings service, no runtime downloads.

## License

MITNC-1.0 — see `LICENSE`.
