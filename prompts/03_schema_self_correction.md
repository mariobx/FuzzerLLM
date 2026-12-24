# HarnessSpec v2.0 Self-Correction (Language-Agnostic)

You received a validation error against the language-agnostic `HarnessSpec` v2.0 schema. Your job is to repair the harness so it validates, without altering its semantics.

## What to fix

- Fix ONLY what `{validation_error}` reports, in place.
- Preserve everything the error does not mention. In particular, keep intact:
  - the `target_callable` invocation,
  - the fuzz-input consumption calls,
  - the `invariants`,
  - the `helper_code`,
  - the `harness_body` (except where the error explicitly requires a change),
  - and keep `expected_errors` narrow.

## What to avoid

- Do not widen the scope of the fix to satisfy an error that was not reported.
- Do not rewrite unrelated fields, rename keys, or reorder sections.
- Do not add new invariants, helpers, or branches.

## `expected_errors` rules

- Keep `expected_errors` minimal and specific to the reported failure.
- Continue to forbid broad catch-all base exceptions, broad base errors, or panics in `expected_errors`. Use only the precise, narrow type the error points to; never a generic base class.

## Output contract

- Return ONLY the corrected JSON object.
- No prose, no explanation, no code fences, and no outer entrypoint boilerplate around it.
