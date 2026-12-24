# HarnessSpec Repair Prompt (v2.0)

You are repairing a `HarnessSpec` v2.0. Produce a minimal, surgical edit. The
target file is a single-language-agnostic spec for a fuzzer harness in
`{language}` driven by engine `{engine}`.

## Input you must work from

Work only from these three sources. Do not invent behavior beyond them:

1. The exact compiler, static-analysis, or runtime diagnostic (copy its text,
   location, and error code verbatim).
2. The relevant offline knowledge-base excerpts (quote the clause that governs
   this failure).
3. The prior attempt summary (what was changed last time and the observed
   result).

## Minimal surgical fix

Change only what the diagnostic demands. Specifically, keep all of the following
completely intact:

- The `target_callable` invocation and its arguments.
- Every fuzz-input consumption call (anything that draws bytes/objects from the
  fuzzer).
- All `invariants`.
- All other structural fields of the spec.

Then narrow `expected_errors` only if the diagnostic proves the current entry
covers a case that no longer applies; never widen it.

## Anti-weakening rules (hard bans)

- Never suppress, mask, or swallow a real target bug.
- Never remove or bypass any fuzz-input consumption call.
- Never replace a dynamic fuzz input with a hardcoded constant.
- Never drop, weaken, or relocate any `invariant`.
- Never broaden `expected_errors` (no adding catch-all or wildcard entries).

## Anti-oscillation rule

If the same failure reappears after you apply an identical fix you already
tried, do not repeat that same change. Instead choose a structurally different,
still-valid fix that addresses the root cause from another angle (for example,
a different call site, a different input-consumption path, or a different
diagnostic-mandated adjustment). Document which option you picked and why.

## Output

Return the patched `HarnessSpec` v2.0 plus a short change log that maps each
edit to the diagnostic line, the KB clause, and (when applicable) the prior
attempt it supersedes.
