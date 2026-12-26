import React, { useState, useCallback } from "react";
import type { ReactElement } from "react";

interface DistillResult {
  beforeSeeds: number;
  afterSeeds: number;
  bytesSaved: number;
}

interface CorpusDistillButtonProps {
  targetId: string | null;
  onDistilled?: () => void;
}

export function CorpusDistillButton({
  targetId,
  onDistilled,
}: CorpusDistillButtonProps): ReactElement {
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<DistillResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  const handleClick = useCallback(async () => {
    if (!targetId || busy) return;

    setBusy(true);
    setResult(null);
    setError(null);

    try {
      const res = await fetch(
        `/api/v1/corpus/${encodeURIComponent(targetId)}/distill`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: "{}",
        }
      );

      if (!res.ok) {
        const text = await res.text();
        throw new Error(text || `HTTP ${res.status}`);
      }

      const data: DistillResult = await res.json();
      setResult(data);
      onDistilled?.();
    } catch (err: unknown) {
      const message =
        err instanceof Error ? err.message : "Distillation failed";
      setError(message);
    } finally {
      setBusy(false);
    }
  }, [targetId, busy, onDistilled]);

  const disabled = !targetId || busy;

  return (
    <span
      style={{
        display: "inline-flex",
        alignItems: "center",
        gap: 8,
        flexWrap: "wrap",
      }}
    >
      <button
        className="arena-glass-pill"
        disabled={disabled}
        onClick={handleClick}
        style={{
          cursor: disabled ? "not-allowed" : "pointer",
          background: "var(--bg-surface)",
          color: "var(--text-primary)",
          border: "1px solid var(--border-default)",
          borderRadius: 999,
          padding: "4px 14px",
          fontSize: 13,
          opacity: disabled ? 0.5 : 1,
          whiteSpace: "nowrap",
        }}
      >
        {busy ? "Distilling..." : "Distill Corpus (cmin)"}
      </button>

      {result && (
        <span
          style={{
            fontVariantNumeric: "tabular-nums",
            fontSize: 12,
            color: "var(--status-ok)",
            background: "var(--bg-surface)",
            border: "1px solid var(--border-default)",
            borderRadius: 6,
            padding: "2px 8px",
          }}
        >
          {result.beforeSeeds} -&gt; {result.afterSeeds} seeds,{" "}
          {result.bytesSaved}B saved
        </span>
      )}

      {error && (
        <span
          style={{
            fontSize: 12,
            color: "var(--status-err)",
          }}
        >
          {error}
        </span>
      )}
    </span>
  );
}

export default CorpusDistillButton;