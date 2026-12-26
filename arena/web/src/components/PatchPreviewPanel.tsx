import { useEffect, useState, type ReactElement } from "react";

type DiffLineKind = "add" | "del" | "hunk" | "header" | "context";

interface DiffLine {
  kind: DiffLineKind;
  content: string;
}

interface PatchHunk {
  id?: string;
  lines: DiffLine[];
}

interface PatchPreview {
  available: boolean;
  hunks: PatchHunk[];
}

interface RssLeak {
  is_leak: boolean;
}

interface PatchPreviewPanelProps {
  crashId: string | null;
  targetId?: string | null;
}

const LINE_COLOR: Record<DiffLineKind, string> = {
  add: "var(--status-ok)",
  del: "var(--status-err)",
  hunk: "var(--status-info)",
  header: "var(--text-secondary)",
  context: "var(--text-secondary)",
};

export function PatchPreviewPanel({
  crashId,
  targetId,
}: PatchPreviewPanelProps): ReactElement | null {
  const [preview, setPreview] = useState<PatchPreview | null>(null);
  const [rssLeak, setRssLeak] = useState<RssLeak | null>(null);

  useEffect(() => {
    if (!crashId) return;
    const controller = new AbortController();
    const { signal } = controller;

    (async () => {
      try {
        const res = await fetch(
          `/api/v1/crashes/${encodeURIComponent(crashId)}/patch-preview`,
          { signal },
        );
        if (res.ok) {
          setPreview((await res.json()) as PatchPreview);
        }
      } catch {
        // Abort or network error: keep previous state.
      }
    })();

    if (targetId) {
      (async () => {
        try {
          const res = await fetch(
            `/api/v1/targets/${encodeURIComponent(targetId)}/rss-leak`,
            { signal },
          );
          if (res.ok) {
            setRssLeak((await res.json()) as RssLeak);
          }
        } catch {
          // Abort or network error: keep previous state.
        }
      })();
    }

    return () => controller.abort();
  }, [crashId, targetId]);

  if (!crashId) return null;

  const available = preview?.available ?? false;
  const hunks = preview?.hunks ?? [];
  const hasHunks = available && hunks.length > 0;
  const statusLabel = available ? "ready" : "not generated";

  return (
    <section
      className="arena-glass"
      style={{
        borderRadius: "0.75rem",
        border: "1px solid var(--border-subtle)",
        background: "var(--bg-panel, var(--bg-code))",
        padding: "1rem",
        color: "var(--text-primary)",
      }}
    >
      <header
        style={{
          display: "flex",
          alignItems: "center",
          gap: "0.5rem",
          flexWrap: "wrap",
          marginBottom: "0.75rem",
        }}
      >
        <h3 style={{ margin: 0, fontSize: "0.95rem", fontWeight: 600 }}>
          AutoCodeRover Patch Preview
        </h3>
        <span
          style={{
            fontSize: "0.72rem",
            padding: "0.1rem 0.5rem",
            borderRadius: "999px",
            border: "1px solid var(--border-subtle)",
            color: available ? "var(--status-ok)" : "var(--text-muted)",
          }}
        >
          {statusLabel}
        </span>
        {rssLeak?.is_leak && (
          <span
            style={{
              fontSize: "0.72rem",
              padding: "0.1rem 0.5rem",
              borderRadius: "999px",
              border: "1px solid var(--status-warn)",
              color: "var(--status-warn)",
            }}
          >
            RSS Leak Warning
          </span>
        )}
      </header>

      {hasHunks ? (
        <pre
          style={{
            margin: 0,
            padding: "0.75rem",
            overflowX: "auto",
            background: "var(--bg-code)",
            borderRadius: "0.5rem",
            border: "1px solid var(--border-subtle)",
            fontFamily: "monospace",
            fontSize: "0.78rem",
            lineHeight: 1.5,
          }}
        >
          {hunks.map((hunk, hIndex) => (
            <div key={hunk.id ?? `hunk-${hIndex}`}>
              {hunk.lines.map((line, lIndex) => (
                <div
                  key={`line-${hIndex}-${lIndex}`}
                  style={{ color: LINE_COLOR[line.kind] }}
                >
                  {line.content}
                </div>
              ))}
            </div>
          ))}
        </pre>
      ) : (
        <p style={{ margin: 0, color: "var(--text-secondary)", fontSize: "0.82rem" }}>
          No AutoCodeRover patch bundle generated yet for this crash. Run fuzzerllm
          patch to synthesize a verified dry-run diff.
        </p>
      )}
    </section>
  );
}