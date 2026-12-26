import React, { useEffect, useRef, useState } from "react";

type Recommendation = {
  id: string;
  severity: "ok" | "warn" | "err";
  rationale: string;
  cli_hint: string;
};

type AdvisorData = {
  status: "healthy" | "action";
  recommendations: Recommendation[];
};

async function fetchAdvisor(
  targetId: string | null,
  signal: AbortSignal
): Promise<AdvisorData> {
  const path = targetId
    ? `/api/v1/targets/${encodeURIComponent(targetId)}/remediation`
    : "/api/v1/campaign/advisor";
  const res = await fetch(path, { signal });
  if (!res.ok) {
    throw new Error(`Advisor request failed: ${res.status}`);
  }
  return (await res.json()) as AdvisorData;
}

export function RemediationAdvisorPanel({
  targetId,
}: {
  targetId: string | null;
}): React.ReactElement {
  const [data, setData] = useState<AdvisorData | null>(null);
  const [loading, setLoading] = useState<boolean>(targetId !== null);
  const [error, setError] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const controllerRef = useRef<AbortController | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    controllerRef.current = controller;
    setLoading(targetId !== null);
    setError(null);

    fetchAdvisor(targetId, controller.signal)
      .then((payload) => {
        setData(payload);
        setLoading(false);
      })
      .catch((err) => {
        if ((err as DOMException).name === "AbortError") {
          return;
        }
        setError((err as Error).message);
        setLoading(false);
      });

    return () => {
      controller.abort();
      controllerRef.current = null;
    };
  }, [targetId]);

  const handleCopy = async (id: string, hint: string) => {
    if (navigator.clipboard?.writeText) {
      try {
        await navigator.clipboard.writeText(hint);
        setCopiedId(id);
        window.setTimeout(() => setCopiedId(null), 1500);
      } catch {
        setCopiedId(null);
      }
    }
  };

  const severityClass = (sev: string): string => {
    switch (sev) {
      case "ok":
        return "var(--status-ok)";
      case "warn":
        return "var(--status-warn)";
      case "err":
        return "var(--status-err)";
      default:
        return "var(--text-muted)";
    }
  };

  const recommendations = data?.recommendations ?? [];

  return (
    <div className="arena-glass rounded-[12px] p-3" style={{ backgroundColor: "var(--bg-surface)", border: "1px solid var(--border-subtle)" }}>
      <div className="flex items-center justify-between mb-3">
        <h3 className="text-sm font-semibold" style={{ color: "var(--text-primary)" }}>
          Plateau Remediation Advisor
        </h3>
        <span
          className="text-xs px-2 py-0.5 rounded-full"
          style={{
            backgroundColor: "var(--bg-code)",
            color: data?.status === "healthy" ? "var(--status-ok)" : "var(--status-warn)",
            border: "1px solid var(--border-subtle)",
          }}
        >
          {data?.status === "healthy" ? "Healthy" : "Action Suggested"}
        </span>
      </div>

      {loading && <p className="text-xs" style={{ color: "var(--text-muted)" }}>Loading advisor...</p>}
      {error && <p className="text-xs" style={{ color: "var(--status-err)" }}>{error}</p>}

      {!loading && !error && recommendations.length === 0 && (
        <p className="text-xs" style={{ color: "var(--text-secondary)" }}>
          Plateau looks healthy, no action needed right now.
        </p>
      )}

      {!loading && !error && recommendations.length > 0 && (
        <ul className="space-y-2">
          {recommendations.slice(0, 4).map((rec) => (
            <li
              key={rec.id}
              className="rounded-md p-2"
              style={{ backgroundColor: "var(--bg-code)", border: "1px solid var(--border-subtle)" }}
            >
              <div className="flex items-center justify-between mb-1">
                <span
                  className="text-xs font-medium"
                  style={{ color: severityClass(rec.severity) }}
                >
                  {rec.severity.toUpperCase()}
                </span>
              </div>
              <p className="text-xs mb-2" style={{ color: "var(--text-secondary)" }}>
                {rec.rationale}
              </p>
              <div className="flex items-center gap-2">
                <code
                  className="flex-1 text-xs truncate"
                  style={{ color: "var(--text-primary)", fontFamily: "monospace" }}
                >
                  {rec.cli_hint}
                </code>
                <button
                  type="button"
                  onClick={() => handleCopy(rec.id, rec.cli_hint)}
                  className="text-xs px-2 py-1 rounded"
                  style={{
                    backgroundColor: "var(--accent-primary)",
                    color: "var(--bg-surface)",
                    border: "1px solid var(--border-subtle)",
                  }}
                >
                  {copiedId === rec.id ? "Copied" : "Copy"}
                </button>
              </div>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}