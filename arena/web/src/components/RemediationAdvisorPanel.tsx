import React, { useEffect, useRef, useState } from "react";

type RawAction = {
  id?: string;
  severity?: string;
  rationale?: string;
  cli_hint?: string;
};

type TargetRemediationResponse = {
  plateau_detected?: boolean;
  recommended_actions?: RawAction[];
};

type CampaignRecommendation = {
  target_id?: string;
  plateau_detected?: boolean;
  recommended_actions?: RawAction[];
};

type CampaignAdvisorResponse = {
  plateau_targets?: unknown;
  recommendations?: CampaignRecommendation[] | RawAction[];
};

type AdvisorData = {
  status: "healthy" | "action";
  actions: RawAction[];
};

function normalizeSeverity(value: string | undefined): "ok" | "warn" | "err" {
  switch ((value ?? "").toLowerCase()) {
    case "ok":
    case "healthy":
    case "info":
      return "ok";
    case "err":
    case "error":
    case "critical":
      return "err";
    default:
      return "warn";
  }
}

function extractActions(payload: unknown): RawAction[] {
  if (!payload || typeof payload !== "object") {
    return [];
  }

  const record = payload as Record<string, unknown>;
  const collected: RawAction[] = [];

  const pushArray = (value: unknown) => {
    if (!Array.isArray(value)) {
      return;
    }
    for (const item of value) {
      if (item && typeof item === "object") {
        collected.push(item as RawAction);
      }
    }
  };

  pushArray(record.recommended_actions);

  const recommendations = record.recommendations;
  if (Array.isArray(recommendations)) {
    for (const entry of recommendations) {
      if (!entry || typeof entry !== "object") {
        continue;
      }
      const nested = entry as Record<string, unknown>;
      if (Array.isArray(nested.recommended_actions)) {
        pushArray(nested.recommended_actions);
      } else if (
        typeof nested.rationale === "string" ||
        typeof nested.cli_hint === "string"
      ) {
        collected.push(entry as RawAction);
      }
    }
  }

  return collected;
}

function normalizeAction(action: RawAction, index: number): {
  id: string;
  severity: "ok" | "warn" | "err";
  rationale: string;
  cli_hint: string;
} {
  return {
    id: action.id ?? `action-${index}`,
    severity: normalizeSeverity(action.severity),
    rationale: action.rationale ?? "",
    cli_hint: action.cli_hint ?? "",
  };
}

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
  const payload: unknown = await res.json();
  const actions = extractActions(payload);
  return {
    status: actions.length === 0 ? "healthy" : "action",
    actions,
  };
}

export function RemediationAdvisorPanel({
  targetId,
}: {
  targetId: string | null;
}): React.ReactElement {
  const [data, setData] = useState<AdvisorData | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const controllerRef = useRef<AbortController | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    controllerRef.current = controller;
    setLoading(true);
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

  const actions = data?.actions ?? [];
  const actionsView = actions.map(normalizeAction);

  let pillLabel: string;
  let pillColor: string;
  if (loading) {
    pillLabel = "Checking...";
    pillColor = "var(--text-muted)";
  } else if (error) {
    pillLabel = "Offline";
    pillColor = "var(--text-muted)";
  } else if (actions.length === 0) {
    pillLabel = "Healthy";
    pillColor = "var(--status-ok)";
  } else {
    pillLabel = "Action Suggested";
    pillColor = "var(--status-warn)";
  }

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
            color: pillColor,
            border: "1px solid var(--border-subtle)",
          }}
        >
          {pillLabel}
        </span>
      </div>

      {loading && <p className="text-xs" style={{ color: "var(--text-muted)" }}>Loading advisor...</p>}
      {error && <p className="text-xs" style={{ color: "var(--status-err)" }}>{error}</p>}

      {!loading && !error && actionsView.length === 0 && (
        <p className="text-xs" style={{ color: "var(--text-secondary)" }}>
          Plateau looks healthy, no action needed right now.
        </p>
      )}

      {!loading && !error && actionsView.length > 0 && (
        <ul className="space-y-2">
          {actionsView.slice(0, 4).map((rec) => (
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