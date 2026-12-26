import React, { useEffect, useState, type ReactElement } from "react";

interface CrashMember {
  target_id: string;
  signature: string;
}

interface CrashCluster {
  crash_type: string;
  dedup_key: string;
  count: number;
  members: CrashMember[];
}

interface ClustersResponse {
  clusters: CrashCluster[];
}

export function CrashClustersPanel({ targetId }: { targetId: string | null }): ReactElement {
  const [clusters, setClusters] = useState<CrashCluster[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});

  useEffect(() => {
    const controller = new AbortController();
    const scope = encodeURIComponent(targetId || "all");

    setLoading(true);
    setError(null);

    fetch(`/api/v1/crashes/${scope}/clusters`, { signal: controller.signal })
      .then((res) => {
        if (!res.ok) {
          throw new Error(`Request failed with status ${res.status}`);
        }
        return res.json() as Promise<ClustersResponse>;
      })
      .then((data) => {
        setClusters(data.clusters ?? []);
      })
      .catch((err: unknown) => {
        if (err instanceof DOMException && err.name === "AbortError") {
          return;
        }
        setError(err instanceof Error ? err.message : "Unknown error");
      })
      .finally(() => {
        setLoading(false);
      });

    return () => controller.abort();
  }, [targetId]);

  const toggleExpand = (key: string): void => {
    setExpanded((prev) => ({ ...prev, [key]: !prev[key] }));
  };

  const cardStyle: React.CSSProperties = {
    background: "var(--bg-surface)",
    border: "1px solid var(--border-subtle)",
    borderRadius: "8px",
    marginBottom: "12px",
    padding: "16px",
  };

  const headerStyle: React.CSSProperties = {
    display: "flex",
    alignItems: "center",
    justifyContent: "space-between",
    cursor: "pointer",
  };

  const badgeStyle: React.CSSProperties = {
    background: "var(--accent-primary)",
    color: "var(--bg-surface)",
    borderRadius: "12px",
    padding: "2px 10px",
    fontSize: "0.8rem",
    fontWeight: 600,
  };

  const detailListStyle: React.CSSProperties = {
    marginTop: "10px",
    background: "var(--bg-code)",
    padding: "10px",
    borderRadius: "6px",
  };

  if (loading) {
    return (
      <div style={{ padding: "24px", color: "var(--text-secondary)" }}>
        Loading crash clusters...
      </div>
    );
  }

  if (error) {
    return (
      <div style={{ padding: "24px", color: "var(--status-err)" }}>
        Error: {error}
      </div>
    );
  }

  if (clusters.length === 0) {
    return (
      <div style={{ padding: "24px", color: "var(--text-muted)" }}>
        No semantic crash clusters recorded yet for this scope.
      </div>
    );
  }

  return (
    <div style={{ padding: "16px" }}>
      {clusters.map((cluster) => {
        const key = `${cluster.crash_type}:${cluster.dedup_key}`;
        const isExpanded = !!expanded[key];

        return (
          <div key={key} className="arena-glass" style={cardStyle}>
            <div style={headerStyle} onClick={() => toggleExpand(key)}>
              <div>
                <span style={{ color: "var(--text-primary)", fontWeight: 600 }}>
                  {cluster.crash_type}
                </span>
                <span
                  style={{
                    color: "var(--text-muted)",
                    marginLeft: "8px",
                    fontSize: "0.85rem",
                  }}
                >
                  {cluster.dedup_key}
                </span>
              </div>
              <span style={badgeStyle}>{cluster.count}</span>
            </div>

            {isExpanded && (
              <div style={detailListStyle}>
                <ul style={{ margin: 0, paddingLeft: "18px", listStyleType: "disc" }}>
                  {cluster.members.map((member) => (
                    <li
                      key={member.target_id + member.signature}
                      style={{ color: "var(--text-secondary)", marginBottom: "4px" }}
                    >
                      <span style={{ color: "var(--text-primary)" }}>
                        {member.target_id}
                      </span>{" "}
                      - {member.signature}
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        );
      })}
    </div>
  );
}

export default CrashClustersPanel;