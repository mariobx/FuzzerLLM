import React, { useEffect, useState } from "react";
import EChartBox from "../components/EChartBox";
import { assignFleetLane, fetchBanditSchedule, fetchFleet, type BanditScheduleReport } from "../lib/api";
import type { HostNodeStatus, TargetSpec } from "../types/protocol";

const HOSTS_PER_ROW = 3;
const DEFAULT_WORKERS = 4;
const MAX_WORKERS = 8;
const DEFAULT_BANDIT_TOTAL_CORES = 8;
const MIN_BANDIT_TOTAL_CORES = 1;
const MAX_BANDIT_TOTAL_CORES = 128;

const LANGUAGE_BADGES: Array<{ key: string; label: string }> = [
  { key: "c", label: "C" },
  { key: "cpp", label: "C++" },
  { key: "python", label: "Python" },
  { key: "go", label: "Go" },
  { key: "rust", label: "Rust" },
  { key: "js", label: "JS/TS" },
  { key: "kotlin", label: "Kotlin" },
  { key: "swift", label: "Swift" },
];

function toLanguageKey(value: string): string {
  const normalized = value.trim().toLowerCase();
  if (normalized === "c++" || normalized === "cpp") {
    return "cpp";
  }
  if (normalized === "javascript" || normalized === "js" || normalized === "typescript" || normalized === "ts") {
    return "js";
  }
  return normalized;
}

function resolveLanguageBadge(value: string): { key: string; label: string } | null {
  const key = toLanguageKey(value);
  return LANGUAGE_BADGES.find((badge) => badge.key === key) ?? null;
}

function formatMemory(mb: number): string {
  return `${Math.round(mb)} MiB`;
}

function formatDelta(delta: number): string {
  if (delta > 0) {
    return `+${delta}`;
  }
  if (delta < 0) {
    return `${delta}`;
  }
  return "0";
}

function FleetTopologyViewInner({ targets, isReplay }: FleetTopologyViewProps): React.ReactElement {
  const [hosts, setHosts] = useState<HostNodeStatus[]>([]);
  const [lastUpdated, setLastUpdated] = useState<number>(Date.now());
  const [assignHostId, setAssignHostId] = useState<string>("");
  const [assignTargetId, setAssignTargetId] = useState<string>("");
  const [assignLaneId, setAssignLaneId] = useState<string>("");
  const [assignWorkers, setAssignWorkers] = useState<number>(DEFAULT_WORKERS);
  const [assignStatus, setAssignStatus] = useState<string>("");
  const [copied, setCopied] = useState<boolean>(false);
  const [banditReport, setBanditReport] = useState<BanditScheduleReport | null>(null);
  const [banditLoading, setBanditLoading] = useState<boolean>(false);
  const [banditError, setBanditError] = useState<string>("");
  const [banditTotalCores, setBanditTotalCores] = useState<number>(DEFAULT_BANDIT_TOTAL_CORES);

  const loadFleet = React.useCallback(async () => {
    try {
      const status = await fetchFleet();
      const ordered = [...(status.hosts ?? [])].sort((a, b) =>
        a.host_id.localeCompare(b.host_id)
      );
      setHosts(ordered);
      setLastUpdated(Date.now());
    } catch {
      /* keep previous state on transient failures */
    }
  }, []);

  useEffect(() => {
    void loadFleet();
    const handleFleet = (payload: unknown) => {
      const hosts = Array.isArray(payload)
        ? payload
        : payload && typeof payload === "object" && "hosts" in payload
        ? Array.isArray((payload as { hosts: unknown }).hosts)
          ? ((payload as { hosts: HostNodeStatus[] }).hosts)
          : []
        : [];
      if (hosts.length > 0) {
        const ordered = [...hosts].sort((a, b) => a.host_id.localeCompare(b.host_id));
        setHosts(ordered);
        setLastUpdated(Date.now());
      }
    };
    const onFleet = (event: Event) => {
      handleFleet((event as CustomEvent).detail);
    };
    document.addEventListener("fleet_status", onFleet);
    const timer = setInterval(() => {
      void loadFleet();
    }, 15000);
    return () => {
      document.removeEventListener("fleet_status", onFleet);
      clearInterval(timer);
    };
  }, [loadFleet]);

  useEffect(() => {
    if (assignTargetId.length === 0) {
      setAssignLaneId("");
      return;
    }
    const match = laneOptions.find((option) => option.targetId === assignTargetId);
    if (match !== undefined && match.laneId.length > 0) {
      setAssignLaneId(match.laneId);
    } else {
      setAssignLaneId("");
    }
  }, [assignTargetId]);

  const offlineHosts = hosts.filter((host) => host.online === false);

  const laneOptions = targets
    .map((target) => ({
      targetId: target.target_id,
      laneId: target.lane_id,
    }))
    .filter((option, index, self) =>
      index === self.findIndex((entry) => entry.targetId === option.targetId)
    );

  const selectedTarget = laneOptions.find((option) => option.targetId === assignTargetId);
  const availableLanes =
    selectedTarget !== undefined
      ? [{ targetId: selectedTarget.targetId, laneId: selectedTarget.laneId }]
      : laneOptions;

  const handleAssign = async () => {
    if (isReplay) {
      return;
    }
    if (!assignHostId || !assignTargetId || !assignLaneId) {
      setAssignStatus("Select a host, target, and lane before assigning.");
      return;
    }
    setAssignStatus("Assigning lane…");
    try {
      await assignFleetLane(assignHostId, assignTargetId, assignLaneId, assignWorkers);
      setAssignStatus(`Assigned ${assignWorkers} worker(s) to ${assignHostId}.`);
      void loadFleet();
    } catch {
      setAssignStatus("Assignment failed. Please try again.");
    }
  };

  const handleCopyCommand = async () => {
    const command = "arena-agent --hub ws://<host>:8787/ws/agent --token <YOUR_ARENA_TOKEN> --dangerously-execute-created-code";
    try {
      if (typeof navigator !== "undefined" && navigator.clipboard) {
        await navigator.clipboard.writeText(command);
      }
    } catch {
      /* clipboard unavailable */
    }
    setCopied(true);
    window.setTimeout(() => {
      setCopied(false);
    }, 2000);
  };

  const handleBanditRebalance = async () => {
    setBanditLoading(true);
    setBanditError("");
    try {
      const report = await fetchBanditSchedule(banditTotalCores);
      setBanditReport(report);
    } catch {
      setBanditReport(null);
      setBanditError("Unable to compute UCB1 rebalance schedule. Please try again.");
    } finally {
      setBanditLoading(false);
    }
  };

  const chartData = hosts.map((host) => ({
    hostId: host.host_id,
    execsPerSec: host.execs_per_sec,
    activeWorkers: host.active_workers,
  }));

  const maxExecs = Math.max(1, ...chartData.map((entry) => entry.execsPerSec));

  const series = [
    {
      name: "execs_per_sec",
      type: "bar" as const,
      yAxisIndex: 0,
      barMaxWidth: 24,
      itemStyle: { color: "#dc2626", borderRadius: [3, 3, 0, 0] },
      data: chartData.map((entry) => entry.execsPerSec),
    },
    {
      name: "active_workers",
      type: "bar" as const,
      yAxisIndex: 1,
      barMaxWidth: 24,
      itemStyle: { color: "#06b6d4" },
      data: chartData.map((entry) => entry.activeWorkers),
    },
  ];

  const option: echarts.EChartsOption = {
    tooltip: {
      trigger: "axis" as const,
      axisPointer: { type: "shadow" as const },
    },
    legend: {
      data: ["execs_per_sec", "active_workers"],
      top: 0,
      textStyle: { color: "#e5e7eb" },
    },
    grid: { left: 120, right: 60, top: 48, bottom: 40 },
    xAxis: [
      {
        type: "category" as const,
        data: chartData.map((entry) => entry.hostId),
        axisLine: { show: true, lineStyle: { color: "#4b5563" } },
        axisLabel: { color: "#e5e7eb" },
      },
    ],
    yAxis: [
      {
        type: "value" as const,
        min: 0,
        max: Math.ceil(maxExecs) + 1,
        name: "execs/sec",
        nameLocation: "end",
        axisLine: { show: true, lineStyle: { color: "#dc2626" } },
        axisLabel: { color: "#e5e7eb" },
        splitLine: { lineStyle: { color: "#1f2937" } },
      },
      {
        type: "value" as const,
        min: 0,
        max: MAX_WORKERS,
        name: "workers",
        nameLocation: "end",
        axisLine: { show: true, lineStyle: { color: "#06b6d4" } },
        axisLabel: { color: "#e5e7eb" },
        splitLine: { show: false },
      },
    ],
    series: series,
  };

  return (
    <div className="space-y-6">
      {offlineHosts.length > 0 && (
        <div
          role="alert"
          className="border border-red-600 bg-red-950/60 px-4 py-3 text-red-100"
        >
          <p className="font-semibold">
            ⚠ Fleet failover alert — {offlineHosts.length} host(s) offline
          </p>
          <p className="mt-1 text-sm text-red-200">
            Offline hosts:{" "}
            <span className="font-mono text-red-50">
              {offlineHosts.map((host) => host.host_id).join(", ")}
            </span>
            . In-flight work has been automatically requeued to online nodes.
          </p>
        </div>
      )}

      <section className="rounded-lg border border-gray-700 bg-gray-900/60 p-4">
        <div className="mb-3 flex items-center justify-between">
          <h2 className="text-lg font-semibold text-gray-100">
            Distributed Fleet Nodes
          </h2>
          <span className="text-xs text-gray-400">
            Updated {new Date(lastUpdated).toLocaleTimeString()}
          </span>
        </div>
        <div
          className="grid gap-4"
          style={{
            gridTemplateColumns: `repeat(${Math.min(HOSTS_PER_ROW, Math.max(1, hosts.length))}, minmax(0, 1fr))`,
          }}
        >
          {hosts.length === 0 ? (
            <p className="col-span-full text-gray-400">
              No fleet nodes registered. Deploy an <span className="font-mono">arena-agent</span>{" "}
              to join this hub.
            </p>
          ) : (
            hosts.map((host) => {
              const capabilities = host.capabilities ?? {
                num_cpus: 0,
                total_ram_mb: 0,
                avail_ram_mb: 0,
                has_bwrap: false,
                languages: [],
                has_aflpp: false,
                has_llvm_cov: false,
              };
              const installedLanguages = Array.isArray(capabilities.languages)
                ? capabilities.languages
                : [];
              return (
                <div
                  key={host.host_id}
                  className={`rounded-lg border p-4 ${
                    host.online
                      ? "border-emerald-700 bg-emerald-950/30"
                      : "border-red-800 bg-red-950/40"
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-2">
                      <span
                        className={`inline-block h-3 w-3 rounded-full ${
                          host.online ? "bg-emerald-500" : "bg-red-500"
                        }`}
                        aria-hidden="true"
                      />
                      <span className="font-mono text-sm text-gray-100">
                        {host.host_id}
                      </span>
                    </div>
                    <span
                      className={`text-xs font-semibold uppercase ${
                        host.online ? "text-emerald-300" : "text-red-300"
                      }`}
                    >
                      {host.online ? "ONLINE" : "OFFLINE"}
                    </span>
                  </div>

                  <div className="mt-3 grid grid-cols-2 gap-2 text-sm">
                    <div>
                      <span className="text-gray-400">Workers</span>
                      <p className="font-mono text-gray-100">
                        {host.active_workers} / {host.max_workers}
                      </p>
                    </div>
                    <div>
                      <span className="text-gray-400">Execs/sec</span>
                      <p className="font-mono text-gray-100">
                        {host.execs_per_sec.toFixed(0)}
                      </p>
                    </div>
                    <div>
                      <span className="text-gray-400">CPU</span>
                      <p className="font-mono text-gray-100">
                        {host.cpu_pct.toFixed(1)}%
                      </p>
                    </div>
                    <div>
                      <span className="text-gray-400">RAM</span>
                      <p className="font-mono text-gray-100">
                        {formatMemory(host.ram_used_mb)} /{" "}
                        {formatMemory(host.ram_total_mb)}
                      </p>
                    </div>
                  </div>

                  <div className="mt-3 flex flex-wrap gap-2">
                    <span
                      className={`rounded px-2 py-0.5 text-xs font-medium ${
                        capabilities.has_bwrap
                          ? "bg-gray-700 text-gray-100"
                          : "bg-gray-800 text-gray-500"
                      }`}
                    >
                      bwrap {capabilities.has_bwrap ? "✓" : "✗"}
                    </span>
                    <span
                      className={`rounded px-2 py-0.5 text-xs font-medium ${
                        capabilities.has_aflpp
                          ? "bg-gray-700 text-gray-100"
                          : "bg-gray-800 text-gray-500"
                      }`}
                    >
                      AFL++ {capabilities.has_aflpp ? "✓" : "✗"}
                    </span>
                  </div>

                  <div className="mt-2 flex flex-wrap gap-1">
                    {installedLanguages.length > 0 ? (
                      installedLanguages.map((language, index) => {
                        const badge = resolveLanguageBadge(language);
                        if (badge === null) {
                          return null;
                        }
                        return (
                          <span
                            key={`${badge.key}-${index}`}
                            className="rounded bg-cyan-900/50 px-2 py-0.5 text-xs font-mono text-cyan-200"
                          >
                            {badge.label}
                          </span>
                        );
                      })
                    ) : (
                      <span className="text-xs text-gray-500">
                        No languages registered
                      </span>
                    )}
                  </div>
                </div>
              );
            })
          )}
        </div>
      </section>

      <section className="rounded-lg border border-gray-700 bg-gray-900/60 p-4">
        <h2 className="mb-3 text-lg font-semibold text-gray-100">
          Fleet Throughput Breakdown
        </h2>
        <EChartBox option={option} height={320} />
      </section>

      <section className="rounded-lg border border-gray-700 bg-gray-900/60 p-4">
        <h2 className="mb-3 text-lg font-semibold text-gray-100">
          Interactive Lane Assignment
        </h2>
        <div className="grid gap-4 md:grid-cols-4">
          <label className="flex flex-col gap-1 text-sm">
            <span className="text-gray-400">Host</span>
            <select
              value={assignHostId}
              disabled={isReplay}
              onChange={(event) => setAssignHostId(event.target.value)}
              className="rounded border border-gray-600 bg-gray-800 px-2 py-1.5 text-gray-100 disabled:opacity-50"
            >
              <option value="">Select host…</option>
              {hosts.map((host) => (
                <option key={host.host_id} value={host.host_id}>
                  {host.host_id} — {host.online ? "online" : "offline"}
                </option>
              ))}
            </select>
          </label>

          <label className="flex flex-col gap-1 text-sm">
            <span className="text-gray-400">Target</span>
            <select
              value={assignTargetId}
              disabled={isReplay}
              onChange={(event) => setAssignTargetId(event.target.value)}
              className="rounded border border-gray-600 bg-gray-800 px-2 py-1.5 text-gray-100 disabled:opacity-50"
            >
              <option value="">Select target…</option>
              {laneOptions.map((option) => (
                <option key={`${option.targetId}-${option.laneId}`} value={option.targetId}>
                  {option.targetId}
                </option>
              ))}
            </select>
          </label>

          <label className="flex flex-col gap-1 text-sm">
            <span className="text-gray-400">Lane</span>
            <select
              value={assignLaneId}
              disabled={isReplay}
              onChange={(event) => setAssignLaneId(event.target.value)}
              className="rounded border border-gray-600 bg-gray-800 px-2 py-1.5 text-gray-100 disabled:opacity-50"
            >
              <option value="">Select lane…</option>
              {availableLanes.map((option) => (
                <option key={`${option.targetId}-${option.laneId}`} value={option.laneId}>
                  {option.laneId}
                </option>
              ))}
            </select>
          </label>

          <label className="flex flex-col gap-1 text-sm">
            <span className="text-gray-400">Workers</span>
            <input
              type="number"
              min={1}
              max={MAX_WORKERS}
              value={assignWorkers}
              disabled={isReplay}
              onChange={(event) => {
                const parsed = Number.parseInt(event.target.value, 10);
                if (Number.isFinite(parsed)) {
                  setAssignWorkers(Math.min(MAX_WORKERS, Math.max(1, parsed)));
                }
              }}
              className="rounded border border-gray-600 bg-gray-800 px-2 py-1.5 text-gray-100 disabled:opacity-50"
            />
          </label>
        </div>

        <div className="mt-4 flex items-center gap-4">
          <button
            type="button"
            onClick={handleAssign}
            disabled={isReplay}
            className="rounded bg-red-600 px-4 py-2 font-medium text-white hover:bg-red-500 disabled:opacity-50"
          >
            {isReplay ? "Replay Mode — Disabled" : "Assign Lane"}
          </button>
          {assignStatus.length > 0 && (
            <span className="text-sm text-gray-300">{assignStatus}</span>
          )}
        </div>
      </section>

      <section className="rounded-lg border border-gray-700 bg-gray-900/60 p-4">
        <h2 className="mb-3 text-lg font-semibold text-gray-100">
          UCB1 Bandit Core Power Scheduler
        </h2>
        <div className="grid gap-4 md:grid-cols-2">
          <label className="flex flex-col gap-1 text-sm">
            <span className="text-gray-400">Total Cores</span>
            <input
              type="number"
              min={MIN_BANDIT_TOTAL_CORES}
              max={MAX_BANDIT_TOTAL_CORES}
              value={banditTotalCores}
              onChange={(event) => {
                const parsed = Number.parseInt(event.target.value, 10);
                if (Number.isFinite(parsed)) {
                  setBanditTotalCores(
                    Math.min(MAX_BANDIT_TOTAL_CORES, Math.max(MIN_BANDIT_TOTAL_CORES, parsed))
                  );
                }
              }}
              className="rounded border border-gray-600 bg-gray-800 px-2 py-1.5 text-gray-100"
            />
          </label>
          <div className="flex items-end">
            <button
              type="button"
              onClick={handleBanditRebalance}
              disabled={banditLoading}
              className="rounded bg-red-600 px-4 py-2 font-medium text-white hover:bg-red-500 disabled:opacity-50"
            >
              {banditLoading ? "Computing…" : "Compute UCB1 Rebalance"}
            </button>
          </div>
        </div>

        {banditError.length > 0 && (
          <div role="alert" className="mt-4 border border-red-600 bg-red-950/60 px-4 py-3 text-red-100">
            <p className="font-semibold">Rebalance unavailable</p>
            <p className="mt-1 text-sm text-red-200">{banditError}</p>
          </div>
        )}

        {banditReport !== null && (
          <div className="mt-4 space-y-4">
            <div className="flex flex-wrap items-center gap-4 rounded border border-gray-700 bg-gray-950 px-4 py-3 text-sm text-gray-200">
              <span>
                Total cores: <span className="font-mono">{banditReport.total_cores}</span>
              </span>
              <span>
                Total rounds: <span className="font-mono">{banditReport.total_rounds}</span>
              </span>
              <span
                className={`font-semibold ${
                  banditReport.rebalanced ? "text-amber-300" : "text-emerald-300"
                }`}
              >
                {banditReport.rebalanced ? "Rebalance Recommended" : "Balanced"}
              </span>
            </div>

            <div className="overflow-x-auto rounded border border-gray-700">
              <table className="min-w-full divide-y divide-gray-700 text-sm">
                <thead className="bg-gray-950">
                  <tr>
                    <th className="px-3 py-2 text-left text-xs font-semibold uppercase tracking-wide text-gray-400">
                      Target
                    </th>
                    <th className="px-3 py-2 text-left text-xs font-semibold uppercase tracking-wide text-gray-400">
                      Current
                    </th>
                    <th className="px-3 py-2 text-left text-xs font-semibold uppercase tracking-wide text-gray-400">
                      Recommended
                    </th>
                    <th className="px-3 py-2 text-left text-xs font-semibold uppercase tracking-wide text-gray-400">
                      Delta
                    </th>
                    <th className="px-3 py-2 text-left text-xs font-semibold uppercase tracking-wide text-gray-400">
                      UCB1
                    </th>
                    <th className="px-3 py-2 text-left text-xs font-semibold uppercase tracking-wide text-gray-400">
                      Energy Share
                    </th>
                    <th className="px-3 py-2 text-left text-xs font-semibold uppercase tracking-wide text-gray-400">
                      Rationale
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-gray-800 bg-gray-900/40 font-mono">
                  {banditReport.decisions.map((decision) => {
                    const delta = decision.recommended_cores - decision.previous_cores;
                    return (
                      <tr key={decision.target_id} className="text-gray-200">
                        <td className="px-3 py-2">{decision.target_id}</td>
                        <td className="px-3 py-2">{decision.previous_cores}</td>
                        <td className="px-3 py-2">{decision.recommended_cores}</td>
                        <td
                          className={`px-3 py-2 ${
                            delta > 0
                              ? "text-emerald-400"
                              : delta < 0
                              ? "text-red-400"
                              : "text-gray-500"
                          }`}
                        >
                          {formatDelta(delta)}
                        </td>
                        <td className="px-3 py-2">{decision.ucb1_score.toFixed(3)}</td>
                        <td className="px-3 py-2">
                          {(decision.energy_share * 100).toFixed(1)}%
                        </td>
                        <td className="px-3 py-2 font-sans text-gray-300">{decision.rationale}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </section>

      <section className="rounded-lg border border-gray-700 bg-gray-900/60 p-4">
        <h2 className="mb-3 text-lg font-semibold text-gray-100">
          Agent Join Command
        </h2>
        <div className="flex items-center justify-between rounded border border-gray-700 bg-gray-950 px-3 py-2 font-mono text-sm text-gray-200">
          <span className="truncate">
            arena-agent --hub ws://&lt;host&gt;:8787/ws/agent --token &lt;YOUR_ARENA_TOKEN&gt; --dangerously-execute-created-code
          </span>
          <button
            type="button"
            onClick={handleCopyCommand}
            className="ml-3 shrink-0 rounded border border-gray-600 px-3 py-1 text-xs font-medium text-gray-100 hover:bg-gray-800"
          >
            {copied ? "Copied!" : "Copy"}
          </button>
        </div>
        <p className="mt-2 text-xs text-gray-500">
          The token placeholder is intentionally redacted. Never paste real{" "}
          <span className="font-mono">arena_auth_token</span> values into the UI or
          command history.
        </p>
      </section>
    </div>
  );
}

export interface FleetTopologyViewProps {
  targets: TargetSpec[];
  isReplay: boolean;
}

const FleetTopologyView: React.FC<FleetTopologyViewProps> = (props) => {
  return <FleetTopologyViewInner {...props} />;
};

export default FleetTopologyView;
