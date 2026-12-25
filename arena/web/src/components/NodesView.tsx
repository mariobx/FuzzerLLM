import { useCallback, useEffect, useMemo, useState } from "react";
import type { ColumnDef } from "@tanstack/react-table";
import { Select } from "@radix-ui/themes";
import {
  AlertTriangle,
  Cpu,
  Network,
  RefreshCw,
  Server,
  Terminal,
} from "lucide-react";
import type { EChartsOption } from "echarts";

import {
  ContextStrip,
  CopyChip,
  EmptyState,
  GlassCard,
  StatusBadge,
  StatusDot,
  TooltipHint,
} from "./primitives";
import { DataTable } from "./DataTable";
import {
  TokenEChart,
  escapeTooltipHtml,
  readCssToken,
} from "./charts/TokenEChart";
import {
  assignFleetLane as apiAssignFleetLane,
  fetchBanditSchedule as apiFetchBanditSchedule,
  fetchFleet as apiFetchFleet,
} from "../lib/api";

export interface TargetSpec {
  id: string;
  name?: string;
  language?: string;
  [key: string]: unknown;
}

export interface NodesViewProps {
  targets: TargetSpec[];
  isReplay: boolean;
}

interface FleetHost {
  host_id: string;
  online: boolean;
  workers: number;
  execs_per_sec: number;
  cpu_pct: number;
  ram_mib: number;
  sandbox_bwrap: boolean;
  engine_afl: boolean;
  engine_llvm_cov: boolean;
  languages: string[];
}

interface RawFleetHost {
  host_id: string;
  online?: boolean;
  status?: string;
  workers?: number;
  active_workers?: number;
  execs_per_sec?: number;
  cpu_pct?: number;
  ram_mib?: number;
  ram_used_mb?: number;
  sandbox_bwrap?: boolean;
  bwrap_available?: boolean;
  engine_afl?: boolean;
  engine_llvm_cov?: boolean;
  languages?: unknown;
}

interface FleetResponse {
  hosts?: RawFleetHost[];
}

interface BanditDecision {
  target_id: string;
  current_cores: number;
  recommended_cores: number;
  delta: number;
  ucb1: number;
  energy_share: number;
  rationale: string;
}

interface BanditScheduleResponse {
  decisions?: BanditDecision[];
  total_cores?: number;
  policy?: string;
}

interface AssignLanePayload {
  host_id: string;
  target_id: string;
  lane_id: string;
  workers: number;
}

const FLEET_POLL_MS = 15000;
const AGENT_HUB_URL = "ws://localhost:8787/ws/agent";
const AGENT_TOKEN_PLACEHOLDER = "<YOUR_ARENA_TOKEN>";
const AGENT_JOIN_COMMAND = `arena-agent --hub ${AGENT_HUB_URL} --token ${AGENT_TOKEN_PLACEHOLDER} --dangerously-execute-created-code`;

const LANGUAGE_BADGES = [
  "C",
  "C++",
  "Python",
  "Go",
  "Rust",
  "JS/TS",
  "Kotlin",
  "Swift",
] as const;

const LANE_OPTIONS = ["lane-0", "lane-1", "lane-2", "lane-3"] as const;

function normalizeHost(raw: RawFleetHost): FleetHost {
  const workersValue = raw.active_workers ?? raw.workers;
  const ramValue = raw.ram_used_mb ?? raw.ram_mib;
  const languages = Array.isArray(raw.languages)
    ? raw.languages.filter((item): item is string => typeof item === "string")
    : [];
  return {
    host_id: raw.host_id,
    online: raw.online ?? raw.status === "online",
    workers: typeof workersValue === "number" ? workersValue : 0,
    execs_per_sec:
      typeof raw.execs_per_sec === "number" ? raw.execs_per_sec : 0,
    cpu_pct: typeof raw.cpu_pct === "number" ? raw.cpu_pct : 0,
    ram_mib: typeof ramValue === "number" ? ramValue : 0,
    sandbox_bwrap: raw.bwrap_available ?? raw.sandbox_bwrap ?? false,
    engine_afl: raw.engine_afl ?? false,
    engine_llvm_cov: raw.engine_llvm_cov ?? false,
    languages,
  };
}

async function fetchFleet(): Promise<FleetHost[]> {
  try {
    const result = await apiFetchFleet();
    const payload = result as unknown as FleetResponse;
    const hosts = Array.isArray(payload.hosts) ? payload.hosts : [];
    return hosts
      .filter(
        (host): host is RawFleetHost =>
          typeof host?.host_id === "string",
      )
      .map((host) => normalizeHost(host));
  } catch {
    return [];
  }
}

async function assignFleetLane(payload: AssignLanePayload): Promise<boolean> {
  try {
    await apiAssignFleetLane(
      payload.host_id,
      payload.target_id,
      payload.lane_id,
      payload.workers,
    );
    return true;
  } catch {
    return false;
  }
}

async function fetchBanditSchedule(
  totalCores: number,
): Promise<BanditScheduleResponse> {
  try {
    const res = (await apiFetchBanditSchedule(
      totalCores,
    )) as unknown as BanditScheduleResponse;
    return { decisions: res.decisions, total_cores: res.total_cores };
  } catch {
    return {};
  }
}

function formatNumber(value: number, digits = 0): string {
  if (!Number.isFinite(value)) {
    return "0";
  }
  return value.toLocaleString(undefined, {
    minimumFractionDigits: digits,
    maximumFractionDigits: digits,
  });
}

function formatPercent(value: number): string {
  if (!Number.isFinite(value)) {
    return "0%";
  }
  return `${value.toFixed(1)}%`;
}

function clampInt(value: number, min: number, max: number): number {
  if (!Number.isFinite(value)) {
    return min;
  }
  return Math.min(max, Math.max(min, Math.round(value)));
}

export function NodesView({ targets, isReplay }: NodesViewProps) {
  const [hosts, setHosts] = useState<FleetHost[]>([]);
  const [loading, setLoading] = useState<boolean>(true);

  const [assignHostId, setAssignHostId] = useState<string>("");
  const [assignTargetId, setAssignTargetId] = useState<string>("");
  const [assignLane, setAssignLane] = useState<string>(LANE_OPTIONS[0]);
  const [assignWorkers, setAssignWorkers] = useState<number>(1);
  const [assignBusy, setAssignBusy] = useState<boolean>(false);
  const [assignMessage, setAssignMessage] = useState<string>("");

  const [totalCores, setTotalCores] = useState<number>(16);
  const [banditBusy, setBanditBusy] = useState<boolean>(false);
  const [banditDecisions, setBanditDecisions] = useState<BanditDecision[]>([]);
  const [banditSummary, setBanditSummary] = useState<BanditScheduleResponse>({});

  const loadFleet = useCallback(async () => {
    const nextHosts = await fetchFleet();
    setHosts(nextHosts);
    setLoading(false);
  }, []);

  useEffect(() => {
    void loadFleet();

    const intervalId = window.setInterval(() => {
      void loadFleet();
    }, FLEET_POLL_MS);

    const handleFleetStatus = () => {
      void loadFleet();
    };

    document.addEventListener("fleet_status", handleFleetStatus);

    return () => {
      window.clearInterval(intervalId);
      document.removeEventListener("fleet_status", handleFleetStatus);
    };
  }, [loadFleet]);

  useEffect(() => {
    if (assignHostId.length === 0 && hosts.length > 0) {
      setAssignHostId(hosts[0].host_id);
    }
  }, [hosts, assignHostId]);

  useEffect(() => {
    if (assignTargetId.length === 0 && targets.length > 0) {
      setAssignTargetId(targets[0].id);
    }
  }, [targets, assignTargetId]);

  const offlineHosts = useMemo(
    () => hosts.filter((host) => !host.online),
    [hosts],
  );

  const connectedHosts = useMemo(
    () => hosts.filter((host) => host.online),
    [hosts],
  );

  const handleAssignLane = useCallback(async () => {
    if (isReplay || assignBusy) {
      return;
    }
    if (assignHostId.length === 0 || assignTargetId.length === 0) {
      setAssignMessage("Select a host and a target before assigning a lane.");
      return;
    }

    setAssignBusy(true);
    setAssignMessage("");

    const ok = await assignFleetLane({
      host_id: assignHostId,
      target_id: assignTargetId,
      lane_id: assignLane,
      workers: clampInt(assignWorkers, 1, 16),
    });

    setAssignBusy(false);
    setAssignMessage(
      ok
        ? `Assigned ${assignLane} on ${assignHostId} to ${assignTargetId}.`
        : "Lane assignment failed. Check the hub connection and try again.",
    );
  }, [
    isReplay,
    assignBusy,
    assignHostId,
    assignTargetId,
    assignLane,
    assignWorkers,
  ]);

  const handleComputeRebalance = useCallback(async () => {
    if (banditBusy) {
      return;
    }

    setBanditBusy(true);
    const schedule = await fetchBanditSchedule(clampInt(totalCores, 1, 128));
    setBanditDecisions(Array.isArray(schedule.decisions) ? schedule.decisions : []);
    setBanditSummary(schedule);
    setBanditBusy(false);
  }, [banditBusy, totalCores]);

  const throughputOption = useMemo<EChartsOption>(() => {
    const accentPrimary = readCssToken("--accent-primary", "currentColor");
    const dataExecs = readCssToken("--data-execs", "currentColor");
    const textPrimary = readCssToken("--text-primary", "currentColor");
    const textMuted = readCssToken("--text-muted", "currentColor");
    const borderSubtle = readCssToken("--border-subtle", "currentColor");

    const categories = connectedHosts.map((host) => host.host_id);
    const execsSeries = connectedHosts.map((host) => host.execs_per_sec);
    const workersSeries = connectedHosts.map((host) => host.workers);

    return {
      backgroundColor: "transparent",
      grid: { left: 48, right: 24, top: 32, bottom: 40, containLabel: true },
      tooltip: {
        trigger: "axis",
        axisPointer: { type: "shadow" },
        backgroundColor: readCssToken("--bg-elevated", "currentColor"),
        borderColor: borderSubtle,
        textStyle: { color: textPrimary, fontSize: 12 },
        formatter: (params: unknown) => {
          const list = Array.isArray(params) ? params : [params];
          const first = list[0] as { axisValue?: string } | undefined;
          const header = escapeTooltipHtml(String(first?.axisValue ?? ""));
          const rows = list
            .map((item) => {
              const entry = item as {
                seriesName?: string;
                value?: number | string;
                color?: string;
              };
              const name = escapeTooltipHtml(String(entry.seriesName ?? ""));
              const value = escapeTooltipHtml(String(entry.value ?? ""));
              const color = escapeTooltipHtml(String(entry.color ?? textPrimary));
              return `<div style="display:flex;align-items:center;gap:6px;margin-top:4px;"><span style="display:inline-block;width:8px;height:8px;border-radius:2px;background:${color};"></span><span>${name}</span><span style="margin-left:auto;font-family:monospace;">${value}</span></div>`;
            })
            .join("");
          return `<div style="font-family:monospace;font-size:12px;"><div style="font-weight:600;">${header}</div>${rows}</div>`;
        },
      },
      legend: {
        top: 0,
        right: 0,
        textStyle: { color: textMuted, fontSize: 11 },
        itemWidth: 10,
        itemHeight: 10,
      },
      xAxis: {
        type: "category",
        data: categories,
        axisLine: { lineStyle: { color: borderSubtle } },
        axisTick: { show: false },
        axisLabel: { color: textMuted, fontSize: 11, fontFamily: "monospace" },
      },
      yAxis: [
        {
          type: "value",
          name: "Execs/s",
          nameTextStyle: { color: textMuted, fontSize: 11 },
          axisLine: { show: false },
          axisTick: { show: false },
          splitLine: { lineStyle: { color: borderSubtle, opacity: 0.4 } },
          axisLabel: { color: textMuted, fontSize: 11, fontFamily: "monospace" },
        },
        {
          type: "value",
          name: "Workers",
          nameTextStyle: { color: textMuted, fontSize: 11 },
          axisLine: { show: false },
          axisTick: { show: false },
          splitLine: { show: false },
          axisLabel: { color: textMuted, fontSize: 11, fontFamily: "monospace" },
        },
      ],
      series: [
        {
          name: "Execs/s",
          type: "bar",
          barMaxWidth: 22,
          itemStyle: { color: accentPrimary, borderRadius: [3, 3, 0, 0] },
          data: execsSeries,
        },
        {
          name: "Active workers",
          type: "bar",
          yAxisIndex: 1,
          barMaxWidth: 22,
          itemStyle: { color: dataExecs, borderRadius: [3, 3, 0, 0] },
          data: workersSeries,
        },
      ],
    };
  }, [connectedHosts]);

  const banditColumns = useMemo<ColumnDef<BanditDecision, unknown>[]>(
    () => [
      {
        accessorKey: "target_id",
        header: "Target",
        cell: (info) => (
          <span className="font-mono text-[11px] text-[var(--text-primary)]">
            {String(info.getValue())}
          </span>
        ),
      },
      {
        accessorKey: "current_cores",
        header: "Current",
        cell: (info) => (
          <span className="font-mono-num tabular-nums">
            {formatNumber(Number(info.getValue()))}
          </span>
        ),
      },
      {
        accessorKey: "recommended_cores",
        header: "Recommended",
        cell: (info) => (
          <span className="font-mono-num tabular-nums">
            {formatNumber(Number(info.getValue()))}
          </span>
        ),
      },
      {
        accessorKey: "delta",
        header: "Delta",
        cell: (info) => {
          const delta = Number(info.getValue());
          const tone =
            delta > 0
              ? "text-[var(--status-ok)]"
              : delta < 0
                ? "text-[var(--status-err)]"
                : "text-[var(--text-muted)]";
          const prefix = delta > 0 ? "+" : "";
          return (
            <span className={`font-mono-num tabular-nums ${tone}`}>
              {prefix}
              {formatNumber(delta)}
            </span>
          );
        },
      },
      {
        accessorKey: "ucb1",
        header: "UCB1",
        cell: (info) => (
          <span className="font-mono-num tabular-nums">
            {Number(info.getValue()).toFixed(3)}
          </span>
        ),
      },
      {
        accessorKey: "energy_share",
        header: "Energy Share",
        cell: (info) => (
          <span className="font-mono-num tabular-nums">
            {formatPercent(Number(info.getValue()))}
          </span>
        ),
      },
      {
        accessorKey: "rationale",
        header: "Rationale",
        cell: (info) => (
          <span className="text-[11px] text-[var(--text-secondary)]">
            {String(info.getValue())}
          </span>
        ),
      },
    ],
    [],
  );

  const totalWorkers = useMemo(
    () => connectedHosts.reduce((sum, host) => sum + host.workers, 0),
    [connectedHosts],
  );

  const totalExecs = useMemo(
    () => connectedHosts.reduce((sum, host) => sum + host.execs_per_sec, 0),
    [connectedHosts],
  );

  return (
    <div className="flex h-full min-h-0 flex-col">
      <ContextStrip tabId="nodes" />

      <div className="flex-1 overflow-auto p-4">
        <div className="mx-auto flex max-w-7xl flex-col gap-4">
          {offlineHosts.length > 0 ? (
            <div
              role="alert"
              className="flex items-start gap-3 rounded-lg border border-[var(--status-err)] bg-[var(--bg-surface)] p-3"
            >
              <AlertTriangle
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
                className="mt-0.5 shrink-0 text-[var(--status-err)]"
              />
              <div className="min-w-0">
                <p className="text-[12px] font-semibold leading-5 text-[var(--text-primary)]">
                  Offline failover active
                </p>
                <p className="mt-0.5 text-[11px] leading-4 text-[var(--text-secondary)]">
                  These hosts stopped reporting and their lanes were moved to
                  healthy nodes:
                </p>
                <div className="mt-1.5 flex flex-wrap gap-1.5">
                  {offlineHosts.map((host) => (
                    <span
                      key={host.host_id}
                      className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-1.5 py-0.5 font-mono text-[11px] leading-4 text-[var(--text-primary)]"
                    >
                      {host.host_id}
                    </span>
                  ))}
                </div>
              </div>
            </div>
          ) : null}

          <GlassCard
            title="Host Nodes"
            subtitle="Connected worker hosts, live throughput, and installed capabilities."
            action={
              <button
                type="button"
                onClick={() => {
                  void loadFleet();
                }}
                className="inline-flex h-7 items-center gap-1.5 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2 text-[11px] text-[var(--text-secondary)] transition-colors hover:border-[var(--text-muted)] hover:text-[var(--text-primary)] focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]"
              >
                <RefreshCw size={12} strokeWidth={1.8} aria-hidden="true" />
                Refresh
              </button>
            }
          >
            {loading ? (
              <p className="text-[12px] text-[var(--text-muted)]">
                Loading fleet hosts.
              </p>
            ) : connectedHosts.length === 0 ? (
              <EmptyState
                icon={<Server aria-hidden="true" />}
                title="No remote agents attached"
                description="Start an arena-agent on a worker host and point it at the hub to see it here."
              />
            ) : (
              <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
                {connectedHosts.map((host) => (
                  <div
                    key={host.host_id}
                    className="arena-surface rounded-lg border border-[var(--border-subtle)] p-3"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex min-w-0 items-center gap-2">
                        <StatusDot tone="ok" pulse />
                        <span className="truncate font-mono text-[12px] font-semibold text-[var(--text-primary)]">
                          {host.host_id}
                        </span>
                      </div>
                      <StatusBadge tone="ok">Online</StatusBadge>
                    </div>

                    <div className="mt-3 grid grid-cols-2 gap-2">
                      <div className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-2">
                        <div className="text-[10px] uppercase tracking-wide text-[var(--text-muted)]">
                          Workers
                        </div>
                        <div className="font-mono-num mt-0.5 text-[15px] font-semibold tabular-nums text-[var(--text-primary)]">
                          {formatNumber(host.workers)}
                        </div>
                      </div>
                      <div className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-2">
                        <div className="text-[10px] uppercase tracking-wide text-[var(--text-muted)]">
                          Execs/s
                        </div>
                        <div className="font-mono-num mt-0.5 text-[15px] font-semibold tabular-nums text-[var(--text-primary)]">
                          {formatNumber(host.execs_per_sec)}
                        </div>
                      </div>
                      <div className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-2">
                        <div className="text-[10px] uppercase tracking-wide text-[var(--text-muted)]">
                          CPU %
                        </div>
                        <div className="font-mono-num mt-0.5 text-[15px] font-semibold tabular-nums text-[var(--text-primary)]">
                          {formatPercent(host.cpu_pct)}
                        </div>
                      </div>
                      <div className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-2">
                        <div className="text-[10px] uppercase tracking-wide text-[var(--text-muted)]">
                          RAM MiB
                        </div>
                        <div className="font-mono-num mt-0.5 text-[15px] font-semibold tabular-nums text-[var(--text-primary)]">
                          {formatNumber(host.ram_mib)}
                        </div>
                      </div>
                    </div>

                    <div className="mt-3 flex flex-wrap gap-1.5">
                      <StatusBadge tone={host.sandbox_bwrap ? "ok" : "idle"}>
                        bwrap
                      </StatusBadge>
                      <StatusBadge tone={host.engine_afl ? "ok" : "idle"}>
                        AFL++
                      </StatusBadge>
                      <StatusBadge tone={host.engine_llvm_cov ? "ok" : "idle"}>
                        llvm-cov
                      </StatusBadge>
                    </div>

                    <div className="mt-2 flex flex-wrap gap-1.5">
                      {LANGUAGE_BADGES.map((language) => {
                        const installed = host.languages.includes(language);
                        return (
                          <span
                            key={language}
                            className={
                              installed
                                ? "rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-1.5 py-0.5 font-mono text-[10px] leading-4 text-[var(--text-primary)]"
                                : "rounded-md border border-[var(--border-subtle)] px-1.5 py-0.5 font-mono text-[10px] leading-4 text-[var(--text-muted)] opacity-50"
                            }
                          >
                            {language}
                          </span>
                        );
                      })}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </GlassCard>

          <GlassCard
            title="Throughput"
            subtitle="Execs per sec and active workers across connected hosts."
          >
            {connectedHosts.length === 0 ? (
              <EmptyState
                icon={<Network aria-hidden="true" />}
                title="No throughput data"
                description="Attach at least one worker host to compare execs per sec and active workers."
              />
            ) : (
              <TokenEChart option={throughputOption} height={260} />
            )}
          </GlassCard>

          <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
            <GlassCard
              title="Lane Assignment"
              subtitle="Pin a target to a host lane with a fixed worker count."
            >
              <div className="flex flex-col gap-3">
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <label className="flex flex-col gap-1">
                    <span className="text-[11px] font-medium text-[var(--text-muted)]">
                      Host
                    </span>
                    <Select.Root
                      value={assignHostId}
                      onValueChange={setAssignHostId}
                      disabled={isReplay || connectedHosts.length === 0}
                    >
                      <Select.Trigger
                        placeholder="Select host"
                        className="w-full"
                      />
                      <Select.Content>
                        {connectedHosts.map((host) => (
                          <Select.Item key={host.host_id} value={host.host_id}>
                            {host.host_id}
                          </Select.Item>
                        ))}
                      </Select.Content>
                    </Select.Root>
                  </label>

                  <label className="flex flex-col gap-1">
                    <span className="text-[11px] font-medium text-[var(--text-muted)]">
                      Target
                    </span>
                    <Select.Root
                      value={assignTargetId}
                      onValueChange={setAssignTargetId}
                      disabled={isReplay || targets.length === 0}
                    >
                      <Select.Trigger
                        placeholder="Select target"
                        className="w-full"
                      />
                      <Select.Content>
                        {targets.map((target) => (
                          <Select.Item key={target.id} value={target.id}>
                            {target.name ?? target.id}
                          </Select.Item>
                        ))}
                      </Select.Content>
                    </Select.Root>
                  </label>

                  <label className="flex flex-col gap-1">
                    <span className="text-[11px] font-medium text-[var(--text-muted)]">
                      Lane
                    </span>
                    <Select.Root
                      value={assignLane}
                      onValueChange={setAssignLane}
                      disabled={isReplay}
                    >
                      <Select.Trigger
                        placeholder="Select lane"
                        className="w-full"
                      />
                      <Select.Content>
                        {LANE_OPTIONS.map((lane) => (
                          <Select.Item key={lane} value={lane}>
                            {lane}
                          </Select.Item>
                        ))}
                      </Select.Content>
                    </Select.Root>
                  </label>

                  <label className="flex flex-col gap-1">
                    <span className="text-[11px] font-medium text-[var(--text-muted)]">
                      Workers
                    </span>
                    <input
                      type="number"
                      min={1}
                      max={16}
                      value={assignWorkers}
                      disabled={isReplay}
                      onChange={(event) => {
                        setAssignWorkers(
                          clampInt(Number(event.target.value), 1, 16),
                        );
                      }}
                      className="h-8 w-full rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2 font-mono-num text-[12px] tabular-nums text-[var(--text-primary)] focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]"
                    />
                  </label>
                </div>

                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => {
                      void handleAssignLane();
                    }}
                    disabled={isReplay || assignBusy}
                    className="inline-flex h-8 items-center gap-1.5 rounded-md bg-[var(--accent-primary)] px-3 text-[12px] font-medium text-[var(--text-primary)] transition-opacity hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-50 focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]"
                  >
                    Assign Lane
                  </button>
                  {isReplay ? (
                    <span className="text-[11px] text-[var(--text-muted)]">
                      Lane assignment is disabled in replay mode.
                    </span>
                  ) : null}
                </div>

                {assignMessage.length > 0 ? (
                  <p className="text-[11px] leading-4 text-[var(--text-secondary)]">
                    {assignMessage}
                  </p>
                ) : null}
              </div>
            </GlassCard>

            <GlassCard
              title="UCB1 Core Power Scheduler"
              subtitle="Rebalance core allocation across targets using UCB1 scores."
              action={
                <TooltipHint
                  content="UCB1 balances exploring new targets with exploiting targets that keep finding crashes."
                  detail="Set the total core budget, then compute a fresh rebalance."
                />
              }
            >
              <div className="flex flex-col gap-3">
                <div className="flex flex-wrap items-end gap-3">
                  <label className="flex flex-col gap-1">
                    <span className="text-[11px] font-medium text-[var(--text-muted)]">
                      Total Cores
                    </span>
                    <input
                      type="number"
                      min={1}
                      max={128}
                      value={totalCores}
                      onChange={(event) => {
                        setTotalCores(
                          clampInt(Number(event.target.value), 1, 128),
                        );
                      }}
                      className="h-8 w-28 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2 font-mono-num text-[12px] tabular-nums text-[var(--text-primary)] focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]"
                    />
                  </label>

                  <button
                    type="button"
                    onClick={() => {
                      void handleComputeRebalance();
                    }}
                    disabled={banditBusy}
                    className="inline-flex h-8 items-center gap-1.5 rounded-md bg-[var(--accent-primary)] px-3 text-[12px] font-medium text-[var(--text-primary)] transition-opacity hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-50 focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]"
                  >
                    <Cpu size={13} strokeWidth={1.8} aria-hidden="true" />
                    Compute UCB1 Rebalance
                  </button>
                </div>

                {banditDecisions.length > 0 ? (
                  <div className="flex flex-wrap gap-1.5">
                    <StatusBadge tone="info">
                      Targets: {banditDecisions.length}
                    </StatusBadge>
                    <StatusBadge tone="accent">
                      Cores: {formatNumber(banditSummary.total_cores ?? totalCores)}
                    </StatusBadge>
                    {banditSummary.policy ? (
                      <StatusBadge tone="idle">
                        Policy: {banditSummary.policy}
                      </StatusBadge>
                    ) : null}
                  </div>
                ) : null}

                <DataTable<BanditDecision>
                  data={banditDecisions}
                  columns={banditColumns}
                  emptyTitle="No rebalance computed"
                  emptyDescription="Set a total core budget and compute a UCB1 rebalance to see per target recommendations."
                  getRowId={(row) => row.target_id}
                  maxHeight="320px"
                />
              </div>
            </GlassCard>
          </div>

          <GlassCard
            title="Agent Join Command"
            subtitle="Run this on a worker host to attach it to the hub."
          >
            <div className="flex flex-col gap-2">
              <div className="flex items-center gap-2 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-2">
                <Terminal
                  size={14}
                  strokeWidth={1.8}
                  aria-hidden="true"
                  className="shrink-0 text-[var(--text-muted)]"
                />
                <code className="min-w-0 flex-1 overflow-x-auto whitespace-nowrap font-mono text-[11px] leading-4 text-[var(--text-primary)]">
                  {AGENT_JOIN_COMMAND}
                </code>
                <CopyChip
                  value={AGENT_JOIN_COMMAND}
                  label="Copy"
                  displayValue="arena-agent"
                />
              </div>
              <p className="text-[11px] leading-4 text-[var(--text-muted)]">
                The token is intentionally redacted. Replace the placeholder with
                your own arena token before running the command.
              </p>
            </div>
          </GlassCard>

          <div className="flex flex-wrap items-center gap-3 text-[11px] text-[var(--text-muted)]">
            <span className="font-mono-num tabular-nums">
              Connected hosts: {formatNumber(connectedHosts.length)}
            </span>
            <span className="font-mono-num tabular-nums">
              Total workers: {formatNumber(totalWorkers)}
            </span>
            <span className="font-mono-num tabular-nums">
              Total execs/s: {formatNumber(totalExecs)}
            </span>
          </div>
        </div>
      </div>
    </div>
  );
}

export default NodesView;
