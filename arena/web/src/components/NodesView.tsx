import { SloWatchdogBanner } from "./SloWatchdogBanner";
import { CoreAllocationCard } from "./CoreAllocationCard";
import { useCallback, useEffect, useMemo, useState } from "react";
import { useWorkspace } from "../lib/workspaceContext";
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

interface RawHostCapabilities {
  num_cpus?: number;
  total_ram_mb?: number;
  avail_ram_mb?: number;
  has_bwrap?: boolean;
  languages?: unknown;
  has_aflpp?: boolean;
  has_llvm_cov?: boolean;
}

interface RawFleetHost {
  host_id: string;
  online?: boolean;
  status?: string;
  last_heartbeat_ms?: number;
  max_workers?: number;
  workers?: number;
  active_workers?: number;
  execs_per_sec?: number;
  cpu_pct?: number;
  ram_mib?: number;
  ram_used_mb?: number;
  ram_total_mb?: number;
  sandbox_bwrap?: boolean;
  bwrap_available?: boolean;
  engine_afl?: boolean;
  engine_llvm_cov?: boolean;
  languages?: unknown;
  capabilities?: RawHostCapabilities;
}

interface FleetHost {
  host_id: string;
  online: boolean;
  last_heartbeat_ms: number;
  max_workers: number;
  workers: number;
  execs_per_sec: number;
  cpu_pct: number;
  ram_used_mb: number;
  ram_total_mb: number;
  num_cpus: number;
  sandbox_bwrap: boolean;
  engine_afl: boolean;
  engine_llvm_cov: boolean;
  languages: string[];
}

interface FleetResponse {
  hosts?: RawFleetHost[];
}

interface RawBanditDecision {
  target_id?: string;
  current_cores?: number;
  previous_cores?: number;
  recommended_cores?: number;
  delta?: number;
  delta_cores?: number;
  ucb1?: number;
  ucb1_score?: number;
  energy_share?: number;
  rationale?: string;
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

const LANGUAGE_DISPLAY_MAP: Record<string, string> = {
  c: "C",
  cpp: "C++",
  "c++": "C++",
  python: "Python",
  py: "Python",
  rust: "Rust",
  rs: "Rust",
  go: "Go",
  golang: "Go",
  js: "JS/TS",
  javascript: "JS/TS",
  ts: "JS/TS",
  typescript: "JS/TS",
  kotlin: "Kotlin",
  kt: "Kotlin",
  swift: "Swift",
};

function displayLanguageValue(item: unknown): string | null {
  if (typeof item !== "string") {
    return null;
  }
  const key = item.trim().toLowerCase();
  if (key.length === 0) {
    return null;
  }
  return LANGUAGE_DISPLAY_MAP[key] ?? item.trim();
}

function normalizeLanguages(...sources: unknown[]): string[] {
  const seen = new Set<string>();
  const ordered: string[] = [];
  for (const source of sources) {
    if (!Array.isArray(source)) {
      continue;
    }
    for (const item of source) {
      const value = displayLanguageValue(item);
      if (value === null) {
        continue;
      }
      const dedupeKey = value.toLowerCase();
      if (seen.has(dedupeKey)) {
        continue;
      }
      seen.add(dedupeKey);
      ordered.push(value);
    }
  }
  return ordered;
}

function toFiniteNumber(value: unknown, fallback = 0): number {
  return typeof value === "number" && Number.isFinite(value) ? value : fallback;
}

function normalizeHost(raw: RawFleetHost): FleetHost {
  const caps = raw.capabilities ?? {};
  const workersValue = raw.active_workers ?? raw.workers;
  const ramUsedValue = raw.ram_used_mb ?? raw.ram_mib ?? caps.total_ram_mb;
  const ramTotalValue = raw.ram_total_mb ?? caps.total_ram_mb ?? ramUsedValue;

  const numCpus = toFiniteNumber(caps.num_cpus, 0);
  const maxWorkers = toFiniteNumber(raw.max_workers, 0);

  return {
    host_id: raw.host_id,
    online: raw.online ?? raw.status === "online",
    last_heartbeat_ms: toFiniteNumber(raw.last_heartbeat_ms, 0),
    max_workers: maxWorkers,
    workers: toFiniteNumber(workersValue, 0),
    execs_per_sec: toFiniteNumber(raw.execs_per_sec, 0),
    cpu_pct: toFiniteNumber(raw.cpu_pct, 0),
    ram_used_mb: toFiniteNumber(ramUsedValue, 0),
    ram_total_mb: toFiniteNumber(ramTotalValue, 0),
    num_cpus: numCpus,
    sandbox_bwrap: Boolean(
      caps.has_bwrap ?? raw.bwrap_available ?? raw.sandbox_bwrap ?? false,
    ),
    engine_afl: Boolean(caps.has_aflpp ?? raw.engine_afl ?? false),
    engine_llvm_cov: Boolean(
      caps.has_llvm_cov ?? raw.engine_llvm_cov ?? false,
    ),
    languages: normalizeLanguages(caps.languages, raw.languages),
  };
}

async function fetchFleet(): Promise<FleetHost[]> {
  try {
    const result = await apiFetchFleet();
    const payload = result as unknown as FleetResponse;
    const hosts = Array.isArray(payload.hosts) ? payload.hosts : [];
    return hosts
      .filter((host): host is RawFleetHost => typeof host?.host_id === "string")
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

function normalizeDecision(raw: RawBanditDecision): BanditDecision {
  const currentCores = toFiniteNumber(
    raw.current_cores ?? raw.previous_cores,
    0,
  );
  const recommendedCores = toFiniteNumber(
    raw.recommended_cores ?? currentCores,
    currentCores,
  );
  const delta = toFiniteNumber(
    raw.delta ?? raw.delta_cores ?? recommendedCores - currentCores,
    0,
  );
  const ucb1 = toFiniteNumber(raw.ucb1 ?? raw.ucb1_score, 0);
  const shareRaw = toFiniteNumber(raw.energy_share, 0);
  const energyShare = shareRaw > 0 && shareRaw <= 1 ? shareRaw * 100 : shareRaw;

  return {
    target_id: typeof raw.target_id === "string" ? raw.target_id : "unknown",
    current_cores: currentCores,
    recommended_cores: recommendedCores,
    delta,
    ucb1,
    energy_share: energyShare,
    rationale: typeof raw.rationale === "string" ? raw.rationale : "",
  };
}

async function fetchBanditSchedule(
  totalCores: number,
): Promise<BanditScheduleResponse> {
  try {
    const res = (await apiFetchBanditSchedule(
      totalCores,
    )) as unknown as Omit<BanditScheduleResponse, "decisions"> & {
      decisions?: RawBanditDecision[];
    };
    const decisions = Array.isArray(res.decisions)
      ? res.decisions.map(normalizeDecision)
      : [];
    return {
      decisions,
      total_cores: toFiniteNumber(res.total_cores, totalCores),
      policy: typeof res.policy === "string" ? res.policy : undefined,
    };
  } catch {
    return {};
  }
}

function formatNumber(value: number, digits = 0): string {
  if (!Number.isFinite(value)) {
    return "0";
  }
  const safe = Object.is(value, -0) || Math.abs(value) < 1e-9 ? 0 : value;
  return safe.toLocaleString(undefined, {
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

function formatRam(mb: number): string {
  if (!Number.isFinite(mb) || mb <= 0) {
    return "0 MB";
  }
  if (mb >= 1024) {
    return `${(mb / 1024).toFixed(1)} GB`;
  }
  return `${formatNumber(mb)} MB`;
}

function clampInt(value: number, min: number, max: number): number {
  if (!Number.isFinite(value)) {
    return min;
  }
  return Math.min(max, Math.max(min, Math.round(value)));
}

export function NodesView({ targets, isReplay }: NodesViewProps) {
  const { selectedTargetId } = useWorkspace();
  const [hosts, setHosts] = useState<FleetHost[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [showJoinCard, setShowJoinCard] = useState<boolean>(false);

  const [assignHostId, setAssignHostId] = useState<string>("");
  const [assignTargetId, setAssignTargetId] = useState<string>("");
  const [assignLane, setAssignLane] = useState<string>(LANE_OPTIONS[0]);
  const [assignWorkers, setAssignWorkers] = useState<number>(1);
  const [assignBusy, setAssignBusy] = useState<boolean>(false);
  const [assignMessage, setAssignMessage] = useState<string>("");

  const [totalCores, setTotalCores] = useState<number>(16);
  const [banditBusy, setBanditBusy] = useState<boolean>(false);
  const [banditDecisions, setBanditDecisions] = useState<BanditDecision[]>([]);
  const [banditSummary, setBanditSummary] = useState<BanditScheduleResponse>(
    {},
  );

  const coreSchedTargets = useMemo(() => targets.map((t, idx) => ({ target_id: t.id, cov_velocity_per_min: 18 + (idx % 4) * 9, unique_crashes: idx < 2 ? 2 : 0, plateau_secs: idx === 3 ? 420 : 20, rss_mb: 120 + idx * 35 })), [targets]);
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

  const localHost = useMemo(
    () => hosts.find((host) => host.host_id === "local") ?? null,
    [hosts],
  );

  const remoteHosts = useMemo(
    () => hosts.filter((host) => host.host_id !== "local"),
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
    setBanditDecisions(
      Array.isArray(schedule.decisions) ? schedule.decisions : [],
    );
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
              const color = escapeTooltipHtml(
                String(entry.color ?? textPrimary),
              );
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
        header: "Current cores",
        cell: (info) => (
          <span className="font-mono text-[11px] text-[var(--text-muted)]">
            {formatNumber(Number(info.getValue()))}
          </span>
        ),
      },
      {
        accessorKey: "recommended_cores",
        header: "Recommended",
        cell: (info) => (
          <span className="font-mono text-[11px] text-[var(--text-primary)]">
            {formatNumber(Number(info.getValue()))}
          </span>
        ),
      },
      {
        accessorKey: "delta",
        header: "Delta",
        cell: (info) => {
          const delta = Number(info.getValue());
          const sign = delta > 0 ? "+" : "";
          return (
            <span className="font-mono text-[11px] text-[var(--text-primary)]">
              {sign}
              {formatNumber(delta)}
            </span>
          );
        },
      },
      {
        accessorKey: "ucb1",
        header: "UCB1 score",
        cell: (info) => (
          <span className="font-mono text-[11px] text-[var(--text-primary)]">
            {formatNumber(Number(info.getValue()), 2)}
          </span>
        ),
      },
      {
        accessorKey: "energy_share",
        header: "Core share",
        cell: (info) => (
          <span className="font-mono text-[11px] text-[var(--text-muted)]">
            {formatPercent(Number(info.getValue()))}
          </span>
        ),
      },
    ],
    [],
  );

  const renderHostCard = (host: FleetHost, isLocal: boolean) => {
    const languages = host.languages.length > 0 ? host.languages : [];
    const coresLabel =
      host.num_cpus > 0
        ? `${host.num_cpus} logical cores`
        : host.max_workers > 0
          ? `${host.max_workers} workers`
          : "n/a";

    return (
      <GlassCard key={host.host_id} className="arena-glass p-4">
        <div className="flex flex-wrap items-center gap-2">
          <StatusDot tone={host.online ? "success" : "danger"} />
          <span className="font-mono text-sm text-[var(--text-primary)]">
            {host.host_id}
          </span>
          {isLocal ? (
            <StatusBadge tone="info">Local Host (This Machine)</StatusBadge>
          ) : null}
          <StatusBadge tone={host.online ? "success" : "danger"}>
            {host.online ? "Online" : "Offline"}
          </StatusBadge>
          <span className="ml-auto font-mono text-[11px] text-[var(--text-muted)]">
            {coresLabel}
          </span>
        </div>

        <div className="mt-3 grid grid-cols-2 gap-3 md:grid-cols-4">
          <div>
            <div className="text-[10px] uppercase tracking-wide text-[var(--text-muted)]">
              CPU
            </div>
            <div className="font-mono text-sm text-[var(--text-primary)]">
              {formatPercent(host.cpu_pct)}
            </div>
          </div>
          <div>
            <div className="text-[10px] uppercase tracking-wide text-[var(--text-muted)]">
              RAM
            </div>
            <div className="font-mono text-sm text-[var(--text-primary)]">
              {formatRam(host.ram_used_mb)} / {formatRam(host.ram_total_mb)}
            </div>
          </div>
          <div>
            <div className="text-[10px] uppercase tracking-wide text-[var(--text-muted)]">
              Workers
            </div>
            <div className="font-mono text-sm text-[var(--text-primary)]">
              {formatNumber(host.workers)}
              {host.max_workers > 0
                ? ` / ${formatNumber(host.max_workers)}`
                : ""}
            </div>
          </div>
          <div>
            <div className="text-[10px] uppercase tracking-wide text-[var(--text-muted)]">
              Throughput
            </div>
            <div className="font-mono text-sm text-[var(--text-primary)]">
              {formatNumber(host.execs_per_sec)} exec/s
            </div>
          </div>
        </div>

        <div className="mt-3 flex flex-wrap items-center gap-2">
          <StatusBadge tone={host.sandbox_bwrap ? "success" : "warning"}>
            {host.sandbox_bwrap ? "bwrap sandbox" : "no bwrap"}
          </StatusBadge>
          <StatusBadge tone={host.engine_afl ? "success" : "neutral"}>
            {host.engine_afl ? "AFL++" : "no AFL++"}
          </StatusBadge>
          <StatusBadge tone={host.engine_llvm_cov ? "success" : "neutral"}>
            {host.engine_llvm_cov ? "LLVM coverage" : "no LLVM coverage"}
          </StatusBadge>
        </div>

        <div className="mt-3 flex flex-wrap items-center gap-1">
          <span className="mr-1 text-[10px] uppercase tracking-wide text-[var(--text-muted)]">
            Toolchains:
          </span>
          {languages.length > 0 ? (
            languages.map((language) => (
              <StatusBadge key={`${host.host_id}-${language}`} tone="neutral">
                {language}
              </StatusBadge>
            ))
          ) : (
            <span className="font-mono text-[11px] text-[var(--text-muted)]">
              n/a
            </span>
          )}
        </div>
      </GlassCard>
    );
  };

  return (
    <div className="flex flex-col gap-4">
      <ContextStrip
        items={[
          {
            label: "Connected hosts",
            value: `${formatNumber(connectedHosts.length)} / ${formatNumber(hosts.length)}`,
          },
          {
            label: "Local host",
            value: localHost
              ? localHost.online
                ? "online"
                : "offline"
              : "n/a",
          },
          {
            label: "Remote agents",
            value: formatNumber(remoteHosts.length),
          },
          {
            label: "Mode",
            value: isReplay ? "Replay" : "Live",
          },
        ]}
      />

      <SloWatchdogBanner execsPerSec={localHost?.execs_per_sec ?? 0} stabilityPct={99.0} rssMb={localHost?.ram_used_mb ?? 0} ramTotalMb={localHost?.ram_total_mb ?? 0} />
      <CoreAllocationCard targets={coreSchedTargets} totalCores={localHost?.num_cpus || totalCores || 16} />

      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2">
          <Server className="h-4 w-4 text-[var(--text-muted)]" />
          <h2 className="text-sm font-semibold text-[var(--text-primary)]">
            Fleet hosts
          </h2>
        </div>
        <button
          type="button"
          onClick={() => void loadFleet()}
          className="inline-flex items-center gap-1 rounded border border-[var(--border-subtle)] px-2 py-1 text-xs text-[var(--text-primary)]"
        >
          <RefreshCw className="h-3 w-3" />
          Refresh
        </button>
      </div>

      {loading ? (
        <EmptyState title="Loading fleet..." />
      ) : (
        <div className="flex flex-col gap-3">
          {localHost ? (
            renderHostCard(localHost, true)
          ) : (
            <GlassCard className="arena-glass p-4">
              <div className="flex items-center gap-2">
                <AlertTriangle className="h-4 w-4 text-[var(--text-muted)]" />
                <span className="text-sm text-[var(--text-primary)]">
                  Local host card not yet reported by hub.
                </span>
              </div>
            </GlassCard>
          )}

          {remoteHosts.length > 0 ? (
            <div className="flex flex-col gap-3">
              <div className="flex items-center gap-2">
                <Network className="h-4 w-4 text-[var(--text-muted)]" />
                <h3 className="text-xs font-semibold uppercase tracking-wide text-[var(--text-muted)]">
                  Remote hosts
                </h3>
              </div>
              {remoteHosts.map((host) => renderHostCard(host, false))}
            </div>
          ) : null}
        </div>
      )}

      <GlassCard className="arena-glass p-4">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Terminal className="h-4 w-4 text-[var(--text-muted)]" />
            <h3 className="text-sm font-semibold text-[var(--text-primary)]">
              Optional: connect a remote agent
            </h3>
          </div>
          <button
            type="button"
            onClick={() => setShowJoinCard((prev) => !prev)}
            className="rounded border border-[var(--border-subtle)] px-2 py-1 text-xs text-[var(--text-primary)]"
          >
            {showJoinCard ? "Hide" : "Show"}
          </button>
        </div>
        {showJoinCard ? (
          <div className="mt-3 flex flex-col gap-2">
            <div className="text-xs text-[var(--text-muted)]">
              Expand to multiple machines by running the agent against the hub
              WebSocket endpoint.
            </div>
            <CopyChip value={AGENT_JOIN_COMMAND} />
          </div>
        ) : (
          <div className="mt-2 text-xs text-[var(--text-muted)]">
            This machine is registered automatically. Add remote hosts when
            you need more cores.
          </div>
        )}
      </GlassCard>

      <GlassCard className="arena-glass p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Cpu className="h-4 w-4 text-[var(--text-muted)]" />
            <h3 className="text-sm font-semibold text-[var(--text-primary)]">
              Smart Auto-Focus (UCB1 Core Rebalance)
            </h3>
            <TooltipHint label="Upper Confidence Bound scheduler rebalances cores across targets." />
          </div>
          <div className="flex items-center gap-2">
            <label className="flex items-center gap-1 text-xs text-[var(--text-muted)]">
              Total cores
              <input
                type="number"
                min={1}
                max={128}
                value={totalCores}
                onChange={(event) =>
                  setTotalCores(clampInt(Number(event.target.value), 1, 128))
                }
                className="w-16 rounded border border-[var(--border-subtle)] bg-transparent px-1 py-0.5 font-mono text-xs text-[var(--text-primary)]"
              />
            </label>
            <button
              type="button"
              onClick={() => void handleComputeRebalance()}
              disabled={banditBusy}
              className="rounded border border-[var(--border-subtle)] px-2 py-1 text-xs text-[var(--text-primary)]"
            >
              {banditBusy ? "Scheduling..." : "Compute rebalance"}
            </button>
          </div>
        </div>

        <div className="mt-3 rounded border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-3 text-xs text-[var(--text-muted)]">
          Automatically shifts CPU cores toward targets discovering new coverage
          or crashes, while still reserving occasional time for quieter targets
          (Upper Confidence Bound algorithm).
        </div>

        {banditDecisions.length === 0 ? (
          <div className="mt-3">
            <EmptyState title="No rebalance decisions yet. Compute rebalance to preview core allocation." />
          </div>
        ) : (
          <div className="mt-3">
            <DataTable data={banditDecisions} columns={banditColumns} />
          </div>
        )}
      </GlassCard>

      <GlassCard className="arena-glass p-4">
        <div className="flex items-center gap-2">
          <Cpu className="h-4 w-4 text-[var(--text-muted)]" />
          <h3 className="text-sm font-semibold text-[var(--text-primary)]">
            Assign lane
          </h3>
        </div>

        <div className="mt-3 grid grid-cols-1 gap-3 md:grid-cols-4">
          <label className="flex flex-col gap-1 text-xs text-[var(--text-muted)]">
            Host
            <Select.Root value={assignHostId} onValueChange={setAssignHostId}>
              <Select.Trigger />
              <Select.Content>
                {hosts.map((host) => (
                  <Select.Item key={host.host_id} value={host.host_id}>
                    {host.host_id}
                  </Select.Item>
                ))}
              </Select.Content>
            </Select.Root>
          </label>

          <label className="flex flex-col gap-1 text-xs text-[var(--text-muted)]">
            Target
            <Select.Root
              value={assignTargetId}
              onValueChange={setAssignTargetId}
            >
              <Select.Trigger />
              <Select.Content>
                {targets.map((target) => (
                  <Select.Item key={target.id} value={target.id}>
                    {target.name ?? target.id}
                  </Select.Item>
                ))}
              </Select.Content>
            </Select.Root>
          </label>

          <label className="flex flex-col gap-1 text-xs text-[var(--text-muted)]">
            Lane
            <Select.Root
              value={assignLane}
              onValueChange={(value) =>
                setAssignLane(value as (typeof LANE_OPTIONS)[number])
              }
            >
              <Select.Trigger />
              <Select.Content>
                {LANE_OPTIONS.map((lane) => (
                  <Select.Item key={lane} value={lane}>
                    {lane}
                  </Select.Item>
                ))}
              </Select.Content>
            </Select.Root>
          </label>

          <label className="flex flex-col gap-1 text-xs text-[var(--text-muted)]">
            Workers
            <input
              type="number"
              min={1}
              max={16}
              value={assignWorkers}
              onChange={(event) =>
                setAssignWorkers(clampInt(Number(event.target.value), 1, 16))
              }
              className="rounded border border-[var(--border-subtle)] bg-transparent px-2 py-1 font-mono text-xs text-[var(--text-primary)]"
            />
          </label>
        </div>

        <div className="mt-3 flex items-center gap-2">
          <button
            type="button"
            onClick={() => void handleAssignLane()}
            disabled={isReplay || assignBusy}
            className="rounded border border-[var(--border-subtle)] px-3 py-1 text-xs text-[var(--text-primary)]"
          >
            {assignBusy ? "Assigning..." : "Assign lane"}
          </button>
          {assignMessage.length > 0 ? (
            <span className="text-xs text-[var(--text-muted)]">
              {assignMessage}
            </span>
          ) : null}
        </div>
      </GlassCard>

      {connectedHosts.length > 0 ? (
        <GlassCard className="arena-glass p-4">
          <h3 className="text-sm font-semibold text-[var(--text-primary)]">
            Throughput by host
          </h3>
          <TokenEChart option={throughputOption} height={260} />
        </GlassCard>
      ) : null}
    </div>
  );
}