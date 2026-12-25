import { useEffect, useMemo, useState } from "react";
import { Tooltip } from "@radix-ui/themes";
import {
  FolderPlus,
  PanelLeftClose,
  PanelLeftOpen,
} from "lucide-react";
import { StatusDot, TooltipHint } from "./primitives";

export interface RailTargetSummary {
  target_id: string;
  name: string;
  language: string;
  batch_label?: string;
  status: "running" | "crashed" | "building" | "failed" | "queued" | "idle";
  execs_per_sec: number;
  cov_edges: number;
  crashes: number;
  workers: number;
}

export interface WorkspaceRailProps {
  collapsed: boolean;
  onToggleCollapse: () => void;
  targets: RailTargetSummary[];
  batches: string[];
  selectedBatch: string; // "all" or batch name
  onSelectBatch: (batch: string) => void;
  selectedTargetId: string | null; // null = All Targets
  onSelectTarget: (targetId: string | null) => void;
  onAddFolder: () => void;
  activeWorkers: number;
  hostCpuCores: number;
  hostRamUsedMb: number;
  hostRamTotalMb: number;
  isReplay: boolean;
}

const COLLAPSE_STORAGE_KEY = "arena_workspace_rail_collapsed";

type DotTone = "ok" | "warn" | "err" | "idle";

function statusTone(status: RailTargetSummary["status"]): DotTone {
  switch (status) {
    case "running":
      return "ok";
    case "crashed":
    case "failed":
      return "err";
    case "building":
      return "warn";
    case "queued":
    case "idle":
    default:
      return "idle";
  }
}

function languageChip(language: string): string {
  const normalized = language.trim().toUpperCase();
  if (normalized === "C++" || normalized === "CPP" || normalized === "CXX") {
    return "CPP";
  }
  if (normalized === "PYTHON" || normalized === "PY") {
    return "PY";
  }
  if (normalized === "GOLANG" || normalized === "GO") {
    return "GO";
  }
  if (normalized === "RUST" || normalized === "RS") {
    return "RS";
  }
  if (normalized === "C") {
    return "C";
  }
  return normalized.slice(0, 4);
}

function formatExecsPerSec(value: number): string {
  if (!Number.isFinite(value) || value <= 0) {
    return "0 exec/s";
  }
  if (value >= 1_000_000) {
    return `${(value / 1_000_000).toFixed(1)}M exec/s`;
  }
  if (value >= 1_000) {
    return `${(value / 1_000).toFixed(1)}k exec/s`;
  }
  return `${Math.round(value)} exec/s`;
}

function formatEdges(value: number): string {
  if (!Number.isFinite(value) || value <= 0) {
    return "0 edges";
  }
  if (value >= 1_000_000) {
    return `${(value / 1_000_000).toFixed(1)}M edges`;
  }
  if (value >= 1_000) {
    return `${(value / 1_000).toFixed(1)}k edges`;
  }
  return `${Math.round(value)} edges`;
}

function formatGb(mb: number): string {
  if (!Number.isFinite(mb) || mb <= 0) {
    return "0.0";
  }
  return (mb / 1024).toFixed(1);
}

function readStoredCollapsed(): boolean {
  if (typeof window === "undefined") {
    return false;
  }
  try {
    const raw = window.localStorage.getItem(COLLAPSE_STORAGE_KEY);
    return raw === "true" || raw === "1";
  } catch {
    return false;
  }
}

function joinClasses(
  ...classes: Array<string | false | null | undefined>
): string {
  return classes.filter(Boolean).join(" ");
}

export function WorkspaceRail({
  collapsed,
  onToggleCollapse,
  targets,
  batches,
  selectedBatch,
  onSelectBatch,
  selectedTargetId,
  onSelectTarget,
  onAddFolder,
  activeWorkers,
  hostCpuCores,
  hostRamUsedMb,
  hostRamTotalMb,
  isReplay,
}: WorkspaceRailProps) {
  const [storedCollapsed, setStoredCollapsed] = useState(readStoredCollapsed);

  useEffect(() => {
    setStoredCollapsed(collapsed);
    if (typeof window === "undefined") {
      return;
    }
    try {
      window.localStorage.setItem(COLLAPSE_STORAGE_KEY, String(collapsed));
    } catch {
      // Storage unavailable, keep the in memory state only.
    }
  }, [collapsed]);

  const isCollapsed = collapsed || storedCollapsed;

  const filteredTargets = useMemo(() => {
    if (selectedBatch === "all") {
      return targets;
    }
    return targets.filter((target) => target.batch_label === selectedBatch);
  }, [targets, selectedBatch]);

  const cpuRatio =
    hostCpuCores > 0 ? Math.min(1, Math.max(0, activeWorkers / hostCpuCores)) : 0;
  const ramRatio =
    hostRamTotalMb > 0
      ? Math.min(1, Math.max(0, hostRamUsedMb / hostRamTotalMb))
      : 0;

  const toggleLabel = "Toggle workspace rail ([)";

  return (
    <aside
      aria-label="Workspace rail"
      className={joinClasses(
        "flex h-full shrink-0 flex-col overflow-hidden border-r border-[var(--border-subtle)] bg-[var(--bg-surface)] transition-[width] duration-200 ease-out",
        isCollapsed ? "w-[52px]" : "w-[244px]",
      )}
    >
      <div
        className={joinClasses(
          "flex shrink-0 items-center border-b border-[var(--border-subtle)]",
          isCollapsed ? "justify-center px-1 py-2" : "justify-between px-3 py-2",
        )}
      >
        {!isCollapsed ? (
          <span className="truncate text-[11px] font-semibold uppercase tracking-wide text-[var(--text-muted)]">
            Workspace
          </span>
        ) : null}
        <Tooltip content={toggleLabel} delayDuration={150}>
          <button
            type="button"
            aria-label={toggleLabel}
            aria-expanded={!isCollapsed}
            onClick={onToggleCollapse}
            className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-md text-[var(--text-muted)] transition-colors hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)] focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]"
          >
            {isCollapsed ? (
              <PanelLeftOpen size={15} strokeWidth={1.8} aria-hidden="true" />
            ) : (
              <PanelLeftClose size={15} strokeWidth={1.8} aria-hidden="true" />
            )}
          </button>
        </Tooltip>
      </div>

      {!isCollapsed ? (
        <div className="flex shrink-0 flex-col gap-2 border-b border-[var(--border-subtle)] px-3 py-2">
          <label className="sr-only" htmlFor="workspace-rail-batch">
            Batch
          </label>
          <select
            id="workspace-rail-batch"
            value={selectedBatch}
            onChange={(event) => onSelectBatch(event.target.value)}
            className="h-7 w-full rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-2 text-[12px] text-[var(--text-primary)] focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]"
          >
            <option value="all">All Batches</option>
            {batches.map((batch) => (
              <option key={batch} value={batch}>
                {batch}
              </option>
            ))}
          </select>
          <button
            type="button"
            onClick={onAddFolder}
            disabled={isReplay}
            className="inline-flex h-7 w-full items-center justify-center gap-1.5 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-2 text-[12px] text-[var(--text-secondary)] transition-colors hover:border-[var(--text-muted)] hover:text-[var(--text-primary)] focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)] disabled:cursor-not-allowed disabled:opacity-50"
          >
            <FolderPlus size={13} strokeWidth={1.8} aria-hidden="true" />
            Add Folder
          </button>
        </div>
      ) : null}

      <div className="min-h-0 flex-1 overflow-y-auto">
        {isCollapsed ? (
          <div className="flex flex-col items-center gap-1 py-2">
            <Tooltip
              content={`All Targets (${targets.length})`}
              delayDuration={150}
            >
              <button
                type="button"
                aria-label={`All Targets (${targets.length})`}
                onClick={() => onSelectTarget(null)}
                className={joinClasses(
                  "inline-flex h-8 w-8 items-center justify-center rounded-md transition-colors focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]",
                  selectedTargetId === null
                    ? "bg-[var(--accent-primary-subtle)] text-[var(--accent-primary)]"
                    : "text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]",
                )}
              >
                <span className="font-mono-num text-[11px] tabular-nums">
                  {targets.length}
                </span>
              </button>
            </Tooltip>
            {filteredTargets.map((target) => {
              const tone = statusTone(target.status);
              const isActive = selectedTargetId === target.target_id;
              const tooltip = (
                <span className="block max-w-64 text-left">
                  <span className="block">{target.name}</span>
                  <span className="mt-1 block font-mono-num text-[11px] text-[var(--text-secondary)]">
                    {formatExecsPerSec(target.execs_per_sec)}
                    {target.crashes > 0
                      ? `, ${target.crashes} crashes`
                      : ", 0 crashes"}
                  </span>
                </span>
              );
              return (
                <Tooltip
                  key={target.target_id}
                  content={tooltip}
                  delayDuration={150}
                >
                  <button
                    type="button"
                    aria-label={target.name}
                    onClick={() => onSelectTarget(target.target_id)}
                    className={joinClasses(
                      "inline-flex h-8 w-8 items-center justify-center rounded-md transition-colors focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]",
                      isActive
                        ? "bg-[var(--accent-primary-subtle)]"
                        : "hover:bg-[var(--bg-elevated)]",
                    )}
                  >
                    <StatusDot tone={tone} />
                  </button>
                </Tooltip>
              );
            })}
          </div>
        ) : (
          <div className="flex flex-col py-1">
            <button
              type="button"
              onClick={() => onSelectTarget(null)}
              className={joinClasses(
                "flex w-full items-center justify-between gap-2 border-l-2 px-3 py-1.5 text-left transition-colors focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]",
                selectedTargetId === null
                  ? "border-l-[var(--accent-primary)] bg-[var(--accent-primary-subtle)]"
                  : "border-l-transparent hover:bg-[var(--bg-elevated)]",
              )}
            >
              <span className="truncate text-[12px] font-medium text-[var(--text-primary)]">
                All Targets
              </span>
              <span className="font-mono-num shrink-0 text-[11px] tabular-nums text-[var(--text-muted)]">
                {targets.length}
              </span>
            </button>

            {filteredTargets.length === 0 ? (
              <p className="px-3 py-2 text-[11px] leading-4 text-[var(--text-muted)]">
                No targets in this batch.
              </p>
            ) : (
              filteredTargets.map((target) => {
                const tone = statusTone(target.status);
                const isActive = selectedTargetId === target.target_id;
                return (
                  <button
                    key={target.target_id}
                    type="button"
                    onClick={() => onSelectTarget(target.target_id)}
                    title={target.name}
                    className={joinClasses(
                      "flex w-full flex-col gap-0.5 border-l-2 px-3 py-1.5 text-left transition-colors focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]",
                      isActive
                        ? "border-l-[var(--accent-primary)] bg-[var(--accent-primary-subtle)]"
                        : "border-l-transparent hover:bg-[var(--bg-elevated)]",
                    )}
                  >
                    <span className="flex min-w-0 items-center gap-1.5">
                      <StatusDot tone={tone} />
                      <span className="min-w-0 flex-1 truncate text-[12px] font-medium text-[var(--text-primary)]">
                        {target.name}
                      </span>
                      <span className="shrink-0 rounded-sm border border-[var(--border-subtle)] px-1 font-mono text-[10px] uppercase leading-4 text-[var(--text-muted)]">
                        {languageChip(target.language)}
                      </span>
                    </span>
                    <span className="flex min-w-0 items-center gap-1.5 pl-[13px] font-mono-num text-[11px] text-[var(--text-muted)]">
                      <span className="truncate">
                        {formatExecsPerSec(target.execs_per_sec)}
                      </span>
                      <span aria-hidden="true">|</span>
                      <span className="truncate">
                        {formatEdges(target.cov_edges)}
                      </span>
                      {target.crashes > 0 ? (
                        <span className="ml-auto shrink-0 rounded-sm bg-[var(--status-err)]/15 px-1 font-mono-num text-[10px] leading-4 text-[var(--status-err)]">
                          {target.crashes}
                        </span>
                      ) : null}
                    </span>
                  </button>
                );
              })
            )}
          </div>
        )}
      </div>

      <div
        className={joinClasses(
          "shrink-0 border-t border-[var(--border-subtle)]",
          isCollapsed ? "px-1 py-2" : "px-3 py-2",
        )}
      >
        {isCollapsed ? (
          <div className="flex flex-col items-center gap-1.5">
            <Tooltip
              content={`Cores: ${activeWorkers} / ${hostCpuCores}`}
              delayDuration={150}
            >
              <span className="font-mono-num text-[10px] tabular-nums text-[var(--text-muted)]">
                {activeWorkers}/{hostCpuCores}
              </span>
            </Tooltip>
            {hostRamTotalMb > 0 ? (
              <Tooltip
                content={`RAM: ${formatGb(hostRamUsedMb)} / ${formatGb(hostRamTotalMb)} GB`}
                delayDuration={150}
              >
                <span className="font-mono-num text-[10px] tabular-nums text-[var(--text-muted)]">
                  {formatGb(hostRamUsedMb)}
                </span>
              </Tooltip>
            ) : null}
          </div>
        ) : (
          <div className="flex flex-col gap-2">
            <div className="flex flex-col gap-1">
              <div className="flex items-center justify-between gap-2 font-mono-num text-[11px] tabular-nums text-[var(--text-muted)]">
                <span>Cores</span>
                <span className="text-[var(--text-secondary)]">
                  {activeWorkers} / {hostCpuCores}
                </span>
              </div>
              <div className="h-1 w-full overflow-hidden rounded-full bg-[var(--bg-elevated)]">
                <div
                  className="h-full rounded-full bg-[var(--chart-execs)] transition-[width] duration-200"
                  style={{ width: `${Math.round(cpuRatio * 100)}%` }}
                />
              </div>
            </div>

            {hostRamTotalMb > 0 ? (
              <div className="flex flex-col gap-1">
                <div className="flex items-center justify-between gap-2 font-mono-num text-[11px] tabular-nums text-[var(--text-muted)]">
                  <span>RAM</span>
                  <span className="text-[var(--text-secondary)]">
                    {formatGb(hostRamUsedMb)} / {formatGb(hostRamTotalMb)} GB
                  </span>
                </div>
                <div className="h-1 w-full overflow-hidden rounded-full bg-[var(--bg-elevated)]">
                  <div
                    className="h-full rounded-full bg-[var(--chart-execs)] transition-[width] duration-200"
                    style={{ width: `${Math.round(ramRatio * 100)}%` }}
                  />
                </div>
              </div>
            ) : null}

            <div className="flex items-center gap-1">
              <TooltipHint helpKey="bwrap_sandbox">
                <span className="rounded-sm border border-[var(--border-subtle)] px-1.5 py-0.5 text-[10px] leading-4 text-[var(--text-muted)]">
                  bwrap isolated
                </span>
              </TooltipHint>
            </div>
          </div>
        )}
      </div>
    </aside>
  );
}

export default WorkspaceRail;
