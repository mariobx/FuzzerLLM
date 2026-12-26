import { useMemo } from "react";
import { Tooltip } from "@radix-ui/themes";
import { FolderPlus, PanelLeftClose, PanelLeftOpen } from "lucide-react";
import { StatusDot } from "./primitives";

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
  stage?: string;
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
  studioMode?: "create" | "arena";
}

type DotTone = "ok" | "warn" | "err" | "idle";

const FOCUS_RING =
  "focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]";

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
  if (normalized === "SWIFT" || normalized === "SWFT" || normalized === "SWF") {
    return "SWFT";
  }
  if (normalized === "JAVASCRIPT" || normalized === "JS") {
    return "JS";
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

function formatCompact(value: number): string {
  if (!Number.isFinite(value) || value <= 0) {
    return "0";
  }
  if (value >= 1_000_000) {
    return `${(value / 1_000_000).toFixed(1)}M`;
  }
  if (value >= 1_000) {
    return `${(value / 1_000).toFixed(1)}k`;
  }
  return `${Math.round(value)}`;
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
  activeWorkers: _activeWorkers,
  hostCpuCores: _hostCpuCores,
  hostRamUsedMb: _hostRamUsedMb,
  hostRamTotalMb: _hostRamTotalMb,
  isReplay,
  studioMode = "arena",
}: WorkspaceRailProps) {
  // Controlled purely by the `collapsed` prop from App.tsx.
  const isCollapsed = collapsed;

  const filteredTargets = useMemo(() => {
    if (selectedBatch === "all") {
      return targets;
    }
    return targets.filter((target) => target.batch_label === selectedBatch);
  }, [targets, selectedBatch]);

  const aggregate = useMemo(() => {
    let execs = 0;
    let crashes = 0;
    for (const target of targets) {
      if (Number.isFinite(target.execs_per_sec) && target.execs_per_sec > 0) {
        execs += target.execs_per_sec;
      }
      if (Number.isFinite(target.crashes) && target.crashes > 0) {
        crashes += target.crashes;
      }
    }
    return { execs, crashes };
  }, [targets]);

  const toggleLabel = "Toggle workspace rail ([)";
  const allActive = selectedTargetId === null;

  return (
    <aside
      aria-label="Workspace rail"
      className={joinClasses(
        "arena-glass-floating rounded-[14px] m-2.5 mr-0 flex h-[calc(100%-1.25rem)] shrink-0 flex-col overflow-hidden transition-[width] duration-200 ease-out",
        isCollapsed ? "w-[56px]" : "w-[248px]",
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
            className={joinClasses(
              "inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-md text-[var(--text-muted)] transition-colors hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]",
              FOCUS_RING,
            )}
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
          <div className="flex flex-col gap-0.5">
            <span className="text-[10px] text-[var(--text-muted)]">
              Scope applies across all tabs
            </span>
          </div>
          <label className="sr-only" htmlFor="workspace-rail-batch">
            Batch
          </label>
          <select
            id="workspace-rail-batch"
            value={selectedBatch}
            onChange={(event) => onSelectBatch(event.target.value)}
            className={joinClasses(
              "h-7 w-full rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-2 text-[12px] text-[var(--text-primary)]",
              FOCUS_RING,
            )}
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
            className={joinClasses(
              "inline-flex h-7 w-full items-center justify-center gap-1.5 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-2 text-[12px] text-[var(--text-secondary)] transition-colors hover:border-[var(--text-muted)] hover:text-[var(--text-primary)] disabled:cursor-not-allowed disabled:opacity-50",
              FOCUS_RING,
            )}
          >
            <FolderPlus size={13} strokeWidth={1.8} aria-hidden="true" />
            Add Folder
          </button>
        </div>
      ) : null}

      {/* Sticky global scope: sits above the scrollable target list, never scrolls away. */}
      <div className="shrink-0 border-b border-[var(--border-subtle)]">
        {isCollapsed ? (
          <div className="flex justify-center py-2">
            <Tooltip
              content={
                <span className="block max-w-[210px] text-left">
                  All Targets ({targets.length})
                </span>
              }
              delayDuration={150}
            >
              <button
                type="button"
                aria-label={`All Targets (${targets.length})`}
                aria-pressed={allActive}
                onClick={() => onSelectTarget(null)}
                className={joinClasses(
                  "inline-flex h-8 w-8 items-center justify-center rounded-md transition-colors",
                  allActive
                    ? "bg-[var(--accent-primary-subtle)] text-[var(--accent-primary)]"
                    : "text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]",
                  FOCUS_RING,
                )}
              >
                <span className="font-mono-num text-[11px] tabular-nums">
                  {targets.length}
                </span>
              </button>
            </Tooltip>
          </div>
        ) : (
          <button
            type="button"
            aria-pressed={allActive}
            onClick={() => onSelectTarget(null)}
            className={joinClasses(
              "flex w-full flex-col gap-1 border-l-2 px-3 py-2 text-left transition-colors",
              allActive
                ? "border-l-[var(--accent-primary)] bg-[var(--accent-primary-subtle)]"
                : "border-l-transparent hover:bg-[var(--bg-elevated)]",
              FOCUS_RING,
            )}
          >
            <span className="flex w-full items-center justify-between gap-2">
              <span className="flex items-center gap-1.5 truncate">
                <span
                  className={joinClasses(
                    "rounded px-1 py-px font-mono-num text-[9px] font-semibold tracking-wide",
                    allActive
                      ? "bg-[var(--accent-primary)] text-[var(--text-primary)]"
                      : "bg-[var(--bg-elevated)] text-[var(--text-secondary)]",
                  )}
                >
                  ALL
                </span>
                <span className="truncate text-[12px] font-medium text-[var(--text-primary)]">
                  All Targets
                </span>
              </span>
              <span className="font-mono-num shrink-0 text-[11px] tabular-nums text-[var(--text-muted)]">
                {targets.length}
              </span>
            </span>
            <span className="font-mono-num flex w-full items-center justify-between text-[10px] tabular-nums text-[var(--text-secondary)]">
              <span>{formatExecsPerSec(aggregate.execs)}</span>
              <span
                className={
                  aggregate.crashes > 0
                    ? "text-[var(--status-err)]"
                    : "text-[var(--text-muted)]"
                }
              >
                {aggregate.crashes} crashes
              </span>
            </span>
          </button>
        )}
      </div>

      <div className="min-h-0 flex-1 overflow-y-auto">
        {isCollapsed ? (
          <div className="flex flex-col items-center gap-1 py-2">
            {filteredTargets.map((target) => {
              const tone = statusTone(target.status);
              const isActive = selectedTargetId === target.target_id;
              const tooltip = (
                <span className="block max-w-[210px] text-left">
                  <span className="block truncate">{target.name}</span>
                  <span className="font-mono-num mt-0.5 block text-[10px] text-[var(--text-secondary)]">
                    {formatExecsPerSec(target.execs_per_sec)},{" "}
                    {target.crashes > 0 ? `${target.crashes} crashes` : "0 crashes"}
                  </span>
                </span>
              );
              return (
                <Tooltip key={target.target_id} content={tooltip} delayDuration={150}>
                  <button
                    type="button"
                    aria-label={target.name}
                    aria-pressed={isActive}
                    onClick={() => onSelectTarget(target.target_id)}
                    className={joinClasses(
                      "inline-flex h-8 w-8 items-center justify-center rounded-md transition-colors",
                      isActive
                        ? "bg-[var(--accent-primary-subtle)]"
                        : "hover:bg-[var(--bg-elevated)]",
                      FOCUS_RING,
                    )}
                  >
                    <StatusDot tone={tone} />
                  </button>
                </Tooltip>
              );
            })}
          </div>
        ) : filteredTargets.length === 0 ? (
          <p className="px-3 py-2 text-[11px] leading-4 text-[var(--text-muted)]">
            No targets in this batch.
          </p>
        ) : (
          <div className="flex flex-col py-1">
            {filteredTargets.map((target) => {
              const tone = statusTone(target.status);
              const isActive = selectedTargetId === target.target_id;
              return (
                <button
                  key={target.target_id}
                  type="button"
                  aria-pressed={isActive}
                  onClick={() => onSelectTarget(target.target_id)}
                  title={target.name}
                  className={joinClasses(
                    "flex w-full flex-col gap-0.5 border-l-2 px-3 py-1.5 text-left transition-colors",
                    isActive
                      ? "border-l-[var(--accent-primary)] bg-[var(--accent-primary-subtle)]"
                      : "border-l-transparent hover:bg-[var(--bg-elevated)]",
                    FOCUS_RING,
                  )}
                >
                  <span className="flex w-full items-center justify-between gap-2">
                    <span className="flex min-w-0 items-center gap-1.5">
                      <span className="shrink-0 rounded bg-[var(--bg-elevated)] px-1 py-px font-mono-num text-[9px] font-semibold tracking-wide text-[var(--text-secondary)]">
                        {languageChip(target.language)}
                      </span>
                      <span className="truncate text-[12px] text-[var(--text-primary)]">
                        {target.name}
                      </span>
                    </span>
                    <span className="flex shrink-0 items-center gap-1.5">
                      {target.crashes > 0 ? (
                        <span className="font-mono-num rounded bg-[var(--accent-primary-subtle)] px-1 py-px text-[9px] font-semibold tabular-nums text-[var(--status-err)]">
                          {formatCompact(target.crashes)}
                        </span>
                      ) : null}
                      <StatusDot tone={tone} />
                    </span>
                  </span>
                  <span className="font-mono-num flex w-full items-center justify-between text-[10px] tabular-nums text-[var(--text-muted)]">
                    <span>{formatExecsPerSec(target.execs_per_sec)}</span>
                    <span>{formatCompact(target.cov_edges)} edges</span>
                  </span>
                </button>
              );
            })}
          </div>
        )}
      </div>
    </aside>
  );
}