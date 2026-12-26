import {
  useCallback,
  useEffect,
  useState,
  type CSSProperties,
  type FC,
} from "react";
import {
  Button,
  DropdownMenu,
  IconButton,
  Popover,
  Select,
} from "@radix-ui/themes";
import {
  Activity,
  Bug,
  Check,
  Database,
  GitCompare,
  HelpCircle,
  History,
  Layers,
  ListOrdered,
  Minus,
  Palette,
  Pause as PauseIcon,
  Play,
  Plus,
  Server,
  Sparkles,
  Square,
  Terminal,
  ListFilter,
  Lock,
  Package,
  Wand2,
  Wrench,
  LucideIcon,
} from "lucide-react";
import {
  fetchCampaignReplay,
  fetchHistoryCampaigns,
  pauseCampaign,
  resumeCampaign,
  startCampaign,
  stopCampaign,
} from "../lib/api";
import type { TabId } from "../lib/glossary";
import { arenaWs } from "../lib/wsClient";
import { StatusDot, TooltipHint } from "./primitives";
export type SurfaceMode = "glass";
export type AccentPreset = "crimson" | "blue" | "amber";
export type CreateTabId = "studio" | "ranking" | "workbench" | "ossfuzz";
type CampaignState = string;
export interface TopHeaderProps {
  studioMode?: "create" | "arena";
  onChangeStudioMode?: (mode: "create" | "arena") => void;
  createTab?: CreateTabId;
  onSelectCreateTab?: (tab: CreateTabId) => void;
  execEnabled?: boolean;
  activeTab: TabId;
  onSelectTab: (tab: TabId) => void;
  campaignName: string;
  runnerState: CampaignState;
  isReplay: boolean;
  wsStatus: string;
  elapsedSecs: number;
  durationLimitSecs: number;
  activeWorkers: number;
  maxWorkers: number;
  hostCpuCores: number;
  crashCount: number;
  queueBuildingCount: number;
  surface: SurfaceMode;
  accent: AccentPreset;
  onChangeSurface?: (s: SurfaceMode) => void;
  onChangeAccent: (a: AccentPreset) => void;
  onOpenHelp: () => void;
  onOpenPalette?: () => void;
  onToggleLogs: () => void;
  logsOpen: boolean;
  onReplayLoaded?: (campaignId: string) => void;
}
type DotTone = "ok" | "warn" | "err" | "info" | "idle";
type RunnerAction = "start" | "pause" | "resume" | "stop";
interface CampaignHistoryEntry {
  id: string;
  name: string;
}
interface NavItem {
  id: TabId;
  label: string;
  icon: LucideIcon;
}
const NAV_ITEMS: readonly NavItem[] = [
  { id: "overview", label: "Overview", icon: Activity },
  { id: "queue", label: "Queue", icon: ListOrdered },
  { id: "coverage", label: "Coverage", icon: Layers },
  { id: "crashes", label: "Crashes", icon: Bug },
  { id: "corpus", label: "Corpus", icon: Database },
  { id: "synthesis", label: "Seed Synthesis", icon: Sparkles },
  { id: "compare", label: "Compare", icon: GitCompare },
  { id: "nodes", label: "Nodes", icon: Server },
];
interface CreateNavItem {
  id: CreateTabId;
  label: string;
  icon: LucideIcon;
}
const CREATE_NAV_ITEMS: readonly CreateNavItem[] = [
  { id: "studio", label: "Studio", icon: Wand2 },
  { id: "ranking", label: "Ranking", icon: ListFilter },
  { id: "workbench", label: "Workbench", icon: Wrench },
  { id: "ossfuzz", label: "OSS-Fuzz", icon: Package },
];
const DURATION_OPTIONS: readonly {
  value: number;
  label: string;
}[] = [
  { value: 300, label: "5m" },
  { value: 600, label: "10m" },
  { value: 1800, label: "30m" },
  { value: 3600, label: "1h" },
  { value: 0, label: "Infinite" },
];
const ACCENT_OPTIONS: readonly {
  value: AccentPreset;
  label: string;
  swatch: string;
}[] = [
  {
    value: "crimson",
    label: "Crimson (Default)",
    swatch: "var(--accent-primary)",
  },
  {
    value: "blue",
    label: "Steel Blue",
    swatch: "var(--status-info)",
  },
  {
    value: "amber",
    label: "Warm Amber",
    swatch: "var(--status-warn)",
  },
];
const WORKER_STEP = 1;
const WORKER_MIN = 1;
type LoadReplayPointsInput = Parameters<
  typeof arenaWs.loadReplayPoints
>[0];
function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}
function extractHistoryList(payload: unknown, depth = 0): unknown[] {
  if (Array.isArray(payload)) {
    return payload;
  }
  if (!isRecord(payload) || depth > 2) {
    return [];
  }
  const keys = ["campaigns", "items", "results", "data"];
  for (const key of keys) {
    const value = payload[key];
    if (Array.isArray(value)) {
      return value;
    }
    if (isRecord(value)) {
      const nested = extractHistoryList(value, depth + 1);
      if (nested.length > 0) {
        return nested;
      }
    }
  }
  return [];
}
function parseHistory(payload: unknown): CampaignHistoryEntry[] {
  const entries: CampaignHistoryEntry[] = [];
  const seen = new Set<string>();
  const rawEntries = extractHistoryList(payload);
  for (const value of rawEntries) {
    if (!isRecord(value)) {
      continue;
    }
    const rawId = value.id ?? value.campaign_id;
    if (typeof rawId !== "string" && typeof rawId !== "number") {
      continue;
    }
    const id = String(rawId).trim();
    if (!id || seen.has(id)) {
      continue;
    }
    const rawName = value.name ?? value.campaign_name ?? value.title;
    const name =
      typeof rawName === "string" && rawName.trim().length > 0
        ? rawName
        : id;
    seen.add(id);
    entries.push({ id, name });
    if (entries.length >= 30) {
      break;
    }
  }
  return entries;
}
function clampWorkers(workers: number, hostCpuCores: number): number {
  const safeCores =
    Number.isFinite(hostCpuCores) && hostCpuCores > 0
      ? Math.floor(hostCpuCores)
      : 1;
  const safeWorkers = Number.isFinite(workers) ? Math.floor(workers) : 1;
  return Math.min(Math.max(WORKER_MIN, safeCores), Math.max(WORKER_MIN, safeWorkers));
}
function normalizeDuration(durationLimitSecs: number): number {
  if (durationLimitSecs <= 0) {
    return 0;
  }
  const match = DURATION_OPTIONS.find(
    (option) => option.value === durationLimitSecs,
  );
  return match ? match.value : 0;
}
function formatClock(seconds: number): string {
  const safeSeconds =
    Number.isFinite(seconds) && seconds > 0 ? Math.floor(seconds) : 0;
  const hours = Math.floor(safeSeconds / 3600);
  const minutes = Math.floor((safeSeconds % 3600) / 60);
  const secs = safeSeconds % 60;
  const pad = (value: number): string => String(value).padStart(2, "0");
  return `${pad(hours)}:${pad(minutes)}:${pad(secs)}`;
}
function formatBadgeCount(count: number): string {
  return count > 99 ? "99+" : String(count);
}
const headerStyle: CSSProperties = {
  position: "sticky",
  top: 10,
  zIndex: 40,
  margin: "10px 12px 0",
  padding: "8px 12px",
  borderRadius: 14,
  display: "flex",
  flexDirection: "column",
  gap: 8,
  maxHeight: 96,
  overflow: "hidden",
};
const topRowStyle: CSSProperties = {
  display: "flex",
  alignItems: "center",
  gap: 10,
  minWidth: 0,
};
const brandStyle: CSSProperties = {
  display: "flex",
  alignItems: "center",
  gap: 8,
  minWidth: 0,
  flex: "0 1 auto",
};
const brandTitleStyle: CSSProperties = {
  fontSize: 14,
  fontWeight: 700,
  letterSpacing: "0.02em",
  color: "var(--text-primary)",
  whiteSpace: "nowrap",
};
const statusPillStyle: CSSProperties = {
  display: "inline-flex",
  alignItems: "center",
  gap: 6,
  height: 26,
  padding: "0 8px",
  borderRadius: 6,
  border: "1px solid var(--border-subtle)",
  background: "var(--bg-surface)",
  color: "var(--text-secondary)",
  fontSize: 11,
  fontWeight: 500,
  lineHeight: 1,
  whiteSpace: "nowrap",
};
const smallButtonStyle: CSSProperties = {
  height: 28,
  fontSize: 11,
  whiteSpace: "nowrap",
};
const smallIconButtonStyle: CSSProperties = {
  height: 28,
  width: 28,
};
const navTrackStyle: CSSProperties = {
  display: "flex",
  alignItems: "center",
  gap: 2,
  padding: 3,
  borderRadius: 10,
  border: "1px solid var(--border-subtle)",
  background: "var(--glass-track)",
  boxShadow: "inset 0 2px 6px rgba(0, 0, 0, 0.88)",
  overflowX: "hidden",
  minWidth: 0,
  flex: "1 1 auto",
};
const workerEditorStyle: CSSProperties = {
  display: "inline-flex",
  alignItems: "center",
  gap: 4,
  height: 28,
};
const workerCountStyle: CSSProperties = {
  minWidth: 22,
  textAlign: "center",
  fontSize: 11,
  fontWeight: 600,
  color: "var(--text-primary)",
  fontVariantNumeric: "tabular-nums",
};
function accentRowStyle(active: boolean): CSSProperties {
  return {
    display: "flex",
    alignItems: "center",
    justifyContent: "space-between",
    gap: 8,
    width: "100%",
    height: 28,
    padding: "0 8px",
    borderRadius: 6,
    border: "none",
    background: active
      ? "var(--accent-primary-subtle)"
      : "transparent",
    color: active ? "var(--text-primary)" : "var(--text-secondary)",
    fontFamily: "inherit",
    fontSize: 12,
    fontWeight: active ? 600 : 500,
    cursor: "pointer",
    textAlign: "left",
  };
}
function tabButtonStyle(active: boolean): CSSProperties {
  return {
    display: "inline-flex",
    alignItems: "center",
    gap: 6,
    height: 28,
    padding: "0 9px",
    borderRadius: 7,
    border: active ? "1px solid var(--border-accent)" : "1px solid transparent",
    background: active
      ? "linear-gradient(180deg, var(--accent-primary-subtle) 0%, rgba(36, 36, 40, 0.92) 100%)"
      : "transparent",
    boxShadow: active
      ? "inset 0 1px 0 rgba(255, 255, 255, 0.34), 0 2px 8px rgba(0, 0, 0, 0.55)"
      : "none",
    color: active ? "var(--text-primary)" : "var(--text-secondary)",
    fontFamily: "inherit",
    fontSize: 12,
    fontWeight: active ? 600 : 500,
    cursor: "pointer",
    whiteSpace: "nowrap",
    flex: "0 0 auto",
    transition: "background 120ms ease, color 120ms ease",
  };
}
function countBadgeStyle(color: string): CSSProperties {
  return {
    marginLeft: 2,
    minWidth: 16,
    height: 16,
    padding: "0 4px",
    borderRadius: 8,
    display: "inline-flex",
    alignItems: "center",
    justifyContent: "center",
    background: `color-mix(in srgb, ${color} 16%, transparent)`,
    border: `1px solid color-mix(in srgb, ${color} 30%, transparent)`,
    color,
    fontSize: 10,
    fontWeight: 600,
    lineHeight: 1,
    fontVariantNumeric: "tabular-nums",
    boxSizing: "border-box",
  };
}
const popoverSectionLabelStyle: CSSProperties = {
  fontSize: 10,
  fontWeight: 600,
  textTransform: "uppercase",
  letterSpacing: "0.05em",
  color: "var(--text-muted)",
  marginBottom: 6,
};
const popoverNoteStyle: CSSProperties = {
  marginTop: 10,
  fontSize: 10,
  color: "var(--text-muted)",
  lineHeight: 1.4,
};
const swatchStyle = (color: string): CSSProperties => ({
  width: 12,
  height: 12,
  borderRadius: 999,
  background: color,
  border: "1px solid var(--border-default)",
  flex: "0 0 auto",
});
export const TopHeader: FC<TopHeaderProps> = ({
  studioMode = "arena", onChangeStudioMode, createTab = "studio", onSelectCreateTab, execEnabled = true,
  activeTab,
  onSelectTab,
  campaignName,
  runnerState,
  isReplay,
  wsStatus,
  elapsedSecs,
  durationLimitSecs,
  activeWorkers,
  maxWorkers,
  hostCpuCores,
  crashCount,
  queueBuildingCount,
  accent,
  onChangeAccent,
  onOpenHelp,
  onOpenPalette,
  onToggleLogs,
  logsOpen,
  onReplayLoaded,
}) => {
  const [draftDuration, setDraftDuration] = useState<number>(() =>
    normalizeDuration(durationLimitSecs),
  );
  const [draftWorkers, setDraftWorkers] = useState<number>(() =>
    clampWorkers(maxWorkers, hostCpuCores),
  );
  const [history, setHistory] = useState<CampaignHistoryEntry[]>([]);
  const [historyLoading, setHistoryLoading] = useState(false);
  const [historyError, setHistoryError] = useState(false);
  const [replayLoadingId, setReplayLoadingId] = useState<string | null>(null);
  const [replayError, setReplayError] = useState(false);
  const [runnerBusy, setRunnerBusy] = useState(false);
  const [runnerError, setRunnerError] = useState(false);
  useEffect(() => {
    setDraftDuration(normalizeDuration(durationLimitSecs));
  }, [durationLimitSecs]);
  useEffect(() => {
    setDraftWorkers(clampWorkers(maxWorkers, hostCpuCores));
  }, [maxWorkers, hostCpuCores]);
  const loadHistory = useCallback(async () => {
    setHistoryLoading(true);
    setHistoryError(false);
    try {
      const payload = await fetchHistoryCampaigns();
      setHistory(parseHistory(payload));
    } catch {
      setHistoryError(true);
    } finally {
      setHistoryLoading(false);
    }
  }, []);
  useEffect(() => {
    void loadHistory();
  }, [loadHistory]);
  const handleLoadReplay = useCallback(
    async (campaignId: string) => {
      setReplayLoadingId(campaignId);
      setReplayError(false);
      try {
        const payload: unknown = await fetchCampaignReplay(campaignId);
        const body =
          isRecord(payload) && isRecord(payload.data) ? payload.data : payload;
        const record = isRecord(body) ? body : {};
        const candidate = record.snapshots ?? record.points;
        if (!Array.isArray(candidate) || candidate.length === 0) {
          throw new Error("Replay contains no points");
        }
        const points = candidate as unknown as LoadReplayPointsInput;
        await Promise.resolve(arenaWs.loadReplayPoints(points));
        onReplayLoaded?.(campaignId);
      } catch {
        setReplayError(true);
      } finally {
        setReplayLoadingId(null);
      }
    },
    [onReplayLoaded],
  );
  const normalizedRunnerState = String(runnerState).toLowerCase();
  const normalizedWsStatus = wsStatus.toLowerCase();
  const runnerLocked = isReplay || normalizedRunnerState === "replay";
  const isRunning =
    !runnerLocked &&
    (normalizedRunnerState === "running" ||
      normalizedRunnerState === "active");
  const isPaused = !runnerLocked && normalizedRunnerState === "paused";
  const configLocked = isRunning || isPaused || runnerLocked;
  const streamLive = normalizedWsStatus === "connected";
  const streamReconnecting =
    normalizedWsStatus === "reconnecting" ||
    normalizedWsStatus === "connecting";
  const streamLabel = streamLive
    ? "Stream: Live 5 Hz"
    : streamReconnecting
      ? "Stream: Reconnecting"
      : "Stream: Offline";
  const streamTone: DotTone = streamLive
    ? "ok"
    : streamReconnecting
      ? "warn"
      : "idle";
  const runnerLabel = isReplay
    ? "Replay"
    : isRunning
      ? "Running"
      : isPaused
        ? "Paused"
        : "Idle";
  const runnerTone: DotTone = isReplay
    ? "info"
    : isRunning
      ? "ok"
      : isPaused
        ? "warn"
        : "idle";
  const elapsedLabel = formatClock(elapsedSecs);
  const handleRunnerAction = useCallback(
    async (action: RunnerAction) => {
      setRunnerBusy(true);
      setRunnerError(false);
      try {
        if (action === "start") {
          const duration =
            draftDuration === 0 ? 0 : normalizeDuration(draftDuration);
          const workers = clampWorkers(draftWorkers, hostCpuCores);
          await startCampaign(duration, workers);
        } else if (action === "pause") {
          await pauseCampaign();
        } else if (action === "resume") {
          await resumeCampaign();
        } else {
          await stopCampaign();
        }
      } catch {
        setRunnerError(true);
      } finally {
        setRunnerBusy(false);
      }
    },
    [draftDuration, draftWorkers, hostCpuCores],
  );
  const bumpWorkers = useCallback(
    (delta: number) => {
      setDraftWorkers((prev) =>
        clampWorkers(prev + delta * WORKER_STEP, hostCpuCores),
      );
    },
    [hostCpuCores],
  );
  const canPause = isRunning && !runnerBusy;
  const canResume = isPaused && !runnerBusy;
  const canStop = (isRunning || isPaused) && !runnerBusy;
  const canStart = !configLocked && !runnerBusy;
  return (
    <header className="arena-surface-floating" style={headerStyle}>
      <div style={topRowStyle}>
        <div style={brandStyle}>
          <span style={brandTitleStyle}>{studioMode === "create" ? "STUDIO" : "ARENA"}</span>
          <div role="group" aria-label="Studio mode" className="arena-segment-group">
            <button type="button" aria-pressed={studioMode === "create"} onClick={() => onChangeStudioMode?.("create")} style={tabButtonStyle(studioMode === "create")}>
              Create
            </button>
            <button type="button" aria-pressed={studioMode === "arena"} onClick={() => onChangeStudioMode?.("arena")} style={tabButtonStyle(studioMode === "arena")}>
              Arena
            </button>
          </div>
          {!execEnabled && !isReplay ? (
            <span style={statusPillStyle}>
              <Lock size={11} /> Exec Locked
            </span>
          ) : null}
          <span style={statusPillStyle}>
            <StatusDot tone={runnerTone} />
            {runnerLabel}
          </span>
          <span style={statusPillStyle}>
            <StatusDot tone={streamTone} />
            {streamLabel}
          </span>
          <span style={statusPillStyle} className="font-mono-num">
            {elapsedLabel}
          </span>
          <span
            style={{
              ...statusPillStyle,
              maxWidth: 180,
              overflow: "hidden",
              textOverflow: "ellipsis",
            }}
            title={campaignName}
          >
            {campaignName || "No campaign"}
          </span>
        </div>
        <div style={{ marginLeft: "auto", display: "flex", alignItems: "center", gap: 6 }}>
          {activeWorkers}/{maxWorkers} workers
          {!configLocked ? (
            <div style={workerEditorStyle}>
              <TooltipHint content="Fewer workers">
                <IconButton
                  variant="soft"
                  size="1"
                  disabled={draftWorkers <= WORKER_MIN}
                  onClick={() => bumpWorkers(-1)}
                  style={smallIconButtonStyle}
                  aria-label="Fewer workers"
                >
                  <Minus size={12} />
                </IconButton>
              </TooltipHint>
              <span style={workerCountStyle}>{draftWorkers}</span>
              <TooltipHint content="More workers">
                <IconButton
                  variant="soft"
                  size="1"
                  disabled={draftWorkers >= Math.max(1, Math.floor(hostCpuCores))}
                  onClick={() => bumpWorkers(1)}
                  style={smallIconButtonStyle}
                  aria-label="More workers"
                >
                  <Plus size={12} />
                </IconButton>
              </TooltipHint>
            </div>
          ) : null}
          <Select.Root
            value={String(draftDuration)}
            onValueChange={(value) => setDraftDuration(Number(value))}
            disabled={configLocked}
          >
            <Select.Trigger
              variant="soft"
              style={{ ...smallButtonStyle, padding: "0 8px" }}
            />
            <Select.Content>
              {DURATION_OPTIONS.map((option) => (
                <Select.Item key={option.value} value={String(option.value)}>
                  {option.label}
                </Select.Item>
              ))}
            </Select.Content>
          </Select.Root>
          {canStart ? (
            <Button
              size="1"
              variant="solid"
              disabled={runnerBusy}
              onClick={() => void handleRunnerAction("start")}
              style={smallButtonStyle}
            >
              <Play size={12} />
              Start
            </Button>
          ) : null}
          {canPause ? (
            <Button
              size="1"
              variant="soft"
              disabled={runnerBusy}
              onClick={() => void handleRunnerAction("pause")}
              style={smallButtonStyle}
            >
              <PauseIcon size={12} />
              Pause
            </Button>
          ) : null}
          {canResume ? (
            <Button
              size="1"
              variant="soft"
              disabled={runnerBusy}
              onClick={() => void handleRunnerAction("resume")}
              style={smallButtonStyle}
            >
              <Play size={12} />
              Resume
            </Button>
          ) : null}
          {canStop ? (
            <Button
              size="1"
              color="red"
              variant="soft"
              disabled={runnerBusy}
              onClick={() => void handleRunnerAction("stop")}
              style={smallButtonStyle}
            >
              <Square size={12} />
              Stop
            </Button>
          ) : null}
          <Popover.Root>
            <Popover.Trigger>
              <IconButton
                variant="soft"
                size="1"
                style={smallIconButtonStyle}
                aria-label="Appearance"
              >
                <Palette size={14} />
              </IconButton>
            </Popover.Trigger>
            <Popover.Content
              className="arena-surface-elevated"
              sideOffset={8}
              style={{ padding: 12, width: 230 }}
            >
              <div style={popoverSectionLabelStyle}>Accent</div>
              <div style={{ display: "flex", flexDirection: "column", gap: 3 }}>
                {ACCENT_OPTIONS.map((option) => {
                  const active = accent === option.value;
                  return (
                    <button
                      key={option.value}
                      type="button"
                      style={accentRowStyle(active)}
                      onClick={() => onChangeAccent(option.value)}
                    >
                      <span style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
                        <span style={swatchStyle(option.swatch)} />
                        {option.label}
                      </span>
                      {active ? <Check size={14} /> : null}
                    </button>
                  );
                })}
              </div>
              <div style={popoverNoteStyle}>
                Obsidian frosted glass active
              </div>
            </Popover.Content>
          </Popover.Root>
          <DropdownMenu.Root
            onOpenChange={(open) => {
              if (open) {
                void loadHistory();
              }
            }}
          >
            <DropdownMenu.Trigger>
              <IconButton
                variant="soft"
                size="1"
                style={smallIconButtonStyle}
                aria-label="Campaign history"
              >
                <History size={14} />
              </IconButton>
            </DropdownMenu.Trigger>
            <DropdownMenu.Content
              className="arena-surface-elevated"
              sideOffset={8}
              style={{ minWidth: 220 }}
            >
              {historyLoading ? (
                <DropdownMenu.Item disabled>Loading history…</DropdownMenu.Item>
              ) : historyError ? (
                <DropdownMenu.Item disabled>Could not load history</DropdownMenu.Item>
              ) : history.length === 0 ? (
                <DropdownMenu.Item disabled>No past campaigns</DropdownMenu.Item>
              ) : (
                history.map((entry) => (
                  <DropdownMenu.Item
                    key={entry.id}
                    disabled={replayLoadingId === entry.id}
                    onSelect={() => void handleLoadReplay(entry.id)}
                  >
                    {replayLoadingId === entry.id
                      ? `Loading ${entry.name}…`
                      : entry.name}
                  </DropdownMenu.Item>
                ))
              )}
              {replayError ? (
                <DropdownMenu.Item disabled color="red">
                  Replay failed to load
                </DropdownMenu.Item>
              ) : null}
            </DropdownMenu.Content>
          </DropdownMenu.Root>
          {onOpenPalette ? (
            <TooltipHint content="Command palette (Ctrl+K or /)">
              <button
                type="button"
                className="arena-glass-pill"
                onClick={onOpenPalette}
                aria-label="Open command palette"
                style={{
                  display: "inline-flex",
                  alignItems: "center",
                  gap: 4,
                  height: 28,
                  padding: "0 8px",
                  borderRadius: 8,
                  border: "1px solid var(--border-subtle)",
                  background: "var(--bg-surface)",
                  color: "var(--text-secondary)",
                  fontSize: 11,
                  fontFamily: "monospace",
                  cursor: "pointer",
                  whiteSpace: "nowrap",
                }}
              >
                ⌘K
              </button>
            </TooltipHint>
          ) : null}
          <TooltipHint content={logsOpen ? "Hide logs" : "Show logs"}>
            <IconButton
              variant="soft"
              size="1"
              style={smallIconButtonStyle}
              onClick={onToggleLogs}
              aria-label={logsOpen ? "Hide logs" : "Show logs"}
            >
              <Terminal size={14} />
            </IconButton>
          </TooltipHint>
          <TooltipHint content="Help">
            <IconButton
              variant="soft"
              size="1"
              style={smallIconButtonStyle}
              onClick={onOpenHelp}
              aria-label="Help"
            >
              <HelpCircle size={14} />
            </IconButton>
          </TooltipHint>
        </div>
      </div>
      <nav style={navTrackStyle} aria-label="Primary navigation">
        {studioMode === "create" ? (
          <>
          {CREATE_NAV_ITEMS.map((item) => (
                    <button
                      key={item.id}
                      type="button"
                      aria-pressed={createTab === item.id}
                      style={tabButtonStyle(createTab === item.id)}
                      onClick={() => onSelectCreateTab?.(item.id)}
                    >
                      <item.icon size={13} /> {item.label}
                    </button>
                  ))}
          </>
        ) : (
          <>
          {NAV_ITEMS.map((item) => {
          const active = activeTab === item.id;
          const Icon = item.icon;
          const badge =
            item.id === "crashes"
              ? crashCount
              : item.id === "queue"
                ? queueBuildingCount
                : 0;
          return (
            <button
              key={item.id}
              type="button"
              style={tabButtonStyle(active)}
              onClick={() => onSelectTab(item.id)}
              aria-current={active ? "page" : undefined}
            >
              <Icon size={14} />
              {item.label}
              {badge > 0 ? (
                <span
                  style={countBadgeStyle(
                    item.id === "crashes"
                      ? "var(--status-err)"
                      : "var(--status-warn)",
                  )}
                >
                  {formatBadgeCount(badge)}
                </span>
              ) : null}
            </button>
          );
        })}
          </>
        )}
      </nav>
      {runnerError ? (
        <span
          role="status"
          style={{
            position: "absolute",
            left: 12,
            bottom: -9999,
            width: 1,
            height: 1,
            overflow: "hidden",
          }}
        >
          Runner action failed
        </span>
      ) : null}
    </header>
  );
};
export default TopHeader;