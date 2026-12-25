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
import { LiquiGlass } from "@liqui-design/glass";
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
  type LucideIcon,
} from "lucide-react";

import { fetchCampaignReplay } from "../lib/api";
import type { TabId } from "../lib/glossary";
import { arenaWs } from "../lib/wsClient";
import { StatusDot, TooltipHint } from "./primitives";

export type SurfaceMode = "glass" | "oled";
export type AccentPreset = "crimson" | "oled" | "blue" | "amber";

type CampaignState = string;

export interface TopHeaderProps {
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
  onChangeSurface: (s: SurfaceMode) => void;
  onChangeAccent: (a: AccentPreset) => void;
  onOpenHelp: () => void;
  onToggleLogs: () => void;
  logsOpen: boolean;
  onReplayLoaded?: (campaignId: string) => void;
}

type DotTone = "ok" | "warn" | "err" | "info" | "idle";
type RunnerAction = "start" | "pause" | "resume" | "stop";

interface RunnerStartConfig {
  durationLimitSecs: number;
  maxWorkers: number;
}

interface RunnerBridge {
  startCampaign?: (config: RunnerStartConfig) => unknown;
  startRun?: (config: RunnerStartConfig) => unknown;
  start?: (config: RunnerStartConfig) => unknown;
  pauseCampaign?: () => unknown;
  pauseRun?: () => unknown;
  pause?: () => unknown;
  resumeCampaign?: () => unknown;
  resumeRun?: () => unknown;
  resume?: () => unknown;
  stopCampaign?: () => unknown;
  stopRun?: () => unknown;
  stop?: () => unknown;
  send?: (message: Record<string, unknown>) => unknown;
}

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
}[] = [
  { value: "crimson", label: "Crimson" },
  { value: "oled", label: "OLED" },
  { value: "blue", label: "Blue" },
  { value: "amber", label: "Amber" },
];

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
  return Math.min(Math.max(1, safeCores), Math.max(1, safeWorkers));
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

function segmentedButtonStyle(active: boolean): CSSProperties {
  return {
    flex: "1 1 0%",
    height: 26,
    padding: "0 10px",
    borderRadius: 6,
    border: active
      ? "1px solid var(--accent-primary)"
      : "1px solid var(--border-subtle)",
    background: active
      ? "var(--accent-primary-subtle)"
      : "var(--bg-surface)",
    color: active ? "var(--text-primary)" : "var(--text-secondary)",
    fontFamily: "inherit",
    fontSize: 11,
    fontWeight: active ? 600 : 500,
    cursor: "pointer",
    whiteSpace: "nowrap",
  };
}

function accentRowStyle(active: boolean): CSSProperties {
  return {
    display: "flex",
    alignItems: "center",
    justifyContent: "space-between",
    gap: 8,
    width: "100%",
    height: 26,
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
    height: 32,
    padding: "0 10px",
    borderRadius: 6,
    border: "none",
    borderBottom: active
      ? "2px solid var(--accent-primary)"
      : "2px solid transparent",
    background: active
      ? "var(--accent-primary-subtle)"
      : "transparent",
    color: active ? "var(--text-primary)" : "var(--text-secondary)",
    fontFamily: "inherit",
    fontSize: 12,
    fontWeight: active ? 600 : 500,
    cursor: "pointer",
    whiteSpace: "nowrap",
    flex: "0 0 auto",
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

export const TopHeader: FC<TopHeaderProps> = ({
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
  surface,
  accent,
  onChangeSurface,
  onChangeAccent,
  onOpenHelp,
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
      const response = await fetch("/api/campaigns?limit=30", {
        method: "GET",
        headers: { Accept: "application/json" },
        credentials: "same-origin",
      });
      if (!response.ok) {
        throw new Error("Campaign history request failed");
      }
      const payload: unknown = await response.json();
      setHistory(parseHistory(payload));
    } catch {
      setHistoryError(true);
    } finally {
      setHistoryLoading(false);
    }
  }, []);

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
  const streamHelpKey = streamLive
    ? "stream_live"
    : streamReconnecting
      ? "stream_reconnecting"
      : "stream_offline";
  const streamTone: DotTone = streamLive
    ? "ok"
    : streamReconnecting
      ? "warn"
      : "err";

  const runnerLabel = runnerLocked
    ? "Runner: Replay"
    : isRunning
      ? `Runner: Running ${activeWorkers}/${hostCpuCores}c`
      : isPaused
        ? "Runner: Paused"
        : "Runner: Idle";
  const runnerHelpKey = runnerLocked
    ? "runner_replay"
    : isRunning
      ? "runner_running"
      : isPaused
        ? "runner_paused"
        : "runner_idle";
  const runnerTone: DotTone = runnerLocked
    ? "info"
    : isRunning
      ? "ok"
      : isPaused
        ? "warn"
        : "idle";

  const handleRunnerAction = useCallback(
    async (action: RunnerAction) => {
      if (runnerLocked) {
        return;
      }

      const bridge = arenaWs as unknown as RunnerBridge;
      const config: RunnerStartConfig = {
        durationLimitSecs: draftDuration,
        maxWorkers: draftWorkers,
      };

      try {
        if (action === "start") {
          if (bridge.startCampaign) {
            await bridge.startCampaign(config);
          } else if (bridge.startRun) {
            await bridge.startRun(config);
          } else if (bridge.start) {
            await bridge.start(config);
          } else if (bridge.send) {
            await bridge.send({
              type: "start",
              duration_limit_secs: draftDuration,
              max_workers: draftWorkers,
            });
          }
          return;
        }

        if (action === "pause") {
          if (bridge.pauseCampaign) {
            await bridge.pauseCampaign();
          } else if (bridge.pauseRun) {
            await bridge.pauseRun();
          } else if (bridge.pause) {
            await bridge.pause();
          } else if (bridge.send) {
            await bridge.send({ type: "pause" });
          }
          return;
        }

        if (action === "resume") {
          if (bridge.resumeCampaign) {
            await bridge.resumeCampaign();
          } else if (bridge.resumeRun) {
            await bridge.resumeRun();
          } else if (bridge.resume) {
            await bridge.resume();
          } else if (bridge.send) {
            await bridge.send({ type: "resume" });
          }
          return;
        }

        if (bridge.stopCampaign) {
          await bridge.stopCampaign();
        } else if (bridge.stopRun) {
          await bridge.stopRun();
        } else if (bridge.stop) {
          await bridge.stop();
        } else if (bridge.send) {
          await bridge.send({ type: "stop" });
        }
      } catch {
        return;
      }
    },
    [draftDuration, draftWorkers, runnerLocked],
  );

  const adjustWorkers = (delta: number) => {
    setDraftWorkers((current) =>
      clampWorkers(current + delta, hostCpuCores),
    );
  };

  const renderNavBadge = (item: NavItem) => {
    if (item.id === "queue" && queueBuildingCount > 0) {
      return (
        <span
          className="font-mono-num"
          style={countBadgeStyle("var(--chart-warn)")}
        >
          {formatBadgeCount(queueBuildingCount)}
        </span>
      );
    }
    if (item.id === "crashes" && crashCount > 0) {
      return (
        <span
          className="font-mono-num"
          style={countBadgeStyle("var(--status-err)")}
        >
          {formatBadgeCount(crashCount)}
        </span>
      );
    }
    return null;
  };

  return (
    <header
      style={{
        position: "sticky",
        top: 0,
        zIndex: 30,
        display: "grid",
        gridTemplateRows: "48px 40px",
        width: "100%",
        height: 92,
        maxHeight: 92,
        boxSizing: "border-box",
        padding: "0 12px 3px",
        borderBottom: "1px solid var(--border-subtle)",
        background:
          surface === "glass"
            ? "color-mix(in srgb, var(--bg-surface) 88%, transparent)"
            : "var(--bg-canvas)",
        backdropFilter: surface === "glass" ? "blur(16px)" : "none",
        color: "var(--text-primary)",
        overflow: "hidden",
      }}
    >
      <div
        style={{
          display: "flex",
          alignItems: "center",
          height: 48,
          gap: 10,
          minWidth: 0,
          whiteSpace: "nowrap",
        }}
      >
        <div
          style={{
            display: "flex",
            alignItems: "center",
            flex: "1 1 190px",
            minWidth: 120,
            gap: 6,
            overflow: "hidden",
          }}
        >
          <span
            aria-hidden="true"
            style={{
              width: 8,
              height: 8,
              flex: "0 0 auto",
              borderRadius: 2,
              background: "var(--accent-primary)",
            }}
          />
          <span
            style={{
              fontSize: 14,
              fontWeight: 700,
              letterSpacing: "-0.01em",
              flex: "0 0 auto",
            }}
          >
            FuzzerLLM
          </span>
          <span
            aria-hidden="true"
            style={{ color: "var(--text-muted)", fontSize: 13 }}
          >
            /
          </span>
          <span
            style={{
              color: "var(--text-secondary)",
              fontSize: 13,
              fontWeight: 500,
              flex: "0 0 auto",
            }}
          >
            Arena
          </span>
          {campaignName ? (
            <span
              title={campaignName}
              style={{
                minWidth: 0,
                maxWidth: 220,
                marginLeft: 4,
                paddingLeft: 8,
                borderLeft: "1px solid var(--border-subtle)",
                color: "var(--text-secondary)",
                fontSize: 11,
                overflow: "hidden",
                textOverflow: "ellipsis",
                whiteSpace: "nowrap",
              }}
            >
              {campaignName}
            </span>
          ) : null}
        </div>

        <div
          aria-label="Stream and runner status"
          style={{
            display: "flex",
            alignItems: "center",
            gap: 6,
            flex: "0 0 auto",
          }}
        >
          <TooltipHint helpKey={streamHelpKey}>
            <div style={statusPillStyle}>
              <StatusDot tone={streamTone} pulse={streamLive} />
              <span>{streamLabel}</span>
            </div>
          </TooltipHint>
          <TooltipHint helpKey={runnerHelpKey}>
            <div style={statusPillStyle}>
              <StatusDot tone={runnerTone} pulse={isRunning} />
              <span
                className={isRunning ? "font-mono-num" : undefined}
                style={
                  isRunning
                    ? { fontVariantNumeric: "tabular-nums" }
                    : undefined
                }
              >
                {runnerLabel}
              </span>
            </div>
          </TooltipHint>
        </div>

        <div
          aria-label="Runner controls"
          style={{
            display: "flex",
            alignItems: "center",
            flex: "0 0 auto",
            gap: 6,
          }}
        >
          <span
            className="font-mono-num"
            title="Elapsed time"
            style={{
              minWidth: 60,
              color: "var(--text-primary)",
              fontSize: 12,
              fontWeight: 600,
              fontVariantNumeric: "tabular-nums",
              textAlign: "center",
            }}
          >
            {formatClock(elapsedSecs)}
          </span>

          <Select.Root
            value={String(draftDuration)}
            onValueChange={(value) => setDraftDuration(Number(value))}
            disabled={configLocked}
          >
            <Select.Trigger
              aria-label="Campaign duration"
              variant="surface"
              style={{ ...smallButtonStyle, minWidth: 72 }}
            />
            <Select.Content position="popper" sideOffset={4}>
              {DURATION_OPTIONS.map((option) => (
                <Select.Item key={option.value} value={String(option.value)}>
                  {option.label}
                </Select.Item>
              ))}
            </Select.Content>
          </Select.Root>

          <div
            style={{
              display: "flex",
              alignItems: "center",
              height: 28,
              border: "1px solid var(--border-subtle)",
              borderRadius: 6,
              background: "var(--bg-surface)",
              overflow: "hidden",
            }}
          >
            <IconButton
              size="1"
              variant="ghost"
              radius="none"
              aria-label="Decrease worker cores"
              disabled={configLocked || draftWorkers <= 1}
              onClick={() => adjustWorkers(-1)}
            >
              <Minus size={12} strokeWidth={2} />
            </IconButton>
            <span
              className="font-mono-num"
              style={{
                minWidth: 30,
                color: "var(--text-primary)",
                fontSize: 11,
                fontVariantNumeric: "tabular-nums",
                textAlign: "center",
              }}
            >
              {draftWorkers}c
            </span>
            <IconButton
              size="1"
              variant="ghost"
              radius="none"
              aria-label="Increase worker cores"
              disabled={
                configLocked ||
                draftWorkers >= Math.max(1, Math.floor(hostCpuCores))
              }
              onClick={() => adjustWorkers(1)}
            >
              <Plus size={12} strokeWidth={2} />
            </IconButton>
          </div>

          {isRunning ? (
            <>
              <Button
                size="1"
                variant="soft"
                disabled={runnerLocked}
                onClick={() => {
                  void handleRunnerAction("pause");
                }}
                style={smallButtonStyle}
              >
                <PauseIcon size={13} strokeWidth={2} />
                Pause
              </Button>
              <Button
                size="1"
                variant="soft"
                color="red"
                disabled={runnerLocked}
                onClick={() => {
                  void handleRunnerAction("stop");
                }}
                style={smallButtonStyle}
              >
                <Square size={12} strokeWidth={2} />
                Stop
              </Button>
            </>
          ) : isPaused ? (
            <>
              <Button
                size="1"
                variant="solid"
                disabled={runnerLocked}
                onClick={() => {
                  void handleRunnerAction("resume");
                }}
                style={smallButtonStyle}
              >
                <Play size={13} strokeWidth={2} />
                Resume
              </Button>
              <Button
                size="1"
                variant="soft"
                color="red"
                disabled={runnerLocked}
                onClick={() => {
                  void handleRunnerAction("stop");
                }}
                style={smallButtonStyle}
              >
                <Square size={12} strokeWidth={2} />
                Stop
              </Button>
            </>
          ) : (
            <Button
              size="1"
              variant="solid"
              disabled={runnerLocked}
              onClick={() => {
                void handleRunnerAction("start");
              }}
              style={smallButtonStyle}
            >
              <Play size={13} strokeWidth={2} />
              Start
            </Button>
          )}
        </div>

        <div
          aria-label="Utility controls"
          style={{
            display: "flex",
            alignItems: "center",
            flex: "0 0 auto",
            gap: 6,
            marginLeft: "auto",
          }}
        >
          <DropdownMenu.Root
            onOpenChange={(open) => {
              if (open && history.length === 0 && !historyLoading) {
                void loadHistory();
              }
            }}
          >
            <DropdownMenu.Trigger>
              <IconButton
                size="1"
                variant="soft"
                aria-label="Load campaign replay"
                title="History replay"
                style={smallIconButtonStyle}
              >
                <History size={13} strokeWidth={1.8} />
              </IconButton>
            </DropdownMenu.Trigger>
            <DropdownMenu.Content
              align="end"
              sideOffset={4}
              style={{ minWidth: 220, maxWidth: 300 }}
            >
              <DropdownMenu.Label style={{ fontSize: 11 }}>
                History Replay
              </DropdownMenu.Label>
              <DropdownMenu.Separator />
              {historyLoading ? (
                <DropdownMenu.Item disabled>
                  Loading campaigns
                </DropdownMenu.Item>
              ) : historyError ? (
                <DropdownMenu.Item disabled>
                  History unavailable
                </DropdownMenu.Item>
              ) : history.length === 0 ? (
                <DropdownMenu.Item disabled>
                  No past campaigns
                </DropdownMenu.Item>
              ) : (
                history.map((entry) => (
                  <DropdownMenu.Item
                    key={entry.id}
                    disabled={replayLoadingId !== null}
                    onSelect={() => {
                      void handleLoadReplay(entry.id);
                    }}
                  >
                    <span
                      style={{
                        minWidth: 0,
                        flex: "1 1 auto",
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                        whiteSpace: "nowrap",
                      }}
                    >
                      {entry.name}
                    </span>
                    {replayLoadingId === entry.id ? (
                      <span
                        style={{
                          flex: "0 0 auto",
                          color: "var(--text-muted)",
                          fontSize: 11,
                        }}
                      >
                        Loading
                      </span>
                    ) : null}
                  </DropdownMenu.Item>
                ))
              )}
              {replayError ? (
                <>
                  <DropdownMenu.Separator />
                  <DropdownMenu.Item disabled>
                    Replay failed to load
                  </DropdownMenu.Item>
                </>
              ) : null}
            </DropdownMenu.Content>
          </DropdownMenu.Root>

          <Popover.Root>
            <Popover.Trigger>
              <IconButton
                size="1"
                variant="soft"
                aria-label="Appearance settings"
                title="Appearance"
                style={smallIconButtonStyle}
              >
                <Palette size={13} strokeWidth={1.8} />
              </IconButton>
            </Popover.Trigger>
            <Popover.Content
              align="end"
              sideOffset={4}
              style={{ width: 220, padding: 10 }}
            >
              <div style={popoverSectionLabelStyle}>Surface Mode</div>
              <div
                style={{
                  display: "flex",
                  gap: 6,
                  marginBottom: 12,
                }}
              >
                <button
                  type="button"
                  aria-pressed={surface === "glass"}
                  onClick={() => onChangeSurface("glass")}
                  style={segmentedButtonStyle(surface === "glass")}
                >
                  Glass
                </button>
                <button
                  type="button"
                  aria-pressed={surface === "oled"}
                  onClick={() => onChangeSurface("oled")}
                  style={segmentedButtonStyle(surface === "oled")}
                >
                  Solid OLED
                </button>
              </div>
              <div style={popoverSectionLabelStyle}>Accent</div>
              <div
                style={{
                  display: "flex",
                  flexDirection: "column",
                  gap: 2,
                }}
              >
                {ACCENT_OPTIONS.map((option) => (
                  <button
                    key={option.value}
                    type="button"
                    aria-pressed={accent === option.value}
                    onClick={() => onChangeAccent(option.value)}
                    style={accentRowStyle(accent === option.value)}
                  >
                    <span>{option.label}</span>
                    {accent === option.value ? (
                      <Check
                        size={12}
                        strokeWidth={2.2}
                        aria-hidden="true"
                        style={{ color: "var(--accent-primary)" }}
                      />
                    ) : null}
                  </button>
                ))}
              </div>
            </Popover.Content>
          </Popover.Root>

          <Button
            size="1"
            variant={logsOpen ? "solid" : "soft"}
            aria-pressed={logsOpen}
            onClick={onToggleLogs}
            style={smallButtonStyle}
          >
            <Terminal size={13} strokeWidth={1.8} />
            Logs
          </Button>

          <IconButton
            size="1"
            variant="soft"
            aria-label="Open glossary and shortcuts"
            title="Help"
            onClick={onOpenHelp}
            style={smallIconButtonStyle}
          >
            <HelpCircle size={13} strokeWidth={1.8} />
          </IconButton>
        </div>
      </div>

      <div
        style={{
          display: "flex",
          alignItems: "center",
          height: 40,
          minWidth: 0,
        }}
      >
        <LiquiGlass
          material={surface === "glass" ? "frost" : "clear"}
          finish="prism"
          radius={10}
          frost={0.65}
          specular={0.28}
          hairline={0.16}
        >
          <nav
            aria-label="Workspace navigation"
            style={{
              display: "flex",
              alignItems: "center",
              height: 38,
              gap: 2,
              padding: "0 6px",
              borderRadius: 10,
              border: "1px solid var(--border-subtle)",
              boxSizing: "border-box",
              overflowX: "auto",
              whiteSpace: "nowrap",
            }}
          >
            {NAV_ITEMS.map((item) => {
              const active = item.id === activeTab;
              const Icon = item.icon;
              return (
                <button
                  key={item.id}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  onClick={() => onSelectTab(item.id)}
                  style={tabButtonStyle(active)}
                >
                  <Icon
                    size={13}
                    strokeWidth={1.8}
                    aria-hidden="true"
                    style={{ flex: "0 0 auto" }}
                  />
                  <span>{item.label}</span>
                  {renderNavBadge(item)}
                </button>
              );
            })}
          </nav>
        </LiquiGlass>
      </div>
    </header>
  );
};

export default TopHeader;
