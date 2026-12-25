import React, { useEffect, useState } from "react";
import {
  startCampaign,
  pauseCampaign,
  resumeCampaign,
  stopCampaign,
  scaleWorkers,
  fetchHistoryCampaigns,
  fetchCampaignReplay,
  campaignExportUrl,
} from "../lib/api";
import { arenaWs } from "../lib/wsClient";
import type { CampaignState } from "../types/protocol";

const DURATION_PRESETS: { label: string; value: number }[] = [
  { label: "5m", value: 300 },
  { label: "10m", value: 600 },
  { label: "30m", value: 1800 },
  { label: "1h", value: 3600 },
  { label: "∞ INFINITE", value: 0 },
];

const STATUS_META: Record<
  CampaignState,
  { label: string; dot: string; text: string; ring: string }
> = {
  idle: { label: "IDLE", dot: "bg-gray-500", text: "text-gray-400", ring: "ring-gray-500/40" },
  running: { label: "LIVE", dot: "bg-[#ff1e38]", text: "text-[#ff1e38]", ring: "ring-[#ff1e38]/50" },
  paused: { label: "PAUSED", dot: "bg-amber-500", text: "text-amber-400", ring: "ring-amber-500/50" },
  stopping: { label: "STOPPING", dot: "bg-amber-500", text: "text-amber-400", ring: "ring-amber-500/50" },
  completed: { label: "COMPLETED", dot: "bg-emerald-500", text: "text-emerald-400", ring: "ring-emerald-500/50" },
  replaying: { label: "REPLAY", dot: "bg-cyan-400", text: "text-cyan-400", ring: "ring-cyan-400/50" },
};

function pad(n: number, width = 2): string {
  return String(n).padStart(width, "0");
}

function formatClock(totalSeconds: number): string {
  const safe = Number.isFinite(totalSeconds) && totalSeconds > 0 ? Math.floor(totalSeconds) : 0;
  const h = Math.floor(safe / 3600);
  const m = Math.floor((safe % 3600) / 60);
  const s = safe % 60;
  return `${pad(h)}:${pad(m)}:${pad(s)}`;
}

function durationLabelFor(value: number): string {
  const match = DURATION_PRESETS.find((p) => p.value === value);
  return match ? match.label : "∞ INFINITE";
}

export interface TopBarProps {
  campaignName: string;
  campaignState: CampaignState;
  isReplay: boolean;
  wsStatus: string;
  elapsedSecs: number;
  durationLimitSecs: number;
  activeWorkers: number;
  maxWorkers: number;
  onReplayLoaded?: (campaignId: string) => void;
}

export const TopBar: React.FC<TopBarProps> = ({
  campaignName,
  campaignState,
  isReplay,
  wsStatus,
  elapsedSecs,
  durationLimitSecs,
  activeWorkers,
  maxWorkers,
  onReplayLoaded,
}) => {
  const [workers, setWorkers] = useState<number>(activeWorkers);
  const [durationValue, setDurationValue] = useState<number>(durationLimitSecs);
  const [historyOpen, setHistoryOpen] = useState<boolean>(false);
  const [history, setHistory] = useState<
    { id: string; name: string; created_at: string }[]
  >([]);
  const [historyLoading, setHistoryLoading] = useState<boolean>(false);
  const [historyError, setHistoryError] = useState<string | null>(null);
  const [busy, setBusy] = useState<Record<string, boolean>>({});

  useEffect(() => {
    setWorkers(activeWorkers);
  }, [activeWorkers]);

  useEffect(() => {
    setDurationValue(durationLimitSecs);
  }, [durationLimitSecs]);

  useEffect(() => {
    if (historyOpen) {
      let active = true;
      setHistoryLoading(true);
      setHistoryError(null);
      fetchHistoryCampaigns()
        .then((rows) => {
          if (!active) return;
          const normalized = (Array.isArray(rows) ? rows : []).map((row: any) => ({
            id: row.id ?? row.campaign_id ?? "",
            name: row.name ?? row.campaign_name ?? row.campaign_id ?? "untitled",
            created_at: row.created_at ?? row.started_at ?? (typeof row.started_at_ms === "number" ? new Date(row.started_at_ms).toLocaleString() : ""),
          }));
          setHistory(normalized);
        })
        .catch((err: unknown) => {
          if (!active) return;
          setHistoryError(err instanceof Error ? err.message : "Failed to load history");
        })
        .finally(() => {
          if (active) setHistoryLoading(false);
        });
      return () => {
        active = false;
      };
    }
    setHistory([]);
  }, [historyOpen]);

  const isControlled = isReplay || campaignState === "replaying";

  const guard = (key: string, condition: boolean) => {
    if (busy[key]) return;
    setBusy((prev) => ({ ...prev, [key]: true }));
    Promise.resolve()
      .finally(() => {
        setTimeout(() => {
          setBusy((prev) => {
            const next = { ...prev };
            delete next[key];
            return next;
          });
        }, 120);
      });
  };

  const handleStart = () => {
    guard("start", false);
    void startCampaign(durationValue, workers)
      .catch(() => undefined);
  };

  const handlePause = () => {
    guard("pause", false);
    void pauseCampaign().catch(() => undefined);
  };

  const handleResume = () => {
    guard("resume", false);
    void resumeCampaign().catch(() => undefined);
  };

  const handleStop = () => {
    guard("stop", false);
    void stopCampaign().catch(() => undefined);
  };

  const handleScale = (next: number) => {
    const clamped = Math.min(maxWorkers, Math.max(1, next));
    setWorkers(clamped);
    if (isControlled) return;
    void scaleWorkers(clamped).catch(() => undefined);
  };

  const handleSelectHistory = async (id: string) => {
    setHistoryOpen(false);
    setBusy((prev) => ({ ...prev, replay: true }));
    try {
      const campaign = await fetchCampaignReplay(id);
      const pts = Array.isArray(campaign.snapshots) && campaign.snapshots.length > 0 ? campaign.snapshots : (Array.isArray(campaign.points) ? campaign.points : []);
      arenaWs.loadReplayPoints(pts);
      onReplayLoaded?.(id);
    } catch {
      /* ignore replay load failures */
    } finally {
      setBusy((prev) => {
        const next = { ...prev };
        delete next.replay;
        return next;
      });
    }
  };

  const status = STATUS_META[campaignState] ?? STATUS_META.idle;
  const wsConnected = wsStatus === "connected";

  return (
    <div className="flex items-center justify-between gap-4 w-full border-b border-[#ff1e38]/30 bg-black/90 backdrop-blur px-4 py-2">
      {/* Left: wordmark + status + ws */}
      <div className="flex items-center gap-4 min-w-0">
        <div className="flex items-baseline gap-2 select-none">
          <span className="font-extrabold tracking-[0.22em] text-[#ff1e38] text-sm leading-none">
            FUZZERLLM
          </span>
          <span className="text-gray-600 text-xs leading-none">//</span>
          <span className="font-extrabold tracking-[0.32em] text-white text-sm leading-none">
            ARENA
          </span>
        </div>

        <div className="flex items-center gap-2 min-w-0">
          <span className="hidden sm:inline-block truncate text-gray-300 text-sm font-medium max-w-[14rem]">
            {campaignName}
          </span>
          <span
            className={`inline-flex items-center gap-2 px-2 py-0.5 rounded ring-1 ${status.ring} ${status.text} uppercase tracking-widest text-[10px] font-bold`}
          >
            <span
              className={`inline-block h-1.5 w-1.5 rounded-full ${status.dot} ${
                campaignState === "running" ? "animate-pulse" : ""
              }`}
            />
            {status.label}
          </span>
        </div>

        <div className="hidden md:flex items-center gap-1.5" title={`WS: ${wsStatus}`}>
          <span
            className={`inline-block h-2 w-2 rounded-full ${
              wsConnected ? "bg-emerald-400" : "bg-amber-400"
            }`}
          />
          <span className="text-[10px] uppercase tracking-widest text-gray-500">
            {wsStatus}
          </span>
        </div>
      </div>

      {/* Center: clock + duration + concurrency */}
      <div className="flex items-center gap-4">
        <div className="flex items-center gap-3">
          <div className="font-mono text-xl text-white tabular-nums tracking-wide">
            {formatClock(elapsedSecs)}
          </div>
          <div className="flex items-center gap-1.5">
            <span className="text-[10px] uppercase tracking-widest text-gray-500">
              Duration
            </span>
            <div className="flex items-center gap-0.1 bg-white/5 ring-1 ring-white/10 rounded px-1.5 py-0.5">
              {DURATION_PRESETS.map((p) => {
                const selected = durationValue === p.value;
                return (
                  <button
                    key={p.label}
                    type="button"
                    aria-pressed={selected}
                    onClick={() => {
                      if (isControlled) return;
                      setDurationValue(p.value);
                    }}
                    disabled={isControlled}
                    className={`px-1.5 py-0.5 rounded text-[11px] font-medium transition-colors ${
                      selected
                        ? "bg-[#ff1e38] text-white"
                        : "text-gray-400 hover:text-white hover:bg-white/10 disabled:opacity-40 disabled:hover:text-gray-400"
                    }`}
                  >
                    {p.label}
                  </button>
                );
              })}
            </div>
          </div>
        </div>

        <div className="flex items-center gap-2.5">
          <span className="text-[10px] uppercase tracking-widest text-gray-500 hidden sm:block">
            Concurrency
          </span>
          <input
            type="range"
            min={1}
            max={Math.max(1, maxWorkers)}
            step={1}
            value={workers}
            onChange={(e) => handleScale(Number(e.target.value))}
            disabled={isControlled}
            className="w-24 sm:w-32 h-1 bg-white/10 rounded appearance-none cursor-pointer disabled:opacity-40 [&::-webkit-slider-thumb]:appearance-none [&::-webkit-slider-thumb]:h-3 [&::-webkit-slider-thumb]:w-3 [&::-webkit-slider-thumb]:rounded [&::-webkit-slider-thumb]:bg-[#ff1e38] [&::-webkit-slider-thumb]:cursor-pointer [&::-moz-range-thumb]:h-3 [&::-moz-range-thumb]:w-3 [&::-moz-range-thumb]:rounded [&::-moz-range-thumb]:border-0 [&::-moz-range-thumb]:bg-[#ff1e38] [&::-moz-range-thumb]:cursor-pointer"
            aria-label="Worker concurrency"
          />
          <span className="font-mono text-sm text-white tabular-nums min-w-[2.5rem] text-center">
            {workers}
            <span className="text-gray-600">/{maxWorkers}</span>
          </span>
        </div>
      </div>

      {/* Right: controls + history */}
      <div className="flex items-center gap-2">
        <div className="flex items-center gap-1">
          <button
            type="button"
            onClick={handleStart}
            disabled={isControlled || busy.start}
            className="px-2.5 py-1 rounded text-xs font-bold uppercase tracking-wide text-black bg-[#ff1e38] hover:bg-[#ff3850] disabled:opacity-30 disabled:cursor-not-allowed transition-colors"
          >
            Start
          </button>
          <button
            type="button"
            onClick={handlePause}
            disabled={isControlled || busy.pause}
            className="px-2.5 py-1 rounded text-xs font-bold uppercase tracking-wide text-gray-200 bg-white/10 hover:bg-white/20 disabled:opacity-30 disabled:cursor-not-allowed transition-colors"
          >
            Pause
          </button>
          <button
            type="button"
            onClick={handleResume}
            disabled={isControlled || busy.resume}
            className="px-2.5 py-1 rounded text-xs font-bold uppercase tracking-wide text-gray-200 bg-white/10 hover:bg-white/20 disabled:opacity-30 disabled:cursor-not-allowed transition-colors"
          >
            Resume
          </button>
          <button
            type="button"
            onClick={handleStop}
            disabled={isControlled || busy.stop}
            className="px-2.5 py-1 rounded text-xs font-bold uppercase tracking-wide text-white bg-red-700 hover:bg-red-600 disabled:opacity-30 disabled:cursor-not-allowed transition-colors"
          >
            Kill
          </button>
        </div>

        <div className="relative">
          <button
            type="button"
            onClick={() => setHistoryOpen((open) => !open)}
            disabled={busy.replay}
            className="px-2.5 py-1 rounded text-xs font-bold uppercase tracking-wide text-gray-200 bg-white/10 hover:bg-white/20 disabled:opacity-30 disabled:cursor-not-allowed transition-colors"
          >
            {busy.replay ? "Loading…" : "History / Replay"}
          </button>

          {historyOpen && (
            <div className="absolute right-0 mt-2 w-72 rounded border border-white/15 bg-black/95 backdrop-blur ring-1 ring-white/10 shadow-2xl z-50 overflow-hidden">
              <div className="px-3 py-2 border-b border-white/10 flex items-center justify-between">
                <span className="text-[10px] uppercase tracking-widest text-gray-400 font-bold">
                  Past Campaigns
                </span>
                {historyLoading && (
                  <span className="text-[10px] text-gray-500">Loading…</span>
                )}
              </div>

              {historyError && (
                <div className="px-3 py-2 text-xs text-red-400 border-b border-white/10">
                  {historyError}
                </div>
              )}

              {!historyLoading && !historyError && history.length === 0 && (
                <div className="px-3 py-4 text-xs text-gray-500 text-center">
                  No past campaigns found.
                </div>
              )}

              <ul className="max-h-72 overflow-y-auto">
                {history.map((row) => (
                  <li key={row.id}>
                    <button
                      type="button"
                      onClick={() => handleSelectHistory(row.id)}
                      className="w-full px-3 py-2 text-left hover:bg-[#ff1e38]/10 border-b border-white/5 last:border-0 transition-colors"
                    >
                      <div className="text-sm text-gray-200 font-medium truncate">
                        {row.name}
                      </div>
                      <div className="text-[10px] text-gray-500 truncate">
                        {row.id || "unknown-id"}
                        {row.created_at ? ` · ${row.created_at}` : ""}
                      </div>
                    </button>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>

        <a
          href={campaignExportUrl()}
          download="fuzzerllm-arena-campaign.tar.zst"
          className="px-2.5 py-1 rounded text-xs font-bold uppercase tracking-wide text-gray-200 bg-white/10 hover:bg-white/20 transition-colors"
          title="Download reproducible campaign archive (.tar.zst + SQLite + SARIF)"
        >
          Export .tar.zst
        </a>
      </div>

      {historyOpen && (
        <div
          className="fixed inset-0 z-40"
          aria-hidden
          onClick={() => setHistoryOpen(false)}
        />
      )}
    </div>
  );
};

export default TopBar;
