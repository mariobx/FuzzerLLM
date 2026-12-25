import { useEffect, useMemo, useRef, useState } from "react";
import type { ReactElement } from "react";

import { arenaWs } from "./lib/wsClient";
import { UnauthorizedError, fetchCampaign, setAuthToken } from "./lib/api";
import type { CampaignSnapshot } from "./types/protocol";

import CommandCenter from "./views/CommandCenter";
import IntrospectorView from "./views/IntrospectorView";
import CrashWarRoom from "./views/CrashWarRoom";
import CorpusWorkbench from "./views/CorpusWorkbench";
import FleetTopologyView from "./views/FleetTopologyView";
import CompareView from "./views/CompareView";
import TopBar from "./components/TopBar";
import ConsoleBoostDrawer from "./views/ConsoleBoostDrawer";
import AuthModal from "./components/AuthModal";

type ActiveTab = "command" | "introspector" | "crashes" | "corpus" | "fleet" | "compare";

const NAV_ITEMS: { id: ActiveTab; label: string }[] = [
  { id: "command", label: "Command Center" },
  { id: "introspector", label: "Introspector & Coverage" },
  { id: "crashes", label: "Crash War Room" },
  { id: "corpus", label: "Corpus & Ensembles" },
  { id: "fleet", label: "Fleet Topology" },
  { id: "compare", label: "Compare & Diff" },
];

export default function App(): ReactElement {
  const [activeTab, setActiveTab] = useState<ActiveTab>("command");
  const [campaignMeta, setCampaignMeta] = useState<CampaignSnapshot | null>(null);
  const [isReplay, setIsReplay] = useState(false);
  const [maxWorkers, setMaxWorkers] = useState(8);
  const [memLimitMb, setMemLimitMb] = useState(2048);
  const [targets, setTargets] = useState<CampaignSnapshot["targets"]>([]);
  const [activeWorkers, setActiveWorkers] = useState(0);
  const [wsStatus, setWsStatus] = useState("disconnected");
  const [elapsedSecs, setElapsedSecs] = useState(0);
  const [durationLimitSecs, setDurationLimitSecs] = useState(0);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [drawerTab, setDrawerTab] = useState<"console" | "boost">("boost");
  const [boostTargetId, setBoostTargetId] = useState<string | null>(null);
  const [authOpen, setAuthOpen] = useState(false);
  const [authError, setAuthError] = useState("");
  const [shortcutsOpen, setShortcutsOpen] = useState(false);
  const [covEdges, setCovEdges] = useState(0);
  const [plateauSecs, setPlateauSecs] = useState(0);

  const lastEdgeCountRef = useRef(0);
  const lastEdgeGainMsRef = useRef(0);

  const header = campaignMeta?.campaign;
  const selectTab = (tab: ActiveTab): void => setActiveTab(tab);
  const openDrawer = (tab: "console" | "boost"): void => {
    setDrawerTab(tab);
    setDrawerOpen(true);
  };

  const selectBoostTarget = (tid: string | null): void => {
    setBoostTargetId(tid);
    openDrawer("boost");
  };

  const handleAuthSuccess = async (token: string): Promise<void> => {
    setAuthToken(token);
    setAuthError("");
    try {
      const snapshot = await fetchCampaign();
      setCampaignMeta(snapshot);
      setAuthOpen(false);
      arenaWs.disconnect();
      arenaWs.connect();
    } catch (err) {
      if (err instanceof UnauthorizedError) {
        setAuthError("Invalid authentication token");
      } else {
        setAuthError(err instanceof Error ? err.message : "Authentication failed");
      }
    }
  };

  useEffect(() => {
    fetchCampaign()
      .then(setCampaignMeta)
      .catch((err) => {
        if (err instanceof UnauthorizedError) {
          setAuthOpen(true);
        }
      });
    arenaWs.connect();
    const offStatus = arenaWs.onStatus((status) => setWsStatus(status));
    const offTelemetry = arenaWs.onTelemetry(({ aggregate, workers }) => {
      setActiveWorkers(workers.length);
      if (aggregate) {
        const elapsed = aggregate.elapsed_secs ?? 0;
        setElapsedSecs(elapsed);
        setDurationLimitSecs(aggregate.duration_limit_secs ?? 0);

        const edges = (aggregate as any).cov_edges ?? 0;
        const now = Date.now();
        const prevEdges = lastEdgeCountRef.current;
        const prevGainMs = lastEdgeGainMsRef.current;

        if (edges > prevEdges) {
          lastEdgeCountRef.current = edges;
          lastEdgeGainMsRef.current = now;
          setPlateauSecs(0);
        } else if (prevEdges > 0 && prevGainMs > 0) {
          const plateau = Math.floor((now - prevGainMs) / 1000);
          setPlateauSecs(plateau);
        }
        setCovEdges(edges);
      }
    });

    const handleUnauthorized = () => setAuthOpen(true);
    window.addEventListener("arena:unauthorized", handleUnauthorized);

    return () => {
      offStatus();
      offTelemetry();
      window.removeEventListener("arena:unauthorized", handleUnauthorized);
      arenaWs.disconnect();
    };
  }, []);

  useEffect(() => {
    if (wsStatus === "unauthorized") {
      setAuthOpen(true);
    }
  }, [wsStatus]);

  useEffect(() => {
    if (!campaignMeta) return;
    setMaxWorkers(campaignMeta.max_workers ?? 8);
    setMemLimitMb(campaignMeta.mem_limit_mb ?? 2048);
    setTargets(campaignMeta.targets ?? []);
    if (campaignMeta.mode === "replay") setIsReplay(true);
  }, [campaignMeta]);

  useEffect(() => {
    const handler = (e: KeyboardEvent): void => {
      const target = e.target as HTMLElement | null;
      if (target) {
        const tag = target.tagName;
        if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || target.isContentEditable) {
          return;
        }
      }
      if (e.metaKey || e.ctrlKey || e.altKey) return;

      const key = e.key;
      if (key >= "1" && key <= "6") {
        const idx = Number(key) - 1;
        const item = NAV_ITEMS[idx];
        if (item) {
          setActiveTab(item.id);
        }
      } else if (key === "b") {
        setDrawerOpen((o) => !o);
      } else if (key === "?") {
        setShortcutsOpen((o) => !o);
      } else if (key === "Escape") {
        setShortcutsOpen(false);
        setDrawerOpen(false);
      }
    };
    window.addEventListener("keydown", handler);
    return () => window.removeEventListener("keydown", handler);
  }, []);

  const durationLimitSecsValue = useMemo(() => durationLimitSecs, [durationLimitSecs]);

  return (
    <div className="min-h-screen bg-[#0B0B0D] text-[#F4F4F5]">
      <TopBar
        campaignName={(campaignMeta?.campaign as any)?.name ?? (campaignMeta?.campaign as any)?.campaign_name ?? campaignMeta?.campaign?.target_id ?? "FuzzerLLM Arena"}
        campaignState={header?.state ?? campaignMeta?.campaign?.state ?? (isReplay ? "replaying" : "idle")}
        isReplay={isReplay}
        wsStatus={wsStatus}
        elapsedSecs={elapsedSecs}
        durationLimitSecs={durationLimitSecsValue}
        activeWorkers={activeWorkers}
        maxWorkers={maxWorkers}
        onReplayLoaded={() => setIsReplay(true)}
      />
      <nav className="flex items-center gap-1 border-b border-[#26262C] bg-[#131317] px-4">
        {NAV_ITEMS.map((item, idx) => (
          <button
            key={item.id}
            onClick={() => selectTab(item.id)}
            className={`flex items-center gap-1.5 px-4 py-3 text-sm font-medium border-b-2 transition-colors ${
              activeTab === item.id
                ? "border-[#E11D48] text-[#FB7185] font-semibold"
                : "border-transparent text-[#9CA3AF] hover:text-[#F4F4F5]"
            }`}
          >
            <span className="font-mono text-[10px] text-[#6B7280] select-none">{idx + 1}</span>
            {item.label}
          </button>
        ))}
        <div className="ml-auto flex items-center gap-2">
          {elapsedSecs > 0 && plateauSecs >= 45 ? (
            <button
              onClick={() => openDrawer("boost")}
              className="flex items-center gap-1.5 rounded-full border border-[#F59E0B]/40 bg-[#F59E0B]/10 px-3 py-1 text-xs font-semibold text-[#F59E0B] transition-colors hover:bg-[#F59E0B]/20"
            >
              <span>PLATEAU {plateauSecs}s</span>
              <span className="text-[10px] font-bold text-[#E11D48]">AI Boost</span>
            </button>
          ) : activeWorkers > 0 ? (
            <span className="flex items-center gap-1.5 rounded-full border border-[#10B981]/40 bg-[#10B981]/10 px-3 py-1 text-xs font-semibold text-[#10B981]">
              <span className="inline-block h-1.5 w-1.5 rounded-full bg-[#10B981] animate-pulse" />
              ACTIVE · {covEdges} edges
            </span>
          ) : null}
          <button
            onClick={() => setShortcutsOpen((o) => !o)}
            className="flex h-6 w-6 items-center justify-center rounded-full border border-[#3F3F46] bg-[#1C1C21] text-xs font-bold text-[#9CA3AF] transition-colors hover:border-[#E11D48] hover:text-[#FB7185]"
            title="Keyboard Shortcuts"
          >
            ?
          </button>
        </div >
      </nav>
      <main className="p-4">
        {activeTab === "command" && (
          <CommandCenter
            isReplay={isReplay}
            memLimitMb={memLimitMb}
            onNavigate={(tab) => selectTab(tab as ActiveTab)}
            onOpenBoost={(tid) => {
              if (tid) setBoostTargetId(tid);
              openDrawer("boost");
            }}
          />
        )}
        {activeTab === "introspector" && (
          <IntrospectorView targets={targets} isReplay={isReplay} onBoostBlocker={(tid) => selectBoostTarget(tid)} />
        )}
        {activeTab === "crashes" && <CrashWarRoom isReplay={isReplay} />}
        {activeTab === "corpus" && <CorpusWorkbench targets={targets} isReplay={isReplay} />}
        {activeTab === "fleet" && <FleetTopologyView targets={targets} isReplay={isReplay} />}
        {activeTab === "compare" && <CompareView currentCampaignId={header?.campaign_id ?? (header as any)?.id ?? null} />}
      </main>
      <ConsoleBoostDrawer
        open={drawerOpen}
        initialTab={drawerTab}
        initialTargetId={boostTargetId ?? targets[0]?.target_id}
        targets={targets}
        isReplay={isReplay}
        onToggle={() => setDrawerOpen((o) => !o)}
      />
      <AuthModal open={authOpen} error={authError} onSubmit={(tok) => void handleAuthSuccess(tok)} />
      {shortcutsOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-sm"
          onClick={() => setShortcutsOpen(false)}
        >
          <div
            className="w-[420px] rounded-xl border border-[#26262C] bg-[#131317] p-6 shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="mb-4 flex items-center justify-between">
              <h2 className="text-lg font-bold text-[#F4F4F5]">Keyboard Shortcuts</h2>
              <button
                onClick={() => setShortcutsOpen(false)}
                className="flex h-7 w-7 items-center justify-center rounded-full border border-[#3F3F46] text-sm text-[#9CA3AF] transition-colors hover:border-[#E11D48] hover:text-[#FB7185]"
              >
                ×
              </button>
            </div>
            <ul className="space-y-3">
              {NAV_ITEMS.map((item, idx) => (
                <li key={item.id} className="flex items-center justify-between text-sm">
                  <span className="text-[#9CA3AF]">{item.label}</span>
                  <kbd className="rounded border border-[#3F3F46] bg-[#1C1C21] px-2 py-0.5 font-mono text-xs text-[#FB7185]">
                    {idx + 1}
                  </kbd>
                </li>
              ))}
              <li className="flex items-center justify-between text-sm">
                <span className="text-[#9CA3AF]">Toggle Console &amp; Boost Drawer</span>
                <kbd className="rounded border border-[#3F3F46] bg-[#1C1C21] px-2 py-0.5 font-mono text-xs text-[#FB7185]">
                  b
                </kbd>
              </li>
              <li className="flex items-center justify-between text-sm">
                <span className="text-[#9CA3AF]">Toggle this Shortcuts HUD</span>
                <kbd className="rounded border border-[#3F3F46] bg-[#1C1C21] px-2 py-0.5 font-mono text-xs text-[#FB7185]">
                  ?
                </kbd>
              </li>
              <li className="flex items-center justify-between text-sm">
                <span className="text-[#9CA3AF]">Close overlays</span>
                <kbd className="rounded border border-[#3F3F46] bg-[#1C1C21] px-2 py-0.5 font-mono text-xs text-[#FB7185]">
                  Esc
                </kbd>
              </li>
            </ul>
          </div>
        </div>
      )}
    </div>
  );
}
