import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
} from "react";

import type { TabId } from "./glossary";
import type { SurfaceMode, AccentPreset } from "../components/TopHeader";

export interface SynthesisJumpContext {
  targetId: string;
  file?: string;
  line?: number;
  blockerKind?: string;
  functionName?: string;
}

export interface CoverageJumpContext {
  targetId: string;
  file: string;
  line?: number;
}

export interface CorpusJumpContext {
  targetId: string;
  highlightFilenames: string[];
}

export interface WorkspaceContextValue {
  activeTab: TabId;
  setActiveTab: (tab: TabId) => void;
  selectedTargetId: string | null;
  setSelectedTargetId: (id: string | null) => void;
  surface: SurfaceMode;
  setSurface: (s: SurfaceMode) => void;
  accent: AccentPreset;
  setAccent: (a: AccentPreset) => void;
  synthesisJump: SynthesisJumpContext | null;
  coverageJump: CoverageJumpContext | null;
  corpusJump: CorpusJumpContext | null;
  logsWorkerFilter: string;
  logsOpen: boolean;
  setLogsOpen: (open: boolean) => void;
  jumpToSynthesis: (ctx: SynthesisJumpContext) => void;
  jumpToCoverage: (ctx: CoverageJumpContext) => void;
  jumpToCorpus: (ctx: CorpusJumpContext) => void;
  jumpToCrashes: (targetId?: string) => void;
  jumpToLogs: (workerId: string) => void;
  clearJumps: () => void;
}

const WorkspaceContext = createContext<WorkspaceContextValue | null>(null);

const SURFACE_STORAGE_KEY = "arena_surface";
const ACCENT_STORAGE_KEY = "arena_accent";
const DEFAULT_SURFACE: SurfaceMode = "glass";
const DEFAULT_ACCENT: AccentPreset = "crimson";

function readStoredSurface(): SurfaceMode {
  try {
    const raw = window.localStorage.getItem(SURFACE_STORAGE_KEY);
    if (raw === "glass" || raw === "oled" || raw === "solid") {
      return raw as SurfaceMode;
    }
  } catch {
    // Storage unavailable, fall back to the default surface.
  }
  return DEFAULT_SURFACE;
}

function readStoredAccent(): AccentPreset {
  try {
    const raw = window.localStorage.getItem(ACCENT_STORAGE_KEY);
    if (raw && raw.length > 0) {
      return raw as AccentPreset;
    }
  } catch {
    // Storage unavailable, fall back to the default accent.
  }
  return DEFAULT_ACCENT;
}

export const WorkspaceProvider: React.FC<{ children: React.ReactNode }> = ({
  children,
}) => {
  const [activeTab, setActiveTab] = useState<TabId>("overview");
  const [selectedTargetId, setSelectedTargetId] = useState<string | null>(null);
  const [surface, setSurface] = useState<SurfaceMode>(readStoredSurface);
  const [accent, setAccent] = useState<AccentPreset>(readStoredAccent);
  const [synthesisJump, setSynthesisJump] = useState<SynthesisJumpContext | null>(null);
  const [coverageJump, setCoverageJump] = useState<CoverageJumpContext | null>(null);
  const [corpusJump, setCorpusJump] = useState<CorpusJumpContext | null>(null);
  const [logsWorkerFilter, setLogsWorkerFilter] = useState<string>("");
  const [logsOpen, setLogsOpen] = useState<boolean>(false);

  useEffect(() => {
    document.documentElement.dataset.surface = surface;
    try {
      window.localStorage.setItem(SURFACE_STORAGE_KEY, surface);
    } catch {
      // Storage unavailable, keep the in memory preference only.
    }
  }, [surface]);

  useEffect(() => {
    document.documentElement.dataset.accent = accent;
    try {
      window.localStorage.setItem(ACCENT_STORAGE_KEY, accent);
    } catch {
      // Storage unavailable, keep the in memory preference only.
    }
  }, [accent]);

  const jumpToSynthesis = useCallback((ctx: SynthesisJumpContext) => {
    setSelectedTargetId(ctx.targetId);
    setSynthesisJump(ctx);
    setActiveTab("synthesis");
  }, []);

  const jumpToCoverage = useCallback((ctx: CoverageJumpContext) => {
    setSelectedTargetId(ctx.targetId);
    setCoverageJump(ctx);
    setActiveTab("coverage");
  }, []);

  const jumpToCorpus = useCallback((ctx: CorpusJumpContext) => {
    setSelectedTargetId(ctx.targetId);
    setCorpusJump(ctx);
    setActiveTab("corpus");
  }, []);

  const jumpToCrashes = useCallback((targetId?: string) => {
    if (targetId) {
      setSelectedTargetId(targetId);
    }
    setActiveTab("crashes");
  }, []);

  const jumpToLogs = useCallback((workerId: string) => {
    setLogsWorkerFilter(workerId);
    setLogsOpen(true);
  }, []);

  const clearJumps = useCallback(() => {
    setSynthesisJump(null);
    setCoverageJump(null);
    setCorpusJump(null);
  }, []);

  const value = useMemo<WorkspaceContextValue>(
    () => ({
      activeTab,
      setActiveTab,
      selectedTargetId,
      setSelectedTargetId,
      surface,
      setSurface,
      accent,
      setAccent,
      synthesisJump,
      coverageJump,
      corpusJump,
      logsWorkerFilter,
      logsOpen,
      setLogsOpen,
      jumpToSynthesis,
      jumpToCoverage,
      jumpToCorpus,
      jumpToCrashes,
      jumpToLogs,
      clearJumps,
    }),
    [
      activeTab,
      selectedTargetId,
      surface,
      accent,
      synthesisJump,
      coverageJump,
      corpusJump,
      logsWorkerFilter,
      logsOpen,
      jumpToSynthesis,
      jumpToCoverage,
      jumpToCorpus,
      jumpToCrashes,
      jumpToLogs,
      clearJumps,
    ],
  );

  return (
    <WorkspaceContext.Provider value={value}>
      {children}
    </WorkspaceContext.Provider>
  );
};

export function useWorkspace(): WorkspaceContextValue {
  const ctx = useContext(WorkspaceContext);
  if (!ctx) {
    throw new Error("useWorkspace must be used within a WorkspaceProvider");
  }
  return ctx;
}
