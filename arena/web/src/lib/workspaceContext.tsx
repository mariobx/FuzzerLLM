import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
} from "react";

import type { TabId } from "./glossary";
import type { AccentPreset } from "../components/TopHeader";

/**
 * Surface mode is intentionally locked to "glass". The legacy Solid OLED and
 * OLED White variants were dropped; any persisted legacy value is migrated to
 * "glass" on read.
 */
export type SurfaceMode = "glass";

export type LogsTab = "workers" | "diagnostics";

export interface SynthesisJumpContext {
  targetId: string;
  file?: string;
  line?: number | null;
  blockerLine?: number | null;
  blockerKind?: string | null;
  functionName?: string | null;
}

export interface CoverageJumpContext {
  targetId?: string;
  target_id?: string;
  file: string;
  line?: number | null;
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
  logsTab: LogsTab;
  setLogsTab: (tab: LogsTab) => void;
  openDiagnosticsLogs: () => void;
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

const ALLOWED_ACCENTS: readonly AccentPreset[] = ["crimson", "blue", "amber"];

/**
 * Surface mode is always "glass". Legacy persisted values ("oled", "solid")
 * are rewritten to "glass" and the removal is persisted so the migration only
 * happens once.
 */
function readStoredSurface(): SurfaceMode {
  try {
    const raw = window.localStorage.getItem(SURFACE_STORAGE_KEY);
    if (raw !== null && raw !== DEFAULT_SURFACE) {
      // Legacy "oled" / "solid" (or any other unknown value) -> migrate.
      window.localStorage.setItem(SURFACE_STORAGE_KEY, DEFAULT_SURFACE);
    }
  } catch {
    // Storage unavailable, fall back to the default surface.
  }
  return DEFAULT_SURFACE;
}

/**
 * Allowed accents: "crimson" | "blue" | "amber". Legacy "oled" (and any other
 * unknown value) is migrated directly to "crimson".
 */
function readStoredAccent(): AccentPreset {
  try {
    const raw = window.localStorage.getItem(ACCENT_STORAGE_KEY);
    if (
      raw !== null &&
      ALLOWED_ACCENTS.includes(raw as AccentPreset)
    ) {
      return raw as AccentPreset;
    }
    if (raw !== null) {
      // Legacy "oled" or unknown value -> migrate to "crimson".
      window.localStorage.setItem(ACCENT_STORAGE_KEY, DEFAULT_ACCENT);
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
  const [logsTab, setLogsTab] = useState<LogsTab>("workers");

  useEffect(() => {
    document.documentElement.dataset.surface = "glass";
    try {
      window.localStorage.setItem(SURFACE_STORAGE_KEY, "glass");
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
    const tid = ctx.targetId ?? ctx.target_id ?? null;
    setSelectedTargetId(tid);
    setCoverageJump({ ...ctx, targetId: tid ?? "" });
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
    setLogsTab("workers");
    setLogsOpen(true);
  }, []);

  const openDiagnosticsLogs = useCallback(() => {
    setLogsTab("diagnostics");
    setLogsOpen(true);
  }, []);

  const clearJumps = useCallback(() => {
    setSynthesisJump(null);
    setCoverageJump(null);
    setCorpusJump(null);
  }, []);

  const handleSetAccent = useCallback((next: AccentPreset) => {
    // Only allow "crimson" | "blue" | "amber"; anything else migrates to crimson.
    if (ALLOWED_ACCENTS.includes(next)) {
      setAccent(next);
    } else {
      setAccent(DEFAULT_ACCENT);
    }
  }, []);

  const handleSetSurface = useCallback((_next: SurfaceMode) => {
    // Surface mode is locked to "glass".
    setSurface("glass");
  }, []);

  const value = useMemo<WorkspaceContextValue>(
    () => ({
      activeTab,
      setActiveTab,
      selectedTargetId,
      setSelectedTargetId,
      surface,
      setSurface: handleSetSurface,
      accent,
      setAccent: handleSetAccent,
      synthesisJump,
      coverageJump,
      corpusJump,
      logsWorkerFilter,
      logsOpen,
      setLogsOpen,
      logsTab,
      setLogsTab,
      openDiagnosticsLogs,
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
      logsTab,
      handleSetSurface,
      handleSetAccent,
      openDiagnosticsLogs,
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