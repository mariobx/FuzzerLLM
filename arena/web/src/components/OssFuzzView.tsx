// arena/web/src/components/OssFuzzView.tsx
import { useMemo, useState } from "react";
import type { ReactElement } from "react";
import {
  Check,
  CheckCircle2,
  Copy,
  Download,
  FileCode2,
  Package,
  ShieldAlert,
} from "lucide-react";
import {
  ContextStrip,
  EmptyState,
  GlassCard,
  StatusBadge,
} from "./primitives";
import type { StudioTargetArtifact } from "../types/studio";
import { getOssFuzzExportUrl, getStudioAuthHeaders } from "../lib/studioApi";

export interface OssFuzzViewProps {
  targets: StudioTargetArtifact[];
  selectedTargetId: string | null;
  onSelectTarget: (targetId: string) => void;
}

type TabKey = "dockerfile" | "build_sh" | "project_yaml" | "harness";

interface TabDef {
  key: TabKey;
  label: string;
}

const TABS: TabDef[] = [
  { key: "dockerfile", label: "Dockerfile" },
  { key: "build_sh", label: "build.sh" },
  { key: "project_yaml", label: "project.yaml" },
  { key: "harness", label: "Harness" },
];

function getTabContent(artifact: StudioTargetArtifact, tab: TabKey): string {
  switch (tab) {
    case "dockerfile":
      return artifact.dockerfile;
    case "build_sh":
      return artifact.build_sh;
    case "project_yaml":
      return artifact.project_yaml;
    case "harness":
      return artifact.harness_code;
  }
}

export function OssFuzzView({
  targets,
  selectedTargetId,
  onSelectTarget,
}: OssFuzzViewProps): ReactElement {
  const [activeTab, setActiveTab] = useState<TabKey>("dockerfile");
  const [copied, setCopied] = useState<boolean>(false);

  const active: StudioTargetArtifact | null = useMemo(() => {
    if (selectedTargetId) {
      const found = targets.find((t) => t.target_id === selectedTargetId);
      if (found) return found;
    }
    return targets[0] ?? null;
  }, [targets, selectedTargetId]);

  const complianceNotes: string[] = useMemo(() => {
    if (!active) return [];
    if (Array.isArray(active.compliance_notes)) {
      if (active.compliance_notes.length > 0) {
        return active.compliance_notes;
      }
      return [];
    }
    if (typeof active.compliance_notes === "string" && active.compliance_notes.trim().length > 0) {
      return active.compliance_notes.split("\n").filter(Boolean);
    }
    if (active.compliance_ok) {
      return ["All OSS-Fuzz build and sanitizer checks passed"];
    }
    return [];
  }, [active, active?.compliance_notes, active?.compliance_ok]);

  if (!active) {
    return (
      <div className="flex items-center justify-center h-full min-h-[400px]">
        <EmptyState title="No OSS-Fuzz bundle yet" description="Run a Studio generation job or load a past run folder to inspect OSS-Fuzz files." />
      </div>
    );
  }

  const tabContent = getTabContent(active, activeTab);

  const handleCopy = (): void => {
    void navigator.clipboard.writeText(tabContent).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    });
  };

  const handleDownloadBundle = async (): Promise<void> => {
    const resp = await fetch(getOssFuzzExportUrl(active.target_id), {
      headers: getStudioAuthHeaders(),
    });
    if (!resp.ok) {
      return;
    }
    const blob = await resp.blob();
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `oss-fuzz-${active.target_id}.tar`;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="flex flex-col gap-4 p-6">
      <ContextStrip
        items={[
          { label: "Target", value: active.symbol || active.target_id },
          { label: "Language", value: active.language },
          {
            label: "Compliance",
            value: active.compliance_ok ? "Pass" : "Needs Attention",
          },
          { label: "Bundle Files", value: "4" },
        ]}
      />

      <GlassCard>
        <div className="flex flex-col gap-4">
          <div className="flex items-center justify-between flex-wrap gap-3">
            <div className="flex items-center gap-2">
              <Package className="w-5 h-5 text-purple-400" />
              <h2 className="text-lg font-semibold text-white">
                OSS-Fuzz Bundle Preview
              </h2>
            </div>
            <div className="flex items-center gap-2">
              <StatusBadge tone={active.compliance_ok ? "ok" : "warn"}>{active.compliance_ok ? "Compliant" : "Needs Attention"}</StatusBadge>
            </div>
          </div>

          {targets.length > 1 && (
            <div className="flex gap-2 flex-wrap">
              {targets.map((t) => (
                <button
                  key={t.target_id}
                  type="button"
                  onClick={() => onSelectTarget(t.target_id)}
                  className={
                    t.target_id === active.target_id
                      ? "px-3 py-1.5 rounded-full text-sm font-medium bg-purple-600/40 text-white border border-purple-400/50 transition-colors"
                      : "px-3 py-1.5 rounded-full text-sm font-medium bg-white/5 text-gray-400 border border-white/10 hover:bg-white/10 transition-colors"
                  }
                >
                  {t.symbol || t.target_id}
                </button>
              ))}
            </div>
          )}

          <div className="flex items-center gap-3 flex-wrap">
            <button
              type="button"
              onClick={handleCopy}
              className="flex items-center gap-2 px-4 py-2 rounded-lg bg-white/5 border border-white/10 text-sm text-gray-300 hover:bg-white/10 transition-colors"
            >
              {copied ? (
                <Check className="w-4 h-4 text-green-400" />
              ) : (
                <Copy className="w-4 h-4" />
              )}
              {copied ? "Copied" : "Copy Active File"}
            </button>
            <button
              type="button"
              onClick={handleDownloadBundle}
              className="flex items-center gap-2 px-4 py-2 rounded-lg bg-purple-600/30 border border-purple-500/40 text-sm text-purple-200 hover:bg-purple-600/50 transition-colors"
            >
              <Download className="w-4 h-4" />
              Download Bundle (.tar)
            </button>
          </div>
        </div>
      </GlassCard>

      <GlassCard>
        <div className="flex flex-col gap-0">
          <div className="flex gap-0 border-b border-white/10 overflow-x-auto">
            {TABS.map((tab) => (
              <button
                key={tab.key}
                type="button"
                onClick={() => setActiveTab(tab.key)}
                className={
                  activeTab === tab.key
                    ? "flex items-center gap-1.5 px-4 py-2.5 text-sm font-medium text-white border-b-2 border-purple-400 bg-white/5 transition-colors"
                    : "flex items-center gap-1.5 px-4 py-2.5 text-sm font-medium text-gray-500 border-b-2 border-transparent hover:text-gray-300 transition-colors"
                }
              >
                <FileCode2 className="w-3.5 h-3.5" />
                {tab.label}
              </button>
            ))}
          </div>
          <pre className="p-4 m-0 overflow-auto max-h-[480px] text-sm leading-relaxed text-gray-300 bg-black/30 rounded-b-lg font-mono whitespace-pre-wrap break-words">
            {tabContent}
          </pre>
        </div>
      </GlassCard>

      <GlassCard>
        <div className="flex flex-col gap-3">
          <div className="flex items-center gap-2">
            {active.compliance_ok ? (
              <CheckCircle2 className="w-5 h-5 text-green-400" />
            ) : (
              <ShieldAlert className="w-5 h-5 text-yellow-400" />
            )}
            <h3 className="text-base font-semibold text-white">
              Compliance Checklist
            </h3>
          </div>
          {complianceNotes.length > 0 ? (
            <ul className="flex flex-col gap-2 list-none p-0 m-0">
              {complianceNotes.map((note, idx) => (
                <li
                  key={idx}
                  className="flex items-start gap-2 text-sm text-gray-300"
                >
                  {active.compliance_ok ? (
                    <Check className="w-4 h-4 mt-0.5 text-green-400 shrink-0" />
                  ) : (
                    <ShieldAlert className="w-4 h-4 mt-0.5 text-yellow-400 shrink-0" />
                  )}
                  <span>{note}</span>
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-sm text-gray-500">
              No compliance notes available for this target.
            </p>
          )}
        </div>
      </GlassCard>
    </div>
  );
}

export default OssFuzzView;