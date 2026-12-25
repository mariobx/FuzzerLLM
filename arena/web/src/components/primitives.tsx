import { useEffect, useRef, useState } from "react";
import type { ReactNode } from "react";
import { Tooltip } from "@radix-ui/themes";
import { LiquiGlass } from "@liqui-design/glass";
import {
  Check,
  ChevronDown,
  ChevronUp,
  Copy,
  HelpCircle,
} from "lucide-react";
import { getGlossaryEntry, TAB_CONTEXT } from "../lib/glossary";
import type { TabId } from "../lib/glossary";

const CONTEXT_STORAGE_KEY = "arena_hide_context_strips";

type StatusTone = "ok" | "warn" | "err" | "info" | "idle";
type BadgeTone = StatusTone | "accent";
type KpiTone = "default" | "ok" | "warn" | "err" | "info";

const STATUS_COLORS: Record<StatusTone, string> = {
  ok: "var(--status-ok)",
  warn: "var(--status-warn)",
  err: "var(--status-err)",
  info: "var(--status-info)",
  idle: "var(--status-idle)",
};

const BADGE_COLORS: Record<BadgeTone, string> = {
  ...STATUS_COLORS,
  accent: "var(--accent-primary)",
};

const KPI_COLORS: Record<KpiTone, string> = {
  default: "var(--text-primary)",
  ok: "var(--status-ok)",
  warn: "var(--status-warn)",
  err: "var(--status-err)",
  info: "var(--status-info)",
};

function joinClasses(
  ...classes: Array<string | false | null | undefined>
): string {
  return classes.filter(Boolean).join(" ");
}

function documentUsesGlass(): boolean {
  return (
    typeof document !== "undefined" &&
    document.documentElement.getAttribute("data-surface") === "glass"
  );
}

function useGlassSurface(): boolean {
  const [usesGlass, setUsesGlass] = useState(documentUsesGlass);

  useEffect(() => {
    if (typeof document === "undefined") {
      return;
    }

    const updateSurface = () => {
      setUsesGlass(documentUsesGlass());
    };

    updateSurface();

    if (typeof MutationObserver === "undefined") {
      return;
    }

    const observer = new MutationObserver(updateSurface);
    observer.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ["data-surface"],
    });

    return () => {
      observer.disconnect();
    };
  }, []);

  return usesGlass;
}

interface GlassCardProps {
  title?: string;
  subtitle?: string;
  helpKey?: string;
  action?: ReactNode;
  refracted?: boolean;
  compact?: boolean;
  className?: string;
  children: ReactNode;
}

export function GlassCard({
  title,
  subtitle,
  helpKey,
  action,
  refracted = false,
  compact = false,
  className,
  children,
}: GlassCardProps) {
  const glassSurface = useGlassSurface();
  const hasHeader =
    title !== undefined ||
    subtitle !== undefined ||
    helpKey !== undefined ||
    action !== undefined;

  let bodyPadding: string;
  if (compact) {
    bodyPadding = hasHeader ? "px-3 pb-3 pt-2" : "p-3";
  } else {
    bodyPadding = hasHeader ? "px-4 pb-4 pt-3" : "p-4";
  }

  const content = (
    <>
      {hasHeader ? (
        <div
          className={joinClasses(
            "flex items-start justify-between gap-3",
            compact ? "px-3 pt-3" : "px-4 pt-4",
          )}
        >
          <div className="min-w-0">
            {title !== undefined || helpKey !== undefined ? (
              <div className="flex items-center gap-1.5">
                {title !== undefined ? (
                  <h2 className="truncate text-[13px] font-semibold leading-5 text-[var(--text-primary)]">
                    {title}
                  </h2>
                ) : null}
                {helpKey ? <TooltipHint helpKey={helpKey} /> : null}
              </div>
            ) : null}
            {subtitle !== undefined ? (
              <p className="mt-0.5 text-[11px] leading-4 text-[var(--text-muted)]">
                {subtitle}
              </p>
            ) : null}
          </div>
          {action !== undefined ? (
            <div className="shrink-0">{action}</div>
          ) : null}
        </div>
      ) : null}
      <div className={bodyPadding}>{children}</div>
    </>
  );

  if (refracted && glassSurface) {
    return (
      <LiquiGlass
        material="frost"
        finish="prism"
        radius={10}
        frost={0.62}
        specular={0.32}
        hairline={0.18}
      >
        <div
          className={joinClasses(
            "overflow-hidden rounded-[10px] border border-[var(--border-subtle)]",
            className,
          )}
        >
          {content}
        </div>
      </LiquiGlass>
    );
  }

  return (
    <div
      className={joinClasses(
        "arena-surface overflow-hidden rounded-lg border border-[var(--border-subtle)]",
        className,
      )}
    >
      {content}
    </div>
  );
}

interface TooltipHintProps {
  content?: string;
  detail?: string;
  helpKey?: string;
  children?: ReactNode;
  showIcon?: boolean;
}

export function TooltipHint({
  content,
  detail,
  helpKey,
  children,
  showIcon = false,
}: TooltipHintProps) {
  const entry = helpKey ? getGlossaryEntry(helpKey) : undefined;
  const primary =
    content ?? (entry ? `${entry.term}: ${entry.summary}` : undefined);
  const secondary = detail ?? entry?.detail;
  const hasTooltip = primary !== undefined || secondary !== undefined;

  const icon = (
    <HelpCircle
      size={13}
      strokeWidth={1.7}
      aria-hidden="true"
      className="shrink-0"
    />
  );

  const trigger =
    children !== undefined ? (
      <span className="inline-flex max-w-full items-center gap-1 align-middle">
        {children}
        {showIcon ? (
          <span className="inline-flex text-[var(--text-muted)]">{icon}</span>
        ) : null}
      </span>
    ) : (
      <button
        type="button"
        aria-label={entry ? `About ${entry.term}` : "Show help"}
        className="inline-flex h-4 w-4 shrink-0 items-center justify-center rounded-sm text-[var(--text-muted)] transition-colors hover:text-[var(--text-secondary)] focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]"
      >
        {icon}
      </button>
    );

  if (!hasTooltip) {
    return trigger;
  }

  const tooltipContent = (
    <span className="block max-w-72 text-left">
      {primary !== undefined ? (
        <span className="block">{primary}</span>
      ) : null}
      {secondary !== undefined ? (
        <span
          className={joinClasses(
            "block text-[11px] leading-4 text-[var(--text-secondary)]",
            primary !== undefined && "mt-1",
          )}
        >
          {secondary}
        </span>
      ) : null}
    </span>
  );

  return (
    <Tooltip content={tooltipContent} delayDuration={150}>
      {trigger}
    </Tooltip>
  );
}

interface StatusDotProps {
  tone: StatusTone;
  label?: string;
  pulse?: boolean;
}

export function StatusDot({
  tone,
  label,
  pulse = false,
}: StatusDotProps) {
  return (
    <span className="inline-flex items-center gap-1.5">
      <span
        aria-hidden="true"
        className={joinClasses(
          "h-[7px] w-[7px] shrink-0 rounded-full transition-opacity duration-300",
          pulse &&
            tone === "ok" &&
            "animate-pulse motion-reduce:animate-none",
        )}
        style={{ backgroundColor: STATUS_COLORS[tone] }}
      />
      {label !== undefined ? (
        <span className="text-[11px] leading-4 text-[var(--text-secondary)]">
          {label}
        </span>
      ) : null}
    </span>
  );
}

interface StatusBadgeProps {
  tone: BadgeTone;
  children: ReactNode;
  helpKey?: string;
}

export function StatusBadge({
  tone,
  children,
  helpKey,
}: StatusBadgeProps) {
  const color = BADGE_COLORS[tone];
  const badge = (
    <span
      className="inline-flex items-center whitespace-nowrap rounded-full border px-1.5 py-0.5 font-mono text-[11px] leading-4"
      style={{
        color,
        borderColor: `color-mix(in srgb, ${color} 30%, transparent)`,
        backgroundColor: `color-mix(in srgb, ${color} 10%, transparent)`,
      }}
    >
      {children}
    </span>
  );

  if (helpKey) {
    return <TooltipHint helpKey={helpKey}>{badge}</TooltipHint>;
  }

  return badge;
}

interface KpiTileProps {
  label: string;
  value: string | number;
  sublabel?: string;
  tone?: KpiTone;
  helpKey?: string;
  onClick?: () => void;
}

export function KpiTile({
  label,
  value,
  sublabel,
  tone = "default",
  helpKey,
  onClick,
}: KpiTileProps) {
  const labelContent = helpKey ? (
    <TooltipHint helpKey={helpKey} showIcon>
      <span>{label}</span>
    </TooltipHint>
  ) : (
    <span>{label}</span>
  );

  const content = (
    <>
      <div className="flex min-h-4 items-center text-[11px] font-medium uppercase tracking-wide text-[var(--text-muted)]">
        {labelContent}
      </div>
      <div
        className="font-mono-num mt-1 text-[22px] font-bold leading-7 tabular-nums"
        style={{ color: KPI_COLORS[tone] }}
      >
        {value}
      </div>
      {sublabel !== undefined ? (
        <div className="mt-1 text-[11px] leading-4 text-[var(--text-muted)]">
          {sublabel}
        </div>
      ) : null}
    </>
  );

  const tileClasses =
    "arena-surface block w-full rounded-lg border border-[var(--border-subtle)] p-3 text-left";

  if (onClick) {
    return (
      <button
        type="button"
        onClick={onClick}
        className={joinClasses(
          tileClasses,
          "cursor-pointer transition-colors hover:border-[var(--text-muted)] focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]",
        )}
      >
        {content}
      </button>
    );
  }

  return <div className={tileClasses}>{content}</div>;
}

function readContextStripHidden(): boolean {
  if (typeof window === "undefined") {
    return false;
  }

  try {
    const stored = window.localStorage.getItem(CONTEXT_STORAGE_KEY);
    return stored === "true" || stored === "1";
  } catch {
    return false;
  }
}

interface ContextStripProps {
  tabId: TabId;
  actions?: ReactNode;
}

export function ContextStrip({ tabId, actions }: ContextStripProps) {
  const [hidden, setHidden] = useState(readContextStripHidden);
  const context = TAB_CONTEXT[tabId];
  const connectedTab = Object.values(TAB_CONTEXT).find(
    (candidate) => candidate.id === context.connectsTo,
  );
  const connectedLabel = connectedTab?.label ?? context.connectsTo;
  const fullContext = `${context.purpose} Connects to ${connectedLabel}.`;

  const updateHidden = (nextHidden: boolean) => {
    setHidden(nextHidden);

    if (typeof window === "undefined") {
      return;
    }

    try {
      window.localStorage.setItem(
        CONTEXT_STORAGE_KEY,
        String(nextHidden),
      );
    } catch {
      return;
    }
  };

  if (hidden) {
    return (
      <div className="flex h-7 items-center justify-end border-b border-[var(--border-subtle)] px-3">
        <button
          type="button"
          aria-expanded={false}
          aria-label="Show tab context"
          onClick={() => updateHidden(false)}
          className="inline-flex h-6 items-center gap-1 rounded-md px-1.5 text-[11px] text-[var(--text-muted)] transition-colors hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)] focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]"
        >
          <ChevronDown size={12} strokeWidth={1.8} aria-hidden="true" />
          Show context
        </button>
      </div>
    );
  }

  return (
    <div className="flex min-h-8 items-center gap-2 border-b border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-1">
      <p
        className="min-w-0 flex-1 truncate text-[11px] leading-4 text-[var(--text-secondary)]"
        title={fullContext}
      >
        {context.purpose}{" "}
        <span className="text-[var(--text-muted)]">
          Connects to {connectedLabel}.
        </span>
      </p>
      {actions !== undefined ? (
        <div className="flex shrink-0 items-center gap-1">{actions}</div>
      ) : null}
      <button
        type="button"
        aria-expanded={true}
        aria-label="Hide tab context"
        title="Hide context"
        onClick={() => updateHidden(true)}
        className="inline-flex h-6 w-6 shrink-0 items-center justify-center rounded-md text-[var(--text-muted)] transition-colors hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)] focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]"
      >
        <ChevronUp size={12} strokeWidth={1.8} aria-hidden="true" />
      </button>
    </div>
  );
}

interface EmptyStateProps {
  icon?: ReactNode;
  title: string;
  description: string;
  action?: ReactNode;
}

export function EmptyState({
  icon,
  title,
  description,
  action,
}: EmptyStateProps) {
  return (
    <div className="arena-surface flex flex-col items-center justify-center rounded-lg border border-dashed border-[var(--border-subtle)] p-4 text-center">
      {icon !== undefined ? (
        <div className="mb-3 text-[var(--text-muted)] [&_svg]:h-5 [&_svg]:w-5">
          {icon}
        </div>
      ) : null}
      <h3 className="text-[13px] font-semibold leading-5 text-[var(--text-primary)]">
        {title}
      </h3>
      <p className="mt-1 max-w-sm text-[12px] leading-5 text-[var(--text-secondary)]">
        {description}
      </p>
      {action !== undefined ? <div className="mt-3">{action}</div> : null}
    </div>
  );
}

interface KeyValueRowProps {
  label: string;
  value: ReactNode;
  helpKey?: string;
  mono?: boolean;
}

export function KeyValueRow({
  label,
  value,
  helpKey,
  mono = false,
}: KeyValueRowProps) {
  return (
    <div className="flex min-h-7 items-start justify-between gap-3 py-1 text-[12px] leading-5">
      <div className="flex min-w-0 items-center gap-1.5 text-[var(--text-muted)]">
        <span>{label}</span>
        {helpKey ? <TooltipHint helpKey={helpKey} /> : null}
      </div>
      <div
        className={joinClasses(
          "min-w-0 text-right text-[var(--text-primary)]",
          mono && "font-mono-num tabular-nums",
        )}
      >
        {value}
      </div>
    </div>
  );
}

interface CopyChipProps {
  value: string;
  label?: string;
  displayValue?: string;
}

export function CopyChip({
  value,
  label,
  displayValue,
}: CopyChipProps) {
  const [copied, setCopied] = useState(false);
  const resetTimer = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (resetTimer.current !== null) {
        window.clearTimeout(resetTimer.current);
      }
    };
  }, []);

  const copyValue = async () => {
    if (typeof navigator === "undefined" || !navigator.clipboard) {
      return;
    }

    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);

      if (resetTimer.current !== null) {
        window.clearTimeout(resetTimer.current);
      }

      resetTimer.current = window.setTimeout(() => {
        setCopied(false);
        resetTimer.current = null;
      }, 1400);
    } catch {
      setCopied(false);
    }
  };

  const accessibleName = label ?? displayValue ?? value;

  return (
    <button
      type="button"
      aria-label={copied ? `Copied ${accessibleName}` : `Copy ${accessibleName}`}
      title={copied ? "Copied" : "Copy to clipboard"}
      onClick={() => {
        void copyValue();
      }}
      className="inline-flex max-w-full items-center gap-1.5 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2 py-1 font-mono text-[11px] leading-4 text-[var(--text-secondary)] transition-colors hover:border-[var(--text-muted)] hover:text-[var(--text-primary)] focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]"
    >
      {label !== undefined ? (
        <span className="shrink-0 font-sans text-[var(--text-muted)]">
          {label}
        </span>
      ) : null}
      <span className="min-w-0 max-w-56 truncate tabular-nums">
        {displayValue ?? value}
      </span>
      {copied ? (
        <Check
          size={12}
          strokeWidth={1.8}
          aria-hidden="true"
          className="shrink-0 text-[var(--status-ok)]"
        />
      ) : (
        <Copy
          size={12}
          strokeWidth={1.8}
          aria-hidden="true"
          className="shrink-0 text-[var(--text-muted)]"
        />
      )}
    </button>
  );
}
