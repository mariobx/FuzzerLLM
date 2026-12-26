import { useEffect, useRef, useState, isValidElement } from "react";
import type { ComponentType, ReactNode } from "react";
import { Tooltip } from "@radix-ui/themes";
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

type StatusTone = "ok" | "warn" | "err" | "info" | "idle" | "success" | "warning" | "danger" | "neutral";
type BadgeTone = StatusTone | "accent";
type KpiTone = "default" | "ok" | "warn" | "err" | "info" | "neutral" | "success" | "warning" | "danger";

function normalizeStatusTone(tone: StatusTone): StatusTone {
  switch (tone) {
    case "success":
      return "ok";
    case "warning":
      return "warn";
    case "danger":
      return "err";
    case "neutral":
      return "idle";
    default:
      return tone;
  }
}

const STATUS_COLORS: Record<StatusTone, string> = {
  ok: "var(--status-ok)",
  warn: "var(--status-warn)",
  err: "var(--status-err)",
  info: "var(--status-info)",
  idle: "var(--status-idle)",
  success: "var(--status-ok)",
  warning: "var(--status-warn)",
  danger: "var(--status-err)",
  neutral: "var(--status-idle)",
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
  neutral: "var(--status-idle)",
  success: "var(--status-ok)",
  warning: "var(--status-warn)",
  danger: "var(--status-err)",
};

function resolveKpiColor(tone: KpiTone): string {
  switch (tone) {
    case "default":
    case "neutral":
      return "var(--text-primary)";
    case "ok":
    case "success":
      return "var(--status-ok)";
    case "warn":
    case "warning":
      return "var(--status-warn)";
    case "err":
    case "danger":
      return "var(--status-err)";
    case "info":
      return "var(--status-info)";
    default:
      return "var(--text-primary)";
  }
}

function joinClasses(
  ...classes: Array<string | false | null | undefined>
): string {
  return classes.filter(Boolean).join(" ");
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

  const surfaceClass = refracted ? "arena-glass-thick transition-[border-color,box-shadow] duration-150" : "arena-glass transition-[border-color,box-shadow] duration-150";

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

  return (
    <div
      className={joinClasses(
        `${surfaceClass} rounded-[14px] overflow-hidden`,
        className,
      )}
    >
      {content}
    </div>
  );
}

interface TooltipHintProps {
  content?: string;
  label?: string;
  detail?: string;
  helpKey?: string;
  children?: ReactNode;
  showIcon?: boolean;
}

export function TooltipHint({
  content,
  label,
  detail,
  helpKey,
  children,
  showIcon = false,
}: TooltipHintProps) {
  const entry = helpKey ? getGlossaryEntry(helpKey) : undefined;
  const primary =
    content ?? label ?? (entry ? `${entry.term}: ${entry.summary}` : undefined);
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
    <span className="block max-w-[230px] text-[11px] leading-[1.35] text-left">
      {primary !== undefined ? (
        <span className="block">{primary}</span>
      ) : null}
      {secondary !== undefined ? (
        <span
          className={joinClasses(
            "mt-1 block text-[10.5px] leading-4 text-[var(--text-muted)]",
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
  const normalized = normalizeStatusTone(tone);
  return (
    <span className="inline-flex items-center gap-1.5">
      <span
        aria-hidden="true"
        className={joinClasses(
          "h-[7px] w-[7px] shrink-0 rounded-full transition-opacity duration-300",
          pulse &&
            normalized === "ok" &&
            "animate-pulse motion-reduce:animate-none",
        )}
        style={{ backgroundColor: STATUS_COLORS[normalized] }}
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
  tone?: BadgeTone;
  children: ReactNode;
  helpKey?: string;
}

export function StatusBadge({
  tone = "idle",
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
  icon?: ReactNode;
  helpKey?: string;
  onClick?: () => void;
}

export function KpiTile({
  label,
  value,
  sublabel,
  tone = "default",
  icon,
  helpKey,
  onClick,
}: KpiTileProps) {
  const kpiColor = tone === "default" ? "var(--text-primary)" : resolveKpiColor(tone);
  const labelContent = helpKey ? (
    <TooltipHint helpKey={helpKey} showIcon>
      <span>{label}</span>
    </TooltipHint>
  ) : (
    <span>{label}</span>
  );

  const content = (
    <>
      <div className="flex min-h-4 items-center gap-1.5 text-[11px] font-medium uppercase tracking-wide text-[var(--text-muted)]">
        {labelContent}
        {icon !== undefined ? (
          <span className="inline-flex shrink-0 items-center text-[var(--text-muted)]">{icon}</span>
        ) : null}
      </div>
      <div
        className="font-mono-num mt-1 text-[22px] font-bold leading-7 tabular-nums"
        style={{ color: kpiColor }}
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
    "arena-glass rounded-[12px] p-3 text-left block w-full arena-glass-card-interactive transition-[border-color,box-shadow] duration-150";

  if (onClick) {
    return (
      <button
        type="button"
        onClick={onClick}
        className={joinClasses(
          tileClasses,
          "cursor-pointer transition-colors hover:border-[var(--border-subtle)] focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]",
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
  tabId?: TabId;
  actions?: ReactNode;
  items?: Array<{ label: string; value: string }>;
  children?: ReactNode;
}

export function ContextStrip({
  tabId,
  actions,
  items,
  children,
}: ContextStripProps) {
  const [hidden, setHidden] = useState(readContextStripHidden);
  const context = tabId ? TAB_CONTEXT[tabId] : undefined;

  if (tabId !== undefined) {
    const connectedTab = context
      ? Object.values(TAB_CONTEXT).find(
          (candidate) => candidate.id === context.connectsTo,
        )
      : undefined;
    const connectedLabel = connectedTab?.label ?? context?.connectsTo;
    const fullContext = `${context?.purpose ?? ""} Connects to ${connectedLabel ?? ""}.`;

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
      <div className="flex min-h-8 items-center gap-2 border-b border-[var(--border-subtle)] bg-[rgba(10,10,15,0.42)] backdrop-blur-md px-3 py-1">
        <p
          className="min-w-0 flex-1 truncate text-[11px] leading-4 text-[var(--text-secondary)]"
          title={fullContext}
        >
          {context?.purpose}{" "}
          <span className="text-[var(--text-muted)]">
            Connects to {connectedLabel ?? ""}.
          </span>
        </p>
        {actions !== undefined ? (
          <div className="flex shrink-0 items-center gap-1.5">{actions}</div>
        ) : null}
        <button
          type="button"
          aria-expanded={!hidden}
          aria-label={hidden ? "Show tab context" : "Hide tab context"}
          onClick={() => updateHidden(true)}
          className="inline-flex h-6 shrink-0 items-center gap-1 rounded-md px-1.5 text-[11px] text-[var(--text-muted)] transition-colors hover:bg-[var(--bg-elevated)] hover:text-[var(--text-secondary)] focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]"
        >
          <ChevronUp size={12} strokeWidth={1.8} aria-hidden="true" />
          Hide
        </button>
      </div>
    );
  }

  if (items && items.length > 0) {
    return (
      <div className="flex min-h-8 items-center gap-2 border-b border-[var(--border-subtle)] px-3 py-1">
        {items.map((item) => (
          <div
            key={item.label}
            className="flex min-w-0 items-center gap-1.5 text-[11px] leading-4"
          >
            <span className="text-[var(--text-muted)]">{item.label}</span>
            <span className="truncate text-[var(--text-secondary)]">{item.value}</span>
          </div>
        ))}
      </div>
    );
  }

  return children ?? null;
}

interface ContextStripItemProps {
  label: string;
  value: string;
}

export function ContextStripItem({ label, value }: ContextStripItemProps) {
  return (
    <div className="flex min-w-0 items-center gap-1.5 text-[11px] leading-4">
      <span className="text-[var(--text-muted)]">{label}</span>
      <span className="truncate text-[var(--text-secondary)]">{value}</span>
    </div>
  );
}

interface ContextStripV2Props {
  items?: Array<{ label: string; value: string }>;
  children?: ReactNode;
  hideable?: boolean;
}

export function ContextStripV2({
  items,
  children,
  hideable = true,
}: ContextStripV2Props) {
  const initialHidden = useContextStripHidden();
  const [hidden, setHidden] = useState<boolean>(initialHidden);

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

  const visibleItems = items ?? [];

  if (hidden && hideable) {
    return (
      <div className="flex h-7 items-center justify-end border-b border-[var(--border-subtle)] px-3">
        <button
          type="button"
          aria-expanded={false}
          aria-label="Show context"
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
    <div className="flex min-h-8 items-center gap-2 border-b border-[var(--border-subtle)] bg-[rgba(10,10,15,0.42)] backdrop-blur-md px-3 py-1">
      <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2">
        {visibleItems.length > 0 ? (
          visibleItems.map((item) => (
            <ContextStripItem key={item.label} label={item.label} value={item.value} />
          ))
        ) : (
          children
        )}
      </div>
      {hideable ? (
        <button
          type="button"
          aria-expanded={!hidden}
          aria-label={hidden ? "Show context" : "Hide context"}
          onClick={() => updateHidden(true)}
          className="inline-flex h-6 shrink-0 items-center gap-1 rounded-md px-1.5 text-[11px] text-[var(--text-muted)] transition-colors hover:bg-[var(--bg-elevated)] hover:text-[var(--text-secondary)] focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]"
        >
          <ChevronUp size={12} strokeWidth={1.8} aria-hidden="true" />
          Hide
        </button>
      ) : null}
    </div>
  );
}

function useContextStripHidden(): boolean {
  return readContextStripHidden();
}

interface CopyableTextProps {
  value: string;
  children?: ReactNode;
  className?: string;
  showIcon?: boolean;
  copyLabel?: string;
}

export function CopyableText({
  value,
  children,
  className,
  showIcon = true,
  copyLabel,
}: CopyableTextProps) {
  const [copied, setCopied] = useState(false);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    if (copied) {
      if (timer.current) {
        clearTimeout(timer.current);
      }
      timer.current = setTimeout(() => {
        setCopied(false);
        timer.current = null;
      }, 1200);
    }
    return () => {
      if (timer.current) {
        clearTimeout(timer.current);
        timer.current = null;
      }
    };
  }, [copied]);

  const handleCopy = async () => {
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(value);
      } else {
        return;
      }
      setCopied(true);
    } catch {
      return;
    }
  };

  return (
    <button
      type="button"
      onClick={handleCopy}
      className={joinClasses(
        "inline-flex items-center gap-1 font-mono text-[12px] leading-4 text-[var(--text-secondary)] transition-colors hover:text-[var(--text-primary)] focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]",
        className,
      )}
      title={copyLabel ?? "Copy"}
    >
      {children ?? value}
      {showIcon ? (
        <span className="inline-flex items-center text-[var(--text-muted)]">
          {copied ? (
            <Check size={12} strokeWidth={2} className="text-[var(--status-ok)]" />
          ) : (
            <Copy size={12} strokeWidth={1.8} />
          )}
        </span>
      ) : null}
    </button>
  );
}

interface InlineCodeProps {
  children: ReactNode;
  className?: string;
}

export function InlineCode({ children, className }: InlineCodeProps) {
  return (
    <code
      className={joinClasses(
        "font-mono-num rounded-sm bg-[rgba(120,120,140,0.14)] px-1 py-0.5 text-[11px] leading-4 text-[var(--text-secondary)]",
        className,
      )}
    >
      {children}
    </code>
  );
}

export interface EmptyStateProps {
  icon?: ReactNode | ComponentType<{ size?: number; strokeWidth?: number; className?: string }>;
  title: string;
  description?: string;
  action?: ReactNode;
  className?: string;
}

export function EmptyState({
  icon,
  title,
  description,
  action,
  className,
}: EmptyStateProps) {
  const renderedIcon = icon
    ? isValidElement(icon)
      ? icon
      : (() => {
          const IconComp = icon as ComponentType<{ size?: number; strokeWidth?: number; className?: string }>;
          return <IconComp size={18} strokeWidth={1.6} className="" />;
        })()
    : null;
  return (
    <div
      className={joinClasses(
        "flex flex-col items-center justify-center gap-2 rounded-[14px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-6 py-8 text-center backdrop-blur-md",
        className,
      )}
    >
      {renderedIcon ? (
        <span className="text-[var(--text-muted)]">
          {renderedIcon}
        </span>
      ) : null}
      <p className="max-w-[260px] text-[12px] font-medium leading-4 text-[var(--text-primary)]">
        {title}
      </p>
      {description ? (
        <p className="max-w-[280px] text-[11px] leading-4 text-[var(--text-muted)]">
          {description}
        </p>
      ) : null}
      {action ? <div className="mt-1">{action}</div> : null}
    </div>
  );
}

interface CopyChipProps {
  value: string;
  label?: string;
  className?: string;
}

export function CopyChip({ value, label, className }: CopyChipProps) {
  const [copied, setCopied] = useState(false);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    if (copied) {
      if (timer.current) {
        clearTimeout(timer.current);
      }
      timer.current = setTimeout(() => {
        setCopied(false);
        timer.current = null;
      }, 1200);
    }
    return () => {
      if (timer.current) {
        clearTimeout(timer.current);
        timer.current = null;
      }
    };
  }, [copied]);

  const handleCopy = async () => {
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(value);
      } else {
        return;
      }
      setCopied(true);
    } catch {
      return;
    }
  };

  return (
    <button
      type="button"
      onClick={handleCopy}
      title={value}
      aria-label={label ? `Copy ${label}` : "Copy value"}
      className={joinClasses(
        "inline-flex max-w-full items-center gap-1 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-1.5 py-0.5 font-mono text-[11px] leading-4 text-[var(--text-secondary)] transition-colors hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)] focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]",
        className,
      )}
    >
      <span className="min-w-0 flex-1 truncate">
        {(label ?? value)}
      </span>
      {copied ? (
        <Check size={11} strokeWidth={2} className="shrink-0 text-[var(--status-ok)]" />
      ) : (
        <Copy size={11} strokeWidth={1.8} className="shrink-0 text-[var(--text-muted)]" />
      )}
    </button>
  );
}