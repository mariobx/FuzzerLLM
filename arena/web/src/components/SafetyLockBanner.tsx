import { useState, useCallback } from 'react';
import { ShieldAlert, Copy, Check } from 'lucide-react';

export interface SafetyLockBannerProps {
  execEnabled: boolean;
  isReplay: boolean;
  onSwitchToCreate?: () => void;
}

const CLI_COMMAND = 'fuzzerllm studio --dangerously-execute-created-code';

export default function SafetyLockBanner({
  execEnabled,
  isReplay,
  onSwitchToCreate,
}: SafetyLockBannerProps) {
  const [copied, setCopied] = useState<boolean>(false);

  const handleCopy = useCallback(() => {
    navigator.clipboard
      .writeText(CLI_COMMAND)
      .then(() => {
        setCopied(true);
        window.setTimeout(() => setCopied(false), 1500);
      })
      .catch(() => {
        // Clipboard API unavailable or denied.
      });
  }, []);

  if (execEnabled || isReplay) {
    return null;
  }

  return (
    <div
      className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-4 py-2.5 backdrop-blur-md"
      role="status"
      aria-live="polite"
    >
      <div className="flex items-center gap-3">
        <ShieldAlert
          size={18}
          className="text-amber-400 shrink-0"
          aria-hidden="true"
        />
        <div className="flex-1 min-w-0">
          <p className="text-sm font-medium text-amber-200">
            Execution locked (Create-safe session)
          </p>
          <p className="text-xs text-amber-200/70 leading-tight">
            Live bwrap fuzzing, worker controls, crash replay, and git bisect
            return HTTP 403 until you opt in.
          </p>
          <div className="mt-1 flex flex-wrap items-center gap-2">
            <code className="font-mono text-[11px] bg-black/30 border border-amber-500/20 rounded px-1.5 py-0.5 text-amber-300">
              {CLI_COMMAND}
            </code>
            <button
              type="button"
              onClick={handleCopy}
              className="inline-flex items-center gap-1 text-xs text-amber-200 hover:text-amber-100 transition-colors"
              aria-label={copied ? 'Copied to clipboard' : 'Copy command to clipboard'}
            >
              {copied ? <Check size={12} /> : <Copy size={12} />}
              {copied ? 'Copied' : 'Copy command'}
            </button>
            {onSwitchToCreate && (
              <button
                type="button"
                onClick={onSwitchToCreate}
                className="text-xs text-sky-300 hover:text-sky-200 underline underline-offset-2 transition-colors"
                aria-label="Open Create Studio"
              >
                Open Create Studio
              </button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}