import { getAuthToken } from "../lib/api";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { CSSProperties } from "react";
import { Button, Dialog, Flex, Text, TextField } from "@radix-ui/themes";
import {
  AlertCircle,
  CheckCircle2,
  KeyRound,
  Loader2,
  RefreshCw,
  ShieldCheck,
  Trash2,
  X,
} from "lucide-react";

export type ProviderProtocol = "open_ai" | "anthropic" | "gemini";

export interface ProviderPreset {
  id: string;
  label: string;
  category: string;
  default_url: string;
  protocol: ProviderProtocol;
  env_key: string;
  default_model: string;
}

export interface ProviderStatusEntry {
  id?: string;
  provider_id?: string;
  key?: string;
  label?: string;
  name?: string;
  category?: string;
  status?: string;
  configured?: boolean;
  env_detected?: boolean;
  env_configured?: boolean;
  has_env_key?: boolean;
  has_key?: boolean;
  source?: string | null;
  masked_key?: string | null;
  key_hint?: string | null;
  masked_api_key?: string | null;
  base_url?: string | null;
  default_url?: string | null;
  protocol?: string | null;
  default_model?: string | null;
  model?: string | null;
}

export interface ProviderTestResult {
  ok: boolean;
  status_code: number;
  latency_ms: number;
  models: string[];
  error?: string;
}

export interface ByokProvidersDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  providers: ProviderStatusEntry[];
  onProvidersUpdated: () => Promise<void> | void;
}

type UnknownRecord = Record<string, unknown>;
type StatusTone = "ok" | "info" | "idle";

interface InternalPreset extends ProviderPreset {
  raw: UnknownRecord;
}

interface TestResultView {
  ok: boolean;
  httpStatus: number | null;
  latencyMs: number | null;
  modelCount: number | null;
  models: string[];
  error: string | null;
}

const FALLBACK_PRESETS: InternalPreset[] = [
  {
    id: "openai",
    label: "OpenAI",
    category: "Frontier API",
    default_url: "https://api.openai.com/v1",
    protocol: "open_ai",
    env_key: "OPENAI_API_KEY",
    default_model: "gpt-4o-mini",
    raw: {},
  },
  {
    id: "anthropic",
    label: "Anthropic Claude",
    category: "Frontier API",
    default_url: "https://api.anthropic.com",
    protocol: "anthropic",
    env_key: "ANTHROPIC_API_KEY",
    default_model: "claude-3-5-sonnet-latest",
    raw: {},
  },
  {
    id: "gemini",
    label: "Google Gemini",
    category: "Frontier API",
    default_url: "https://generativelanguage.googleapis.com",
    protocol: "gemini",
    env_key: "GEMINI_API_KEY",
    default_model: "gemini-2.0-flash",
    raw: {},
  },
  {
    id: "openrouter",
    label: "OpenRouter",
    category: "Aggregator",
    default_url: "https://openrouter.ai/api/v1",
    protocol: "open_ai",
    env_key: "OPENROUTER_API_KEY",
    default_model: "openai/gpt-4o-mini",
    raw: {},
  },
  {
    id: "nous_research",
    label: "Nous Research",
    category: "OpenAI Compatible",
    default_url: "https://inference-api.nousresearch.com/v1",
    protocol: "open_ai",
    env_key: "NOUS_API_KEY",
    default_model: "",
    raw: {},
  },
  {
    id: "kimi_coding",
    label: "Kimi Coding",
    category: "OpenAI Compatible",
    default_url: "https://api.moonshot.cn/v1",
    protocol: "open_ai",
    env_key: "KIMI_API_KEY",
    default_model: "kimi-k2-0711-preview",
    raw: {},
  },
  {
    id: "deepseek",
    label: "DeepSeek",
    category: "OpenAI Compatible",
    default_url: "https://api.deepseek.com/v1",
    protocol: "open_ai",
    env_key: "DEEPSEEK_API_KEY",
    default_model: "deepseek-chat",
    raw: {},
  },
  {
    id: "murmur",
    label: "Murmur Local Gateway",
    category: "Local",
    default_url: "http://127.0.0.1:11435/v1",
    protocol: "open_ai",
    env_key: "MURMUR_GATEWAY_API_KEY",
    default_model: "",
    raw: {},
  },
  {
    id: "colab_gpu_tunnel",
    label: "Colab GPU Tunnel",
    category: "Tunnel",
    default_url: "http://127.0.0.1:8000/v1",
    protocol: "open_ai",
    env_key: "COLAB_TUNNEL_API_KEY",
    default_model: "",
    raw: {},
  },
  {
    id: "custom_openai_endpoint",
    label: "Custom OpenAI Endpoint",
    category: "Custom",
    default_url: "",
    protocol: "open_ai",
    env_key: "CUSTOM_OPENAI_API_KEY",
    default_model: "",
    raw: {},
  },
];

const SECURITY_NOTE =
  "API keys are written locally with 0600 permissions and resolved strictly server side. Raw keys are never sent back to the browser.";

const MONO_STYLE: CSSProperties = {
  fontFamily: "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace",
  fontVariantNumeric: "tabular-nums",
};

const INPUT_STYLE: CSSProperties = {
  width: "100%",
  minHeight: "32px",
  borderRadius: "6px",
  border: "1px solid var(--border-default)",
  backgroundColor: "var(--bg-surface)",
  color: "var(--text-primary)",
  padding: "6px 8px",
  fontSize: "12px",
  lineHeight: "18px",
  outline: "none",
};

const SELECT_STYLE: CSSProperties = {
  ...INPUT_STYLE,
  appearance: "auto",
};

const FIELD_LABEL_STYLE: CSSProperties = {
  display: "block",
  marginBottom: "4px",
  fontSize: "11px",
  fontWeight: 600,
  lineHeight: "16px",
  color: "var(--text-secondary)",
};

function isRecord(value: unknown): value is UnknownRecord {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function toRecord(value: unknown): UnknownRecord | null {
  return isRecord(value) ? value : null;
}

function readString(record: UnknownRecord | null, keys: string[]): string | undefined {
  if (!record) {
    return undefined;
  }

  for (const key of keys) {
    const value = record[key];
    if (typeof value === "string") {
      const trimmed = value.trim();
      if (trimmed.length > 0) {
        return trimmed;
      }
    }
  }

  return undefined;
}

function readBoolean(record: UnknownRecord | null, keys: string[]): boolean | undefined {
  if (!record) {
    return undefined;
  }

  for (const key of keys) {
    const value = record[key];
    if (typeof value === "boolean") {
      return value;
    }
  }

  return undefined;
}

function readNumber(record: UnknownRecord | null, keys: string[]): number | undefined {
  if (!record) {
    return undefined;
  }

  for (const key of keys) {
    const value = record[key];
    if (typeof value === "number" && Number.isFinite(value)) {
      return value;
    }
    if (typeof value === "string" && value.trim().length > 0) {
      const parsed = Number(value);
      if (Number.isFinite(parsed)) {
        return parsed;
      }
    }
  }

  return undefined;
}

function normalizeProtocol(value: unknown): ProviderProtocol {
  if (typeof value !== "string") {
    return "open_ai";
  }

  const normalized = value.trim().toLowerCase().replace(/[\s-]+/g, "_");
  if (normalized === "anthropic" || normalized === "claude") {
    return "anthropic";
  }
  if (normalized === "gemini" || normalized === "google" || normalized === "google_gemini") {
    return "gemini";
  }
  return "open_ai";
}

function slugify(value: string): string {
  return value
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "");
}

function extractRecordList(payload: unknown): UnknownRecord[] | null {
  if (Array.isArray(payload)) {
    return payload.filter(isRecord);
  }

  if (!isRecord(payload)) {
    return null;
  }

  const candidateKeys = ["presets", "providers", "items", "results", "data"];
  for (const key of candidateKeys) {
    const candidate = payload[key];
    if (Array.isArray(candidate)) {
      return candidate.filter(isRecord);
    }
    if (isRecord(candidate)) {
      return Object.entries(candidate)
        .filter(([, value]) => isRecord(value))
        .map(([entryKey, value]) => {
          const record = value as UnknownRecord;
          if (typeof record.id === "string" || typeof record.provider_id === "string") {
            return record;
          }
          return { id: entryKey, ...record };
        });
    }
  }

  const values = Object.values(payload);
  if (values.length > 0 && values.every(isRecord)) {
    return Object.entries(payload)
      .filter(([, value]) => isRecord(value))
      .map(([entryKey, value]) => {
        const record = value as UnknownRecord;
        if (typeof record.id === "string" || typeof record.provider_id === "string") {
          return record;
        }
        return { id: entryKey, ...record };
      });
  }

  return null;
}

function normalizePreset(raw: UnknownRecord, index: number): InternalPreset | null {
  const nested = toRecord(raw.preset);
  const source: UnknownRecord = nested ? { ...nested, ...raw } : raw;

  const label =
    readString(source, ["label", "name", "title", "display_name"]) ??
    readString(source, ["id", "provider_id", "key"]);
  if (!label) {
    return null;
  }

  const id =
    readString(source, ["id", "provider_id", "key", "slug"]) ??
    slugify(label) ??
    `provider_${index}`;

  const category =
    readString(source, ["category", "group", "kind", "type"]) ?? "Provider";

  const defaultUrl =
    readString(source, ["default_url", "base_url", "url", "endpoint"]) ?? "";

  const protocol = normalizeProtocol(
    readString(source, ["protocol", "api_protocol", "format"]),
  );

  const envKey =
    readString(source, ["env_key", "env_var", "api_key_env", "env"]) ?? "";

  const defaultModel =
    readString(source, ["default_model", "model", "model_id"]) ?? "";

  return {
    id,
    label,
    category,
    default_url: defaultUrl,
    protocol,
    env_key: envKey,
    default_model: defaultModel,
    raw: source,
  };
}

function normalizePresets(payload: unknown): InternalPreset[] | null {
  const records = extractRecordList(payload);
  if (records === null) {
    return null;
  }

  const presets: InternalPreset[] = [];
  records.forEach((record, index) => {
    const preset = normalizePreset(record, index);
    if (preset) {
      presets.push(preset);
    }
  });
  return presets;
}

function findStatusRecord(
  preset: InternalPreset,
  providers: ProviderStatusEntry[],
): UnknownRecord | null {
  const presetIds = new Set<string>([preset.id.toLowerCase()]);
  const rawId = readString(preset.raw, ["provider_id", "key", "id"]);
  if (rawId) {
    presetIds.add(rawId.toLowerCase());
  }

  for (const entry of providers) {
    const record = toRecord(entry);
    if (!record) {
      continue;
    }

    const entryIds = [
      readString(record, ["id", "provider_id", "key"]),
      readString(record, ["label", "name"]),
    ].filter((value): value is string => value !== undefined);

    for (const entryId of entryIds) {
      if (presetIds.has(entryId.toLowerCase())) {
        return record;
      }
    }
  }

  const presetLabel = preset.label.toLowerCase();
  for (const entry of providers) {
    const record = toRecord(entry);
    if (!record) {
      continue;
    }
    const entryLabel = readString(record, ["label", "name"]);
    if (entryLabel && entryLabel.toLowerCase() === presetLabel) {
      return record;
    }
  }

  return null;
}

function resolveStatusTone(
  preset: InternalPreset,
  statusRecord: UnknownRecord | null,
): StatusTone {
  const merged: UnknownRecord = statusRecord
    ? { ...preset.raw, ...statusRecord }
    : preset.raw;

  const statusText = readString(merged, ["status", "state"])?.toLowerCase();
  if (
    statusText === "ok" ||
    statusText === "configured" ||
    statusText === "ready" ||
    statusText === "active"
  ) {
    return "ok";
  }
  if (
    statusText === "info" ||
    statusText === "env" ||
    statusText === "env_detected" ||
    statusText === "environment"
  ) {
    return "info";
  }
  if (
    statusText === "idle" ||
    statusText === "not_set" ||
    statusText === "unconfigured" ||
    statusText === "missing"
  ) {
    return "idle";
  }

  const configured = readBoolean(merged, ["configured", "is_configured"]);
  if (configured === true) {
    return "ok";
  }

  const envDetected =
    readBoolean(merged, [
      "env_detected",
      "env_configured",
      "has_env_key",
      "env_present",
      "using_env",
    ]) === true;
  const source = readString(merged, ["source", "key_source"])?.toLowerCase();
  if (envDetected || source === "env" || source === "environment" || source === "env_var") {
    return "info";
  }

  const hint = readString(merged, [
    "masked_key",
    "key_hint",
    "masked_api_key",
    "api_key_hint",
    "key_preview",
  ]);
  if (hint) {
    return "ok";
  }

  const hasKey = readBoolean(merged, ["has_key", "key_present"]);
  if (hasKey === true) {
    return "ok";
  }

  return "idle";
}

function statusLabel(tone: StatusTone): string {
  if (tone === "ok") {
    return "Configured";
  }
  if (tone === "info") {
    return "Env Detected";
  }
  return "Not Set";
}

function statusColor(tone: StatusTone): string {
  if (tone === "ok") {
    return "var(--status-ok, var(--chart-cov))";
  }
  if (tone === "info") {
    return "var(--status-info, var(--chart-execs))";
  }
  return "var(--text-muted)";
}

function safeKeyHint(record: UnknownRecord | null): string | null {
  if (!record) {
    return null;
  }

  const candidate = readString(record, [
    "masked_key",
    "key_hint",
    "masked_api_key",
    "api_key_hint",
    "key_preview",
  ]);
  if (!candidate) {
    return null;
  }

  const cleaned = candidate.replace(/[\u0000-\u001f\u007f]/g, "").trim();
  if (!cleaned || cleaned.length > 64) {
    return null;
  }

  const looksMasked =
    cleaned.includes("...") ||
    cleaned.includes("*") ||
    cleaned.includes("\u2022") ||
    cleaned.includes("\u2026");
  if (!looksMasked) {
    return null;
  }

  return cleaned;
}

function redactSecrets(text: string, secrets: string[]): string {
  let output = text;
  for (const secret of secrets) {
    const trimmed = secret.trim();
    if (trimmed.length >= 4) {
      output = output.split(trimmed).join("[redacted]");
    }
  }
  output = output.replace(/\b(?:sk|rk|pk|key)-[A-Za-z0-9_-]{4,}\b/g, "[redacted]");
  output = output.replace(/Bearer\s+[A-Za-z0-9._~+/=-]+/gi, "Bearer [redacted]");
  return output;
}

function extractErrorMessage(payload: unknown, fallback: string): string {
  if (typeof payload === "string" && payload.trim().length > 0) {
    return payload.trim();
  }

  if (!isRecord(payload)) {
    return fallback;
  }

  const direct = readString(payload, ["error", "detail", "message", "error_message"]);
  if (direct) {
    return direct;
  }

  const nestedError = toRecord(payload.error);
  if (nestedError) {
    const nestedMessage = readString(nestedError, ["message", "detail", "error"]);
    if (nestedMessage) {
      return nestedMessage;
    }
  }

  const nestedDetail = toRecord(payload.detail);
  if (nestedDetail) {
    const nestedMessage = readString(nestedDetail, ["message", "detail", "error"]);
    if (nestedMessage) {
      return nestedMessage;
    }
  }

  return fallback;
}

function extractModels(payload: unknown): string[] {
  if (!isRecord(payload)) {
    return [];
  }

  const candidates: unknown[] = [];
  const directKeys = ["models", "model_ids", "available_models"];
  for (const key of directKeys) {
    if (Array.isArray(payload[key])) {
      candidates.push(...(payload[key] as unknown[]));
    }
  }

  const data = payload.data;
  if (Array.isArray(data)) {
    candidates.push(...data);
  } else if (isRecord(data) && Array.isArray(data.models)) {
    candidates.push(...data.models);
  }

  const models: string[] = [];
  const seen = new Set<string>();

  for (const candidate of candidates) {
    let modelId: string | undefined;
    if (typeof candidate === "string") {
      modelId = candidate.trim();
    } else if (isRecord(candidate)) {
      modelId = readString(candidate, ["id", "name", "model", "model_id"]);
    }

    if (modelId && !seen.has(modelId)) {
      seen.add(modelId);
      models.push(modelId);
    }
  }

  return models;
}

async function readResponsePayload(response: Response): Promise<unknown> {
  const text = await response.text();
  if (!text) {
    return null;
  }

  try {
    return JSON.parse(text) as unknown;
  } catch {
    return text;
  }
}

function parseTestResult(
  payload: unknown,
  response: Response,
  measuredLatencyMs: number,
  secrets: string[],
): TestResultView {
  const record = toRecord(payload);
  const models = extractModels(payload);

  const explicitOk =
    readBoolean(record, ["ok", "success"]) ??
    (response.ok ? undefined : false);

  const explicitError = record
    ? readString(record, ["error", "error_message", "detail", "message"])
    : undefined;

  const ok =
    response.ok &&
    explicitOk !== false &&
    !(explicitError && explicitOk !== true);

  const httpStatus =
    readNumber(record, ["status_code", "http_status", "statusCode"]) ??
    (typeof response.status === "number" ? response.status : null);

  const latencyMs =
    readNumber(record, ["latency_ms", "latencyMs", "latency"]) ??
    measuredLatencyMs;

  const modelCount =
    readNumber(record, ["model_count", "models_count", "count"]) ??
    (models.length > 0 ? models.length : null);

  let error: string | null = null;
  if (!ok) {
    const fallback = response.ok
      ? "Connection test failed."
      : `HTTP ${response.status}${response.statusText ? ` ${response.statusText}` : ""}`;
    error = redactSecrets(
      explicitError ?? extractErrorMessage(payload, fallback),
      secrets,
    );
  }

  return {
    ok,
    httpStatus,
    latencyMs,
    modelCount,
    models,
    error,
  };
}

function StatusPill({ tone }: { tone: StatusTone }) {
  const color = statusColor(tone);
  return (
    <span
      data-status={tone}
      style={{
        display: "inline-flex",
        alignItems: "center",
        gap: "5px",
        borderRadius: "999px",
        border: `1px solid color-mix(in srgb, ${color} 32%, transparent)`,
        backgroundColor: `color-mix(in srgb, ${color} 10%, transparent)`,
        color,
        padding: "1px 7px",
        fontSize: "10px",
        fontWeight: 600,
        lineHeight: "16px",
        whiteSpace: "nowrap",
      }}
    >
      <span
        aria-hidden="true"
        style={{
          width: "6px",
          height: "6px",
          borderRadius: "999px",
          backgroundColor: color,
          flexShrink: 0,
        }}
      />
      {statusLabel(tone)}
    </span>
  );
}

export function ByokProvidersDialog({
  open,
  onOpenChange,
  providers,
  onProvidersUpdated,
}: ByokProvidersDialogProps) {
  const [presets, setPresets] = useState<InternalPreset[]>([]);
  const [presetsLoading, setPresetsLoading] = useState(false);
  const [presetsError, setPresetsError] = useState<string | null>(null);

  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [baseUrl, setBaseUrl] = useState("");
  const [protocol, setProtocol] = useState<ProviderProtocol>("open_ai");
  const [apiKey, setApiKey] = useState("");
  const [defaultModel, setDefaultModel] = useState("");
  const [fetchedModels, setFetchedModels] = useState<string[]>([]);

  const [testing, setTesting] = useState(false);
  const [saving, setSaving] = useState(false);
  const [removing, setRemoving] = useState(false);
  const [testResult, setTestResult] = useState<TestResultView | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [formNotice, setFormNotice] = useState<string | null>(null);

  const mountedRef = useRef(true);
  const loadSequenceRef = useRef(0);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const loadPresets = useCallback(async () => {
    const sequence = ++loadSequenceRef.current;
    setPresetsLoading(true);
    setPresetsError(null);

    try {
      const response = await fetch("/api/v1/providers", {
        method: "GET",
        headers: withAuthHeaders({ Accept: "application/json" }),
      });
      const payload = await readResponsePayload(response);

      if (!response.ok) {
        const message = redactSecrets(
          extractErrorMessage(
            payload,
            `HTTP ${response.status}${response.statusText ? ` ${response.statusText}` : ""}`,
          ),
          [],
        );
        throw new Error(message);
      }

      const normalized = normalizePresets(payload);
      if (normalized === null) {
        throw new Error("Provider presets response was not recognized.");
      }

      if (mountedRef.current && sequence === loadSequenceRef.current) {
        setPresets(normalized);
      }
    } catch (error) {
      if (mountedRef.current && sequence === loadSequenceRef.current) {
        const message =
          error instanceof Error && error.message
            ? error.message
            : "Could not load provider presets.";
        setPresetsError(redactSecrets(message, []));
        setPresets((current) => (current.length > 0 ? current : FALLBACK_PRESETS));
      }
    } finally {
      if (mountedRef.current && sequence === loadSequenceRef.current) {
        setPresetsLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    if (!open) {
      setApiKey("");
      return;
    }
    void loadPresets();
  }, [open, loadPresets]);

  const selectedPreset = useMemo(
    () => presets.find((preset) => preset.id === selectedId) ?? null,
    [presets, selectedId],
  );

  const selectedStatusRecord = useMemo(
    () => (selectedPreset ? findStatusRecord(selectedPreset, providers) : null),
    [selectedPreset, providers],
  );

  const selectedTone = useMemo(
    () =>
      selectedPreset
        ? resolveStatusTone(selectedPreset, selectedStatusRecord)
        : "idle",
    [selectedPreset, selectedStatusRecord],
  );

  const handleOpenChange = useCallback(
    (nextOpen: boolean) => {
      if (!nextOpen) {
        setApiKey("");
        setFormError(null);
        setFormNotice(null);
      }
      onOpenChange(nextOpen);
    },
    [onOpenChange],
  );

  const selectPreset = useCallback(
    (preset: InternalPreset) => {
      const statusRecord = findStatusRecord(preset, providers);
      const statusBaseUrl = readString(statusRecord, ["base_url", "default_url"]);
      const statusProtocol = readString(statusRecord, ["protocol"]);
      const statusModel = readString(statusRecord, ["default_model", "model"]);

      setSelectedId(preset.id);
      setBaseUrl(preset.default_url || statusBaseUrl || "");
      setProtocol(
        preset.protocol || normalizeProtocol(statusProtocol),
      );
      setApiKey("");
      setDefaultModel(preset.default_model || statusModel || "");
      setFetchedModels([]);
      setTestResult(null);
      setFormError(null);
      setFormNotice(null);
    },
    [providers],
  );

  const clearSelection = useCallback(() => {
    setSelectedId(null);
    setBaseUrl("");
    setProtocol("open_ai");
    setApiKey("");
    setDefaultModel("");
    setFetchedModels([]);
    setTestResult(null);
    setFormError(null);
    setFormNotice(null);
  }, []);

  const handleTestConnection = useCallback(async () => {
    if (!selectedPreset) {
      return;
    }

    const trimmedBaseUrl = baseUrl.trim();
    if (!trimmedBaseUrl) {
      setFormError("Enter a Base URL before testing.");
      setFormNotice(null);
      return;
    }

    setTesting(true);
    setFormError(null);
    setFormNotice(null);
    setTestResult(null);

    const startedAt =
      typeof performance !== "undefined" && typeof performance.now === "function"
        ? performance.now()
        : Date.now();

    const requestBody: Record<string, string> = {
      base_url: trimmedBaseUrl,
      protocol,
    };
    if (apiKey.trim().length > 0) {
      requestBody.api_key = apiKey;
    }

    try {
      const response = await fetch(
        `/api/v1/providers/${encodeURIComponent(selectedPreset.id)}/test`,
        {
          method: "POST",
          headers: withAuthHeaders({
            "Content-Type": "application/json",
            Accept: "application/json",
          }),
          body: JSON.stringify(requestBody),
        },
      );

      const payload = await readResponsePayload(response);
      const finishedAt =
        typeof performance !== "undefined" && typeof performance.now === "function"
          ? performance.now()
          : Date.now();
      const measuredLatencyMs = Math.max(0, Math.round(finishedAt - startedAt));

      const parsed = parseTestResult(
        payload,
        response,
        measuredLatencyMs,
        [apiKey],
      );

      if (!mountedRef.current) {
        return;
      }

      setTestResult(parsed);
      setFetchedModels(parsed.models);

      if (parsed.ok && parsed.models.length > 0) {
        setDefaultModel((current) => {
          if (current.trim().length > 0) {
            return current;
          }
          return parsed.models[0] ?? current;
        });
      }

      if (!parsed.ok) {
        setFormError(parsed.error ?? "Connection test failed.");
      }
    } catch (error) {
      if (!mountedRef.current) {
        return;
      }
      const message =
        error instanceof Error && error.message
          ? error.message
          : "Connection test failed.";
      const safeMessage = redactSecrets(message, [apiKey]);
      setTestResult({
        ok: false,
        httpStatus: null,
        latencyMs: null,
        modelCount: null,
        models: [],
        error: safeMessage,
      });
      setFormError(safeMessage);
    } finally {
      if (mountedRef.current) {
        setTesting(false);
      }
    }
  }, [selectedPreset, baseUrl, protocol, apiKey]);

  const handleSaveProvider = useCallback(async () => {
    if (!selectedPreset) {
      return;
    }

    const trimmedBaseUrl = baseUrl.trim();
    if (!trimmedBaseUrl) {
      setFormError("Enter a Base URL before saving.");
      setFormNotice(null);
      return;
    }

    setSaving(true);
    setFormError(null);
    setFormNotice(null);

    const requestBody: Record<string, string> = {
      id: selectedPreset.id,
      label: selectedPreset.label,
      base_url: trimmedBaseUrl,
      protocol,
      default_model: defaultModel.trim(),
    };
    if (apiKey.trim().length > 0) {
      requestBody.api_key = apiKey;
    }

    try {
      const response = await fetch("/api/v1/providers", {
        method: "POST",
        headers: withAuthHeaders({
          "Content-Type": "application/json",
          Accept: "application/json",
        }),
        body: JSON.stringify(requestBody),
      });

      const payload = await readResponsePayload(response);
      if (!response.ok) {
        const fallback = `HTTP ${response.status}${response.statusText ? ` ${response.statusText}` : ""}`;
        throw new Error(
          redactSecrets(extractErrorMessage(payload, fallback), [apiKey]),
        );
      }

      if (!mountedRef.current) {
        return;
      }

      setApiKey("");
      setFormNotice("Provider saved.");
      await Promise.resolve(onProvidersUpdated());
      await loadPresets();
    } catch (error) {
      if (!mountedRef.current) {
        return;
      }
      const message =
        error instanceof Error && error.message
          ? error.message
          : "Could not save provider.";
      setFormError(redactSecrets(message, [apiKey]));
    } finally {
      if (mountedRef.current) {
        setSaving(false);
      }
    }
  }, [
    selectedPreset,
    baseUrl,
    protocol,
    defaultModel,
    apiKey,
    onProvidersUpdated,
    loadPresets,
  ]);

  const handleRemoveProvider = useCallback(async () => {
    if (!selectedPreset) {
      return;
    }

    setRemoving(true);
    setFormError(null);
    setFormNotice(null);

    try {
      const response = await fetch(
        `/api/v1/providers/${encodeURIComponent(selectedPreset.id)}`,
        {
          method: "DELETE",
          headers: withAuthHeaders({ Accept: "application/json" }),
        },
      );

      const payload = await readResponsePayload(response);
      if (!response.ok) {
        const fallback = `HTTP ${response.status}${response.statusText ? ` ${response.statusText}` : ""}`;
        throw new Error(
          redactSecrets(extractErrorMessage(payload, fallback), [apiKey]),
        );
      }

      if (!mountedRef.current) {
        return;
      }

      setApiKey("");
      setTestResult(null);
      setFetchedModels([]);
      setFormNotice("Provider removed.");
      await Promise.resolve(onProvidersUpdated());
      await loadPresets();
    } catch (error) {
      if (!mountedRef.current) {
        return;
      }
      const message =
        error instanceof Error && error.message
          ? error.message
          : "Could not remove provider.";
      setFormError(redactSecrets(message, [apiKey]));
    } finally {
      if (mountedRef.current) {
        setRemoving(false);
      }
    }
  }, [selectedPreset, apiKey, onProvidersUpdated, loadPresets]);

  const busy = testing || saving || removing;

  const modelSelectValue = fetchedModels.includes(defaultModel)
    ? defaultModel
    : "";

  return (
    <Dialog.Root open={open} onOpenChange={handleOpenChange}>
      <Dialog.Content
        maxWidth="820px"
        style={{
          backgroundColor: "var(--bg-elevated)",
          border: "1px solid var(--border-default)",
          color: "var(--text-primary)",
          borderRadius: "10px",
          padding: "16px",
        }}
      >
        <Flex direction="column" gap="4">
          <Flex align="start" justify="between" gap="3">
            <div style={{ minWidth: 0 }}>
              <Flex align="center" gap="2">
                <KeyRound
                  size={16}
                  strokeWidth={1.8}
                  aria-hidden="true"
                  style={{ color: "var(--accent-primary)", flexShrink: 0 }}
                />
                <Dialog.Title
                  style={{
                    margin: 0,
                    fontSize: "15px",
                    fontWeight: 600,
                    lineHeight: "22px",
                    color: "var(--text-primary)",
                  }}
                >
                  Provider API Keys
                </Dialog.Title>
              </Flex>
              <Dialog.Description
                style={{
                  margin: "4px 0 0",
                  fontSize: "12px",
                  lineHeight: "18px",
                  color: "var(--text-secondary)",
                }}
              >
                Pick a provider preset, test the connection, and save your key locally.
              </Dialog.Description>
            </div>

            <Flex align="center" gap="2" style={{ flexShrink: 0 }}>
              <Button
                type="button"
                variant="soft"
                color="gray"
                size="1"
                disabled={presetsLoading}
                onClick={() => {
                  void loadPresets();
                }}
                aria-label="Refresh provider presets"
              >
                <RefreshCw
                  size={13}
                  strokeWidth={1.8}
                  aria-hidden="true"
                  style={{
                    animation: presetsLoading
                      ? "spin 1s linear infinite"
                      : undefined,
                  }}
                />
                Refresh
              </Button>
              <Dialog.Close>
                <Button
                  type="button"
                  variant="ghost"
                  color="gray"
                  size="1"
                  aria-label="Close provider dialog"
                >
                  <X size={15} strokeWidth={1.8} aria-hidden="true" />
                </Button>
              </Dialog.Close>
            </Flex>
          </Flex>

          {presetsError ? (
            <div
              role="alert"
              style={{
                display: "flex",
                alignItems: "flex-start",
                gap: "8px",
                borderRadius: "6px",
                border: "1px solid color-mix(in srgb, var(--status-err) 35%, transparent)",
                backgroundColor: "color-mix(in srgb, var(--status-err) 10%, transparent)",
                padding: "8px 10px",
                fontSize: "12px",
                lineHeight: "18px",
                color: "var(--status-err)",
              }}
            >
              <AlertCircle
                size={14}
                strokeWidth={1.8}
                aria-hidden="true"
                style={{ flexShrink: 0, marginTop: "2px" }}
              />
              <span>{presetsError}</span>
            </div>
          ) : null}

          <div>
            <Flex align="center" justify="between" gap="2" style={{ marginBottom: "8px" }}>
              <Text
                size="1"
                weight="bold"
                style={{
                  textTransform: "uppercase",
                  letterSpacing: "0.04em",
                  color: "var(--text-muted)",
                }}
              >
                Provider Presets
              </Text>
              {presetsLoading ? (
                <Flex align="center" gap="1">
                  <Loader2
                    size={12}
                    strokeWidth={1.8}
                    aria-hidden="true"
                    style={{ color: "var(--text-muted)" }}
                  />
                  <Text size="1" style={{ color: "var(--text-muted)" }}>
                    Loading
                  </Text>
                </Flex>
              ) : null}
            </Flex>

            <div
              style={{
                display: "grid",
                gridTemplateColumns: "repeat(auto-fill, minmax(220px, 1fr))",
                gap: "8px",
                maxHeight: "260px",
                overflowY: "auto",
                paddingRight: "2px",
              }}
            >
              {presets.map((preset) => {
                const statusRecord = findStatusRecord(preset, providers);
                const tone = resolveStatusTone(preset, statusRecord);
                const hint = safeKeyHint(statusRecord);
                const isSelected = preset.id === selectedId;

                return (
                  <button
                    key={preset.id}
                    type="button"
                    aria-pressed={isSelected}
                    onClick={() => selectPreset(preset)}
                    style={{
                      display: "flex",
                      flexDirection: "column",
                      alignItems: "stretch",
                      gap: "6px",
                      width: "100%",
                      minHeight: "78px",
                      borderRadius: "8px",
                      border: isSelected
                        ? "1px solid var(--accent-primary)"
                        : "1px solid var(--border-default)",
                      backgroundColor: isSelected
                        ? "color-mix(in srgb, var(--accent-primary) 8%, var(--bg-surface))"
                        : "var(--bg-surface)",
                      padding: "9px 10px",
                      textAlign: "left",
                      cursor: "pointer",
                      color: "var(--text-primary)",
                    }}
                  >
                    <Flex align="start" justify="between" gap="2">
                      <div style={{ minWidth: 0 }}>
                        <div
                          style={{
                            fontSize: "12px",
                            fontWeight: 600,
                            lineHeight: "17px",
                            color: "var(--text-primary)",
                            overflow: "hidden",
                            textOverflow: "ellipsis",
                            whiteSpace: "nowrap",
                          }}
                        >
                          {preset.label}
                        </div>
                        <div
                          style={{
                            marginTop: "1px",
                            fontSize: "10px",
                            lineHeight: "15px",
                            color: "var(--text-muted)",
                            overflow: "hidden",
                            textOverflow: "ellipsis",
                            whiteSpace: "nowrap",
                          }}
                        >
                          {preset.category}
                        </div>
                      </div>
                      <StatusPill tone={tone} />
                    </Flex>

                    <div
                      style={{
                        ...MONO_STYLE,
                        fontSize: "10px",
                        lineHeight: "15px",
                        color: hint ? "var(--text-secondary)" : "var(--text-muted)",
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                        whiteSpace: "nowrap",
                      }}
                    >
                      {hint ?? "No key hint"}
                    </div>
                  </button>
                );
              })}
            </div>
          </div>

          {selectedPreset ? (
            <div
              style={{
                borderRadius: "8px",
                border: "1px solid var(--border-default)",
                backgroundColor: "var(--bg-surface)",
                padding: "12px",
              }}
            >
              <Flex align="center" justify="between" gap="2" style={{ marginBottom: "10px" }}>
                <Flex align="center" gap="2" style={{ minWidth: 0 }}>
                  <div
                    style={{
                      fontSize: "13px",
                      fontWeight: 600,
                      lineHeight: "19px",
                      color: "var(--text-primary)",
                      overflow: "hidden",
                      textOverflow: "ellipsis",
                      whiteSpace: "nowrap",
                    }}
                  >
                    {selectedPreset.label}
                  </div>
                  <StatusPill tone={selectedTone} />
                </Flex>
                <Button
                  type="button"
                  variant="ghost"
                  color="gray"
                  size="1"
                  disabled={busy}
                  onClick={clearSelection}
                >
                  Close form
                </Button>
              </Flex>

              <div
                style={{
                  display: "grid",
                  gridTemplateColumns: "minmax(0, 1fr) 180px",
                  gap: "10px",
                }}
              >
                <div>
                  <label htmlFor="byok-base-url" style={FIELD_LABEL_STYLE}>
                    Base URL
                  </label>
                  <input
                    id="byok-base-url"
                    type="url"
                    value={baseUrl}
                    onChange={(event) => setBaseUrl(event.target.value)}
                    placeholder="https://api.example.com/v1"
                    autoComplete="off"
                    spellCheck={false}
                    style={INPUT_STYLE}
                  />
                </div>

                <div>
                  <label htmlFor="byok-protocol" style={FIELD_LABEL_STYLE}>
                    Protocol
                  </label>
                  <select
                    id="byok-protocol"
                    value={protocol}
                    onChange={(event) =>
                      setProtocol(normalizeProtocol(event.target.value))
                    }
                    style={SELECT_STYLE}
                  >
                    <option value="open_ai">open_ai</option>
                    <option value="anthropic">anthropic</option>
                    <option value="gemini">gemini</option>
                  </select>
                </div>
              </div>

              <div style={{ marginTop: "10px" }}>
                <label htmlFor="byok-api-key" style={FIELD_LABEL_STYLE}>
                  API Key
                </label>
                <TextField.Root
                  id="byok-api-key"
                  type="password"
                  value={apiKey}
                  onChange={(event) => setApiKey(event.target.value)}
                  placeholder="Leave blank to keep existing key or env var"
                  autoComplete="new-password"
                  spellCheck={false}
                  style={{
                    backgroundColor: "var(--bg-surface)",
                    border: "1px solid var(--border-default)",
                    color: "var(--text-primary)",
                  }}
                />
              </div>

              <div
                style={{
                  display: "grid",
                  gridTemplateColumns: "minmax(0, 1fr) minmax(0, 1fr)",
                  gap: "10px",
                  marginTop: "10px",
                }}
              >
                <div>
                  <label htmlFor="byok-default-model" style={FIELD_LABEL_STYLE}>
                    Default Model
                  </label>
                  <input
                    id="byok-default-model"
                    type="text"
                    value={defaultModel}
                    onChange={(event) => setDefaultModel(event.target.value)}
                    placeholder="Model identifier"
                    autoComplete="off"
                    spellCheck={false}
                    style={INPUT_STYLE}
                  />
                </div>

                <div>
                  <label htmlFor="byok-fetched-models" style={FIELD_LABEL_STYLE}>
                    Fetched Models
                  </label>
                  <select
                    id="byok-fetched-models"
                    value={modelSelectValue}
                    disabled={fetchedModels.length === 0}
                    onChange={(event) => {
                      if (event.target.value) {
                        setDefaultModel(event.target.value);
                      }
                    }}
                    style={{
                      ...SELECT_STYLE,
                      opacity: fetchedModels.length === 0 ? 0.65 : 1,
                    }}
                  >
                    <option value="">
                      {fetchedModels.length === 0
                        ? "Run connection test to load models"
                        : "Select a fetched model"}
                    </option>
                    {fetchedModels.map((model) => (
                      <option key={model} value={model}>
                        {model}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              <Flex align="center" gap="2" wrap="wrap" style={{ marginTop: "12px" }}>
                <Button
                  type="button"
                  variant="soft"
                  color="gray"
                  size="2"
                  disabled={busy}
                  onClick={() => {
                    void handleTestConnection();
                  }}
                >
                  {testing ? (
                    <Loader2 size={13} strokeWidth={1.8} aria-hidden="true" />
                  ) : (
                    <RefreshCw size={13} strokeWidth={1.8} aria-hidden="true" />
                  )}
                  Test Connection &amp; Fetch Models
                </Button>

                <Button
                  type="button"
                  variant="solid"
                  color="red"
                  size="2"
                  disabled={busy}
                  onClick={() => {
                    void handleSaveProvider();
                  }}
                >
                  {saving ? (
                    <Loader2 size={13} strokeWidth={1.8} aria-hidden="true" />
                  ) : (
                    <CheckCircle2 size={13} strokeWidth={1.8} aria-hidden="true" />
                  )}
                  Save Provider
                </Button>

                <Button
                  type="button"
                  variant="outline"
                  color="red"
                  size="2"
                  disabled={busy}
                  onClick={() => {
                    void handleRemoveProvider();
                  }}
                >
                  {removing ? (
                    <Loader2 size={13} strokeWidth={1.8} aria-hidden="true" />
                  ) : (
                    <Trash2 size={13} strokeWidth={1.8} aria-hidden="true" />
                  )}
                  Remove
                </Button>
              </Flex>

              {testResult ? (
                <div
                  role={testResult.ok ? "status" : "alert"}
                  style={{
                    marginTop: "10px",
                    borderRadius: "6px",
                    border: testResult.ok
                      ? "1px solid color-mix(in srgb, var(--status-ok, var(--chart-cov)) 35%, transparent)"
                      : "1px solid color-mix(in srgb, var(--status-err) 35%, transparent)",
                    backgroundColor: testResult.ok
                      ? "color-mix(in srgb, var(--status-ok, var(--chart-cov)) 8%, transparent)"
                      : "color-mix(in srgb, var(--status-err) 8%, transparent)",
                    padding: "8px 10px",
                    fontSize: "12px",
                    lineHeight: "18px",
                    color: testResult.ok
                      ? "var(--status-ok, var(--chart-cov))"
                      : "var(--status-err)",
                  }}
                >
                  <Flex align="center" gap="2" wrap="wrap">
                    {testResult.ok ? (
                      <CheckCircle2 size={14} strokeWidth={1.8} aria-hidden="true" />
                    ) : (
                      <AlertCircle size={14} strokeWidth={1.8} aria-hidden="true" />
                    )}
                    <span style={{ fontWeight: 600 }}>
                      {testResult.ok ? "Connection succeeded" : "Connection failed"}
                    </span>
                    {testResult.httpStatus !== null ? (
                      <span style={MONO_STYLE}>HTTP {testResult.httpStatus}</span>
                    ) : null}
                    {testResult.latencyMs !== null ? (
                      <span style={MONO_STYLE}>{testResult.latencyMs} ms</span>
                    ) : null}
                    {testResult.modelCount !== null ? (
                      <span style={MONO_STYLE}>
                        {testResult.modelCount} models discovered
                      </span>
                    ) : null}
                  </Flex>
                  {testResult.error ? (
                    <div style={{ marginTop: "4px", color: "var(--status-err)" }}>
                      {testResult.error}
                    </div>
                  ) : null}
                </div>
              ) : null}

              {formError && !testResult ? (
                <div
                  role="alert"
                  style={{
                    marginTop: "10px",
                    borderRadius: "6px",
                    border: "1px solid color-mix(in srgb, var(--status-err) 35%, transparent)",
                    backgroundColor: "color-mix(in srgb, var(--status-err) 8%, transparent)",
                    padding: "8px 10px",
                    fontSize: "12px",
                    lineHeight: "18px",
                    color: "var(--status-err)",
                  }}
                >
                  {formError}
                </div>
              ) : null}

              {formNotice ? (
                <div
                  role="status"
                  style={{
                    marginTop: "10px",
                    borderRadius: "6px",
                    border: "1px solid color-mix(in srgb, var(--status-ok, var(--chart-cov)) 35%, transparent)",
                    backgroundColor: "color-mix(in srgb, var(--status-ok, var(--chart-cov)) 8%, transparent)",
                    padding: "8px 10px",
                    fontSize: "12px",
                    lineHeight: "18px",
                    color: "var(--status-ok, var(--chart-cov))",
                  }}
                >
                  {formNotice}
                </div>
              ) : null}
            </div>
          ) : (
            <div
              style={{
                borderRadius: "8px",
                border: "1px dashed var(--border-default)",
                backgroundColor: "var(--bg-surface)",
                padding: "12px",
                fontSize: "12px",
                lineHeight: "18px",
                color: "var(--text-secondary)",
              }}
            >
              Select a provider preset above to configure its endpoint, test the connection, and fetch available models.
            </div>
          )}

          <Flex
            align="start"
            gap="2"
            style={{
              borderTop: "1px solid var(--border-subtle)",
              paddingTop: "10px",
            }}
          >
            <ShieldCheck
              size={14}
              strokeWidth={1.8}
              aria-hidden="true"
              style={{
                color: "var(--text-muted)",
                flexShrink: 0,
                marginTop: "2px",
              }}
            />
            <Text
              size="1"
              style={{
                color: "var(--text-muted)",
                lineHeight: "17px",
              }}
            >
              {SECURITY_NOTE}
            </Text>
          </Flex>
        </Flex>
      </Dialog.Content>
    </Dialog.Root>
  );
}

export default ByokProvidersDialog;

function withAuthHeaders(headers: Record<string, string> = {}): Record<string, string> {
  const tok = getAuthToken();
  return tok ? { ...headers, Authorization: `Bearer ${tok}` } : headers;
}
