import { getAuthToken, UnauthorizedError } from "./api";
import type {
  AllTargetsCorpusResponse,
  AllTargetsCoverageResponse,
  DiagnosticsResponse,
  ProviderModelsResponse,
  TargetTelemetryPoint,
} from "../types/protocol";

function requestV3<T>(path: string, options: RequestInit = {}): Promise<T> {
  const headers: Record<string, string> = {
    Accept: "application/json",
    ...(options.headers as Record<string, string> | undefined),
  };

  const token = getAuthToken();
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }

  return fetch(`/api/v1${path}`, { ...options, headers }).then(async (res) => {
    if (res.status === 401) {
      window.dispatchEvent(new CustomEvent("arena:unauthorized"));
      throw new UnauthorizedError();
    }

    if (!res.ok) {
      try {
        const body = await res.json();
        if (body && typeof body.error === "string") {
          throw new Error(body.error);
        }
      } catch {
        // ignore malformed error bodies
      }
      throw new Error(`Request failed with status ${res.status}`);
    }

    return res.json();
  });
}

export function fetchProviderModels(
  providerId: string,
  refresh = false,
): Promise<ProviderModelsResponse> {
  const query = refresh ? `?refresh=true` : "";
  return requestV3<ProviderModelsResponse>(
    `/providers/${encodeURIComponent(providerId)}/models${query}`,
  );
}

export function fetchAllCoverage(): Promise<AllTargetsCoverageResponse> {
  return requestV3<AllTargetsCoverageResponse>("/coverage");
}

export function fetchAllCorpus(
  offset?: number,
  limit?: number,
): Promise<AllTargetsCorpusResponse> {
  const params = new URLSearchParams();
  if (offset !== undefined) params.set("offset", String(offset));
  if (limit !== undefined) params.set("limit", String(limit));
  const query = params.toString();
  return requestV3<AllTargetsCorpusResponse>(`/corpus${query ? `?${query}` : ""}`);
}

export function fetchTargetTelemetry(
  targetId: string,
): Promise<{ target_id: string; points: TargetTelemetryPoint[] }> {
  return requestV3<{ target_id: string; points: TargetTelemetryPoint[] }>(
    `/telemetry/targets/${encodeURIComponent(targetId)}`,
  );
}

export function fetchDiagnostics(
  params?: number | { level?: string; component?: string; limit?: number },
): Promise<DiagnosticsResponse> {
  const opts: { level?: string; component?: string; limit?: number } =
    typeof params === "number" ? { limit: params } : (params ?? {});
  const search = new URLSearchParams();
  if (opts.level) search.set("level", opts.level);
  if (opts.component) search.set("component", opts.component);
  if (opts.limit !== undefined) search.set("limit", String(opts.limit));
  const query = search.toString();
  return requestV3<DiagnosticsResponse>(`/diagnostics/events${query ? `?${query}` : ""}`);
}

export type ClientErrorLevel = "info" | "warn" | "error";

export interface ClientErrorPayload {
  component?: string;
  action?: string;
  target_id?: string | null;
  http_status?: number | null;
  message: string;
  detail?: string | null;
  level?: ClientErrorLevel;
}

export function reportClientError(payload: ClientErrorPayload): Promise<void>;
export function reportClientError(
  action: string,
  message: string,
  detail?: string,
): Promise<void>;
export function reportClientError(
  payloadOrAction: ClientErrorPayload | string,
  message?: string,
  detail?: string,
): Promise<void> {
  const normalized: Required<ClientErrorPayload> =
    typeof payloadOrAction === "string"
      ? {
          component: "",
          action: payloadOrAction,
          target_id: null,
          http_status: null,
          message: message ?? "",
          detail: detail ?? null,
          level: "error",
        }
      : {
          component: payloadOrAction.component ?? "",
          action: payloadOrAction.action ?? "",
          target_id: payloadOrAction.target_id ?? null,
          http_status: payloadOrAction.http_status ?? null,
          message: payloadOrAction.message,
          detail: payloadOrAction.detail ?? null,
          level: payloadOrAction.level ?? "error",
        };

  const body = {
    component: normalized.component,
    action: normalized.action,
    target_id: normalized.target_id,
    http_status: normalized.http_status,
    message: normalized.message,
    detail: normalized.detail,
    level: normalized.level,
  };

  try {
    void requestV3<void>("/diagnostics/client-error", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    }).catch(() => {
      // best-effort reporting; never throw
    });
  } catch {
    // best-effort reporting; never throw
  }
  return Promise.resolve();
}