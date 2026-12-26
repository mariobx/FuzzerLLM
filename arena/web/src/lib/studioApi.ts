import {
  ImproveFromArenaRequest,
  ImproveFromArenaResponse,
  StudioHandoffRequest,
  StudioHandoffResponse,
  StudioJobSpec,
  StudioRunFolder,
  StudioStateSnapshot,
} from '../types/studio';

const API_BASE = '/api/v1';

export function getStudioAuthHeaders(): Record<string, string> {
  try {
    const token =
      sessionStorage.getItem('arena_auth_token') ||
      localStorage.getItem('arena_auth_token') ||
      sessionStorage.getItem('arena_token') ||
      localStorage.getItem('arena_token');
    if (token) {
      return { Authorization: `Bearer ${token}` };
    }
  } catch {
    // Storage access may throw (e.g. sandboxed iframes); fall back to no headers.
  }
  return {};
}

async function studioFetch<T>(path: string, init?: RequestInit): Promise<T> {
  const url = `${API_BASE}${path}`;
  const headers = new Headers(init?.headers);
  if (init?.body) {
    headers.set('Content-Type', 'application/json');
  }
  const authHeaders = getStudioAuthHeaders();
  for (const [key, value] of Object.entries(authHeaders)) {
    headers.set(key, value);
  }

  const res = await fetch(url, { ...init, headers });
  if (!res.ok) {
    let message = `HTTP ${res.status} ${res.statusText}`;
    try {
      const data = (await res.json()) as { error?: string };
      if (data.error) {
        message = data.error;
      }
    } catch {
      // Ignore JSON parse errors and fall back to status message.
    }
    throw new Error(message);
  }

  return (await res.json()) as T;
}

export async function fetchStudioState(): Promise<StudioStateSnapshot> {
  return studioFetch<StudioStateSnapshot>('/studio/state');
}

export async function launchStudioJob(
  spec: Partial<StudioJobSpec> & { kind: StudioJobSpec['kind'] },
): Promise<{ ok: boolean; job_id: string; status: string }> {
  return studioFetch('/studio/jobs', {
    method: 'POST',
    body: JSON.stringify(spec),
  });
}

export async function cancelStudioJob(jobId: string): Promise<{ ok: boolean; job_id: string }> {
  return studioFetch(`/studio/jobs/${encodeURIComponent(jobId)}/cancel`, { method: 'POST' });
}

export async function listStudioRuns(): Promise<{ runs: StudioRunFolder[] }> {
  return studioFetch('/studio/runs');
}

export async function loadStudioRun(path: string): Promise<StudioStateSnapshot> {
  return studioFetch('/studio/runs/load', {
    method: 'POST',
    body: JSON.stringify({ path }),
  });
}

export async function handoffToArena(req: StudioHandoffRequest): Promise<StudioHandoffResponse> {
  return studioFetch('/studio/handoff', {
    method: 'POST',
    body: JSON.stringify(req),
  });
}

export async function improveFromArena(req: ImproveFromArenaRequest): Promise<ImproveFromArenaResponse> {
  return studioFetch('/studio/improve-from-arena', {
    method: 'POST',
    body: JSON.stringify(req),
  });
}

export function getOssFuzzExportUrl(targetId: string): string {
  return `${API_BASE}/studio/oss-fuzz/export?target_id=${encodeURIComponent(targetId)}`;
}