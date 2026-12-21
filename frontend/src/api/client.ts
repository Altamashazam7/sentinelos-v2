import { getAccessToken, getLocalApiKey } from '../lib/supabase';
import type {
  ApiKeyCreate,
  ApiKeyCreated,
  ApiKeyOut,
  ApplyFixRequest,
  ApplyFixResponse,
  EvolveReport,
  EvolveRequest,
  HealthResponse,
  IncidentAccepted,
  IncidentAnalyzeRequest,
  IncidentAnalyzeResponse,
  IncidentCreate,
  IncidentDetail,
  IncidentListResponse,
  IncidentSource,
  IncidentStats,
  IncidentStatus,
  OrganizationSettingsOut,
  OrganizationSettingsUpdate,
  RepositoryCreate,
  RepositoryOut,
  RepositoryUpdate,
  WsTicketResponse,
} from '../types';

const rawApiBase = (import.meta.env.VITE_API_URL ?? '').trim();

export const API_BASE_URL = (rawApiBase || 'http://localhost:8000').replace(/\/+$/, '');
export const API_URL_CONFIGURED = rawApiBase.length > 0;

export class ApiError extends Error {
  readonly status: number;
  readonly detail: unknown;

  constructor(status: number, message: string, detail?: unknown) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.detail = detail;
  }

  get isUnavailable(): boolean {
    return this.status === 0 || this.status === 503;
  }
}

function formatDetail(detail: unknown): string {
  if (typeof detail === 'string') {
    return detail;
  }
  if (Array.isArray(detail)) {
    const parts = detail
      .map((item) => {
        if (item && typeof item === 'object') {
          const record = item as Record<string, unknown>;
          const location = Array.isArray(record.loc) ? record.loc.join('.') : '';
          const msg = typeof record.msg === 'string' ? record.msg : JSON.stringify(record);
          return location ? `${location}: ${msg}` : msg;
        }
        return String(item);
      })
      .filter(Boolean);
    if (parts.length > 0) {
      return parts.join('; ');
    }
  }
  if (detail && typeof detail === 'object') {
    const record = detail as Record<string, unknown>;
    if (typeof record.detail === 'string') {
      return record.detail;
    }
    try {
      return JSON.stringify(detail);
    } catch {
      return 'Request failed';
    }
  }
  return '';
}

async function buildAuthHeaders(): Promise<Record<string, string>> {
  const headers: Record<string, string> = {
    Accept: 'application/json',
  };
  const token = await getAccessToken();
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  } else {
    const localKey = getLocalApiKey();
    if (localKey) {
      headers['X-API-Key'] = localKey;
    }
  }
  return headers;
}

interface RequestOptions {
  method?: string;
  body?: unknown;
  headers?: Record<string, string>;
}

async function apiRequest<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const headers = await buildAuthHeaders();
  Object.assign(headers, options.headers ?? {});
  let body: BodyInit | undefined;
  if (options.body !== undefined) {
    headers['Content-Type'] = 'application/json';
    body = JSON.stringify(options.body);
  }

  let response: Response;
  try {
    response = await fetch(`${API_BASE_URL}${path}`, {
      method: options.method ?? 'GET',
      headers,
      body,
    });
  } catch {
    throw new ApiError(
      0,
      `UNAVAILABLE: cannot reach SentinelOS API at ${API_BASE_URL}. Check VITE_API_URL and that the backend is running.`,
    );
  }

  const text = await response.text();
  let parsed: unknown = null;
  if (text) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = text;
    }
  }

  if (!response.ok) {
    let detail: unknown = parsed;
    let message = '';
    if (parsed && typeof parsed === 'object' && 'detail' in parsed) {
      detail = (parsed as Record<string, unknown>).detail;
      message = formatDetail(detail);
    } else if (typeof parsed === 'string') {
      message = parsed;
    }
    if (!message) {
      message = response.statusText || `Request failed with HTTP ${response.status}`;
    }
    throw new ApiError(response.status, message, detail);
  }

  if (response.status === 204 || parsed === null) {
    return undefined as T;
  }
  return parsed as T;
}

export interface ListIncidentsParams {
  status?: IncidentStatus | '';
  source?: IncidentSource | '';
  limit?: number;
  offset?: number;
}

export const api = {
  getHealth(): Promise<HealthResponse> {
    return apiRequest<HealthResponse>('/health');
  },

  getIncidentStats(): Promise<IncidentStats> {
    return apiRequest<IncidentStats>('/incidents/stats');
  },

  listIncidents(params: ListIncidentsParams = {}): Promise<IncidentListResponse> {
    const search = new URLSearchParams();
    if (params.status) {
      search.set('status', params.status);
    }
    if (params.source) {
      search.set('source', params.source);
    }
    if (params.limit !== undefined) {
      search.set('limit', String(params.limit));
    }
    if (params.offset !== undefined) {
      search.set('offset', String(params.offset));
    }
    const query = search.toString();
    return apiRequest<IncidentListResponse>(`/incidents${query ? `?${query}` : ''}`);
  },

  getIncident(incidentId: string): Promise<IncidentDetail> {
    return apiRequest<IncidentDetail>(`/incidents/${encodeURIComponent(incidentId)}`);
  },

  createIncident(payload: IncidentCreate): Promise<IncidentAccepted> {
    return apiRequest<IncidentAccepted>('/incidents', { method: 'POST', body: payload });
  },

  createWsTicket(incidentId: string): Promise<WsTicketResponse> {
    return apiRequest<WsTicketResponse>(
      `/incidents/${encodeURIComponent(incidentId)}/ws-ticket`,
      { method: 'POST' },
    );
  },

  applyFix(payload: ApplyFixRequest): Promise<ApplyFixResponse> {
    return apiRequest<ApplyFixResponse>('/incident/apply-fix', {
      method: 'POST',
      body: payload,
    });
  },

  analyze(payload: IncidentAnalyzeRequest): Promise<IncidentAnalyzeResponse> {
    return apiRequest<IncidentAnalyzeResponse>('/incident/analyze', {
      method: 'POST',
      body: payload,
    });
  },

  evolve(payload: EvolveRequest): Promise<EvolveReport> {
    return apiRequest<EvolveReport>('/incident/evolve', {
      method: 'POST',
      body: payload,
    });
  },

  getOrganizationSettings(): Promise<OrganizationSettingsOut> {
    return apiRequest<OrganizationSettingsOut>('/organization');
  },

  updateOrganizationSettings(
    patch: OrganizationSettingsUpdate,
  ): Promise<OrganizationSettingsOut> {
    return apiRequest<OrganizationSettingsOut>('/organization', {
      method: 'PATCH',
      body: patch,
    });
  },

  listRepositories(): Promise<RepositoryOut[]> {
    return apiRequest<RepositoryOut[]>('/repositories');
  },

  createRepository(payload: RepositoryCreate): Promise<RepositoryOut> {
    return apiRequest<RepositoryOut>('/repositories', { method: 'POST', body: payload });
  },

  updateRepository(repoId: string, patch: RepositoryUpdate): Promise<RepositoryOut> {
    return apiRequest<RepositoryOut>(`/repositories/${encodeURIComponent(repoId)}`, {
      method: 'PATCH',
      body: patch,
    });
  },

  deleteRepository(repoId: string): Promise<void> {
    return apiRequest<void>(`/repositories/${encodeURIComponent(repoId)}`, {
      method: 'DELETE',
    });
  },

  listApiKeys(): Promise<ApiKeyOut[]> {
    return apiRequest<ApiKeyOut[]>('/api-keys');
  },

  createApiKey(payload: ApiKeyCreate): Promise<ApiKeyCreated> {
    return apiRequest<ApiKeyCreated>('/api-keys', { method: 'POST', body: payload });
  },

  revokeApiKey(keyId: string): Promise<ApiKeyOut> {
    return apiRequest<ApiKeyOut>(`/api-keys/${encodeURIComponent(keyId)}`, {
      method: 'DELETE',
    });
  },
};

/**
 * Build the WebSocket replay URL with a short-lived single-use ticket.
 * Raw credentials are never placed in the query string.
 */
export function buildWsReplayUrl(ticket: string): string {
  const base = new URL(API_BASE_URL, window.location.origin);
  base.protocol = base.protocol === 'https:' ? 'wss:' : 'ws:';
  const prefix = base.pathname.replace(/\/+$/, '');
  base.pathname = `${prefix}/ws/incidents/replay`;
  base.search = '';
  base.searchParams.set('ticket', ticket);
  return base.toString();
}

export function getErrorMessage(error: unknown): string {
  if (error instanceof ApiError) {
    return error.message;
  }
  if (error instanceof Error && error.message) {
    return error.message;
  }
  return 'Unexpected error';
}
