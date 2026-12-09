// Centralized Axios client. No component should import axios directly -
// every backend call goes through the typed functions below.
import axios, { AxiosError } from "axios";
import type {
  CurrentUser,
  DashboardSummary,
  EvidenceFile,
  EvidenceUploadResult,
  ForensicEvent,
  ForensicEventDetail,
  Investigation,
  InvestigationGraph,
} from "../types";
import type {
  RetrievalSearchRequest,
  RetrievalSearchResponse,
  VectorIndexOperation,
  VectorIndexStatus,
} from "../types/retrieval";

const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || "http://localhost:8000/api";

export const api = axios.create({ baseURL: API_BASE_URL, timeout: 20000 });

api.interceptors.request.use((config) => {
  const token = localStorage.getItem("veritrace_token");
  if (token) config.headers.Authorization = `Bearer ${token}`;
  return config;
});

// A 401 means the session is gone (expired/invalid token) - clear it and
// tell AuthContext so the whole app drops back to the login screen instead
// of every page showing its own "Request failed (401)" error state.
api.interceptors.response.use(
  (res) => res,
  (err: AxiosError) => {
    if (err.response?.status === 401 && !err.config?.url?.includes("/auth/login")) {
      localStorage.removeItem("veritrace_token");
      window.dispatchEvent(new Event("veritrace:session-expired"));
    }
    return Promise.reject(err);
  }
);

export class ApiError extends Error {
  status?: number;
  // Stable machine-readable discriminator for retrieval/index errors (for example "vector_index_missing").
  code?: string;
  hint?: string;
  constructor(message: string, status?: number) {
    super(message);
    this.status = status;
  }
}

interface FastApiValidationItem { loc?: unknown[]; msg?: string }
interface StructuredErrorDetail { code?: string; message?: string; hint?: string }

function toApiError(err: unknown): ApiError {
  const axiosErr = err as AxiosError<{ detail?: unknown }>;
  if (axiosErr.response) {
    const status = axiosErr.response.status;
    const detail = axiosErr.response.data?.detail;
    if (typeof detail === "string") return new ApiError(detail, status);
    if (Array.isArray(detail)) {
      // FastAPI 422: one entry per invalid field.
      const text = (detail as FastApiValidationItem[])
        .map((d) => {
          const field = (d.loc ?? []).filter((p) => p !== "body").join(".");
          return field ? `${field}: ${d.msg ?? "invalid"}` : d.msg ?? "invalid";
        })
        .join("; ");
      return new ApiError(text || `Request failed (${status})`, status);
    }
    if (detail && typeof detail === "object") {
      const d = detail as StructuredErrorDetail;
      const e = new ApiError(d.message || `Request failed (${status})`, status);
      e.code = d.code;
      e.hint = d.hint;
      return e;
    }
    return new ApiError(`Request failed (${status})`, status);
  }
  if (axiosErr.request) {
    return new ApiError("Could not reach the VeriTrace backend. Is it running?");
  }
  return new ApiError((err as Error).message || "Unknown error");
}

async function request<T>(fn: () => Promise<{ data: T }>): Promise<T> {
  try {
    const res = await fn();
    return res.data;
  } catch (err) {
    throw toApiError(err);
  }
}

// ---- Auth ----
export function login(email: string, password: string, rememberMe: boolean) {
  return request<{ access_token: string; user_email: string; user_name: string }>(() =>
    api.post("/auth/login", { email, password, remember_me: rememberMe })
  );
}
export function getCurrentUser() {
  return request<CurrentUser>(() => api.get("/auth/me"));
}

// ---- Dashboard ----
export function getDashboardSummary() {
  return request<DashboardSummary>(() => api.get("/dashboard/summary"));
}

// ---- Investigations ----
export function listInvestigations() {
  return request<Investigation[]>(() => api.get("/investigations"));
}
export function getInvestigation(id: string) {
  return request<Investigation>(() => api.get(`/investigations/${id}`));
}
export function createInvestigation(payload: { case_name: string; host?: string; analyst?: string; description?: string }) {
  return request<Investigation>(() => api.post("/investigations", payload));
}
// Matches the backend's event/timeline query contract exactly
// (app/api/investigations.py::list_events / get_timeline): severity is
// repeatable, event_type/host/user are substring matches, q is free-text,
// limit/offset are the real page window. Total count comes back on the
// X-Total-Count response header, not in the body (the body stays a plain
// array for backward compatibility - see PART2_COMPLETION_REPORT.md 2.2).
export interface EventQueryParams {
  start_date?: string;
  end_date?: string;
  severity?: string[];
  event_type?: string;
  host?: string;
  user?: string;
  q?: string;
  limit?: number;
  offset?: number;
}

export interface PagedEvents {
  events: ForensicEvent[];
  total: number;
  limit: number;
  offset: number;
}

async function requestPagedEvents(url: string, params: EventQueryParams): Promise<PagedEvents> {
  try {
    const res = await api.get<ForensicEvent[]>(url, { params });
    const total = Number(res.headers["x-total-count"] ?? res.data.length);
    const limit = Number(res.headers["x-limit"] ?? params.limit ?? res.data.length);
    const offset = Number(res.headers["x-offset"] ?? params.offset ?? 0);
    return { events: res.data, total, limit, offset };
  } catch (err) {
    throw toApiError(err);
  }
}

export function listInvestigationEvents(id: string, params: EventQueryParams = {}) {
  return requestPagedEvents(`/investigations/${id}/events`, params);
}
export function getEventDetail(investigationId: string, eventId: string) {
  return request<ForensicEventDetail>(() => api.get(`/investigations/${investigationId}/events/${eventId}`));
}
export function getInvestigationTimeline(id: string, params: EventQueryParams = {}) {
  return requestPagedEvents(`/investigations/${id}/timeline`, params);
}
export function getInvestigationGraph(id: string) {
  return request<InvestigationGraph>(() => api.get(`/investigations/${id}/graph`));
}
export function updateInvestigation(
  id: string,
  payload: Partial<{ case_name: string; host: string; analyst: string; description: string; status: string }>
) {
  return request<Investigation>(() => api.patch(`/investigations/${id}`, payload));
}
export function archiveInvestigation(id: string) {
  return request<Investigation>(() => api.post(`/investigations/${id}/archive`, {}));
}
export function listInvestigationEvidence(id: string) {
  return request<EvidenceFile[]>(() => api.get(`/investigations/${id}/evidence`));
}
export function uploadEvidence(investigationId: string, file: File) {
  const form = new FormData();
  form.append("file", file);
  return request<EvidenceUploadResult>(() =>
    api.post(`/investigations/${investigationId}/evidence/upload`, form, {
      headers: { "Content-Type": "multipart/form-data" },
    })
  );
}

// Streams the original evidence artifact through the authenticated API
// client (the backend requires a Bearer token, so a plain <a href> to the
// API can't be used) and hands the browser a same-origin blob to save.
// The backend always serves this as application/octet-stream with a
// sanitized filename - see app/api/evidence.py::download_evidence.
export async function downloadEvidence(evidenceId: string, suggestedFilename: string): Promise<void> {
  let res;
  try {
    res = await api.get(`/evidence/${evidenceId}/download`, { responseType: "blob" });
  } catch (err) {
    throw toApiError(err);
  }
  const url = window.URL.createObjectURL(res.data as Blob);
  try {
    const link = document.createElement("a");
    link.href = url;
    link.download = suggestedFilename || "evidence";
    document.body.appendChild(link);
    link.click();
    link.remove();
  } finally {
    window.URL.revokeObjectURL(url);
  }
}

// ---- Vector index (Phase 2.2 / 2.5) ----
// ``state`` is derived by the server from the verified index status; the UI never infers it.
export function getVectorIndexStatus(investigationId: string) {
  return request<VectorIndexStatus>(() => api.get(`/investigations/${investigationId}/vector-index`));
}
// Builds are synchronous on the server (embedding can take a while), so allow a long timeout.
export function buildVectorIndex(investigationId: string) {
  return request<VectorIndexOperation>(() =>
    api.post(`/investigations/${investigationId}/vector-index/build`, {}, { timeout: 300000 })
  );
}
export function rebuildVectorIndex(investigationId: string) {
  return request<VectorIndexOperation>(() =>
    api.post(`/investigations/${investigationId}/vector-index/rebuild`, {}, { timeout: 300000 })
  );
}

// ---- Retrieval search (Phase 2.5) ----
// One endpoint, three modes: POST /investigations/{id}/retrieval/search (app/api/retrieval.py).
export function searchRetrieval(investigationId: string, body: RetrievalSearchRequest) {
  return request<RetrievalSearchResponse>(() =>
    api.post(`/investigations/${investigationId}/retrieval/search`, body, { timeout: 120000 })
  );
}
