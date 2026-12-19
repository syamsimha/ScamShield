import {
  URLScanRequest,
  URLScanResponse,
  MessageScanRequest,
  MessageScanResponse,
  HistoryQueryParams,
  HistoryResponse,
  HistoryDetailResponse,
  AnalyticsOverviewResponse,
  HealthResponse,
  MLHealthResponse,
  ReportsOverviewResponse,
  ScamReportCreateRequest,
  ScamReportItem,
  TrendingFeedResponse,
  QuizSessionResponse,
  QuizSubmissionRequest,
  QuizSubmissionResponse,
  TelegramBotStatusResponse,
  AuthSessionResponse,
  AuthMeResponse,
  DemoLoginResponse,
  AdminReportRecord,
  AdminReportsResponse,
  AdminCreateUserPayload,
  AdminUserRecord,
  AdminUsersListResponse,
  AuditLogsResponse,
  APIErrorResponse,
  ScanServiceError,
} from '../types/scan';
import {
  clearAccessToken,
  getAccessToken,
  setAccessToken,
  setAuthSessionProfile,
} from './authSession.ts';

export { clearAccessToken, setAccessToken } from './authSession.ts';

const DEFAULT_BASE_URL = 'http://localhost:8000/api/v1';

export const getApiBaseUrl = (): string => {
  return import.meta.env.VITE_API_BASE_URL || DEFAULT_BASE_URL;
};

const REQUEST_TIMEOUT_MS = 10000; // 10s client timeout ceiling

const getAuthHeaders = (jsonBody: boolean): Record<string, string> => {
  const headers: Record<string, string> = { Accept: 'application/json' };
  if (jsonBody) headers['Content-Type'] = 'application/json';
  const accessToken = getAccessToken();
  if (accessToken) headers.Authorization = `Bearer ${accessToken}`;
  return headers;
};

async function executeScanRequest<T>(endpoint: string, payload: unknown): Promise<T> {
  const baseUrl = getApiBaseUrl().replace(/\/+$/, '');
  const targetUrl = `${baseUrl}${endpoint}`;

  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);

  try {
    const response = await fetch(targetUrl, {
      method: 'POST',
      headers: getAuthHeaders(true),
      body: JSON.stringify(payload),
      signal: controller.signal,
    });

    clearTimeout(timeoutId);

    if (response.status === 401) {
      clearAccessToken();
    }

    if (!response.ok) {
      let errorData: APIErrorResponse | null = null;
      try {
        errorData = (await response.json()) as APIErrorResponse;
      } catch {
        // Response was not JSON
      }

      const errorCode = errorData?.error_code || `HTTP_${response.status}`;
      const message =
        errorData?.message ||
        `Backend server responded with error code ${response.status} (${response.statusText})`;

      throw new ScanServiceError(message, errorCode, response.status, errorData?.details);
    }

    const data = (await response.json()) as T;
    return data;
  } catch (error: unknown) {
    clearTimeout(timeoutId);

    if (error instanceof ScanServiceError) {
      throw error;
    }

    if (error instanceof DOMException && error.name === 'AbortError') {
      throw new ScanServiceError(
        'The investigation request timed out after 10 seconds. The backend or threat intelligence feeds exceeded their latency limit.',
        'REQUEST_TIMEOUT',
        504,
      );
    }

    if (error instanceof TypeError) {
      throw new ScanServiceError(
        `Unable to establish connection to ScamShield backend API at ${baseUrl}. Please verify the FastAPI service is running on the configured port.`,
        'BACKEND_UNAVAILABLE',
        503,
      );
    }

    const genericMsg = error instanceof Error ? error.message : 'Unknown communication error';
    throw new ScanServiceError(
      `Network communication failure: ${genericMsg}`,
      'NETWORK_FAILURE',
      0,
    );
  }
}

async function executeGetRequest<T>(endpoint: string): Promise<T> {
  const baseUrl = getApiBaseUrl().replace(/\/+$/, '');
  const targetUrl = `${baseUrl}${endpoint}`;

  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);

  try {
    const response = await fetch(targetUrl, {
      method: 'GET',
      headers: getAuthHeaders(false),
      signal: controller.signal,
    });

    clearTimeout(timeoutId);

    if (response.status === 401) {
      clearAccessToken();
    }

    if (!response.ok) {
      let errorData: APIErrorResponse | null = null;
      try {
        errorData = (await response.json()) as APIErrorResponse;
      } catch {
        // Non-JSON response
      }

      const errorCode =
        response.status === 401
          ? 'UNAUTHORIZED'
          : response.status === 403
          ? 'FORBIDDEN'
          : errorData?.error_code || `HTTP_${response.status}`;

      const message =
        errorData?.message ||
        `Backend server responded with error code ${response.status} (${response.statusText})`;

      throw new ScanServiceError(message, errorCode, response.status, errorData?.details);
    }

    const data = (await response.json()) as T;
    return data;
  } catch (error: unknown) {
    clearTimeout(timeoutId);

    if (error instanceof ScanServiceError) {
      throw error;
    }

    if (error instanceof DOMException && error.name === 'AbortError') {
      throw new ScanServiceError(
        'The data request timed out after 10 seconds. The backend service exceeded its latency threshold.',
        'REQUEST_TIMEOUT',
        504,
      );
    }

    if (error instanceof TypeError) {
      throw new ScanServiceError(
        `Unable to establish connection to ScamShield backend API at ${baseUrl}. Please verify the FastAPI service is running on the configured port.`,
        'BACKEND_UNAVAILABLE',
        503,
      );
    }

    const genericMsg = error instanceof Error ? error.message : 'Unknown communication error';
    throw new ScanServiceError(
      `Network communication failure: ${genericMsg}`,
      'NETWORK_FAILURE',
      0,
    );
  }
}

export const scanUrl = async (request: URLScanRequest): Promise<URLScanResponse> => {
  return executeScanRequest<URLScanResponse>('/scan/url', request);
};

export const scanMessage = async (request: MessageScanRequest): Promise<MessageScanResponse> => {
  return executeScanRequest<MessageScanResponse>('/scan/message', request);
};

export const fetchHistory = async (params?: HistoryQueryParams): Promise<HistoryResponse> => {
  const query = new URLSearchParams();
  if (params?.limit !== undefined) query.set('limit', String(params.limit));
  if (params?.offset !== undefined) query.set('offset', String(params.offset));
  if (params?.target_type) query.set('target_type', params.target_type);
  if (params?.verdict) query.set('verdict', params.verdict);

  const queryString = query.toString();
  const endpoint = `/history${queryString ? `?${queryString}` : ''}`;
  return executeGetRequest<HistoryResponse>(endpoint);
};

export const fetchHistoryDetail = async (scanId: string): Promise<HistoryDetailResponse> => {
  return executeGetRequest<HistoryDetailResponse>(`/history/${encodeURIComponent(scanId)}`);
};

export const fetchAnalyticsOverview = async (): Promise<AnalyticsOverviewResponse> => {
  return executeGetRequest<AnalyticsOverviewResponse>('/analytics/overview');
};

export const fetchHealth = async (): Promise<HealthResponse> => {
  return executeGetRequest<HealthResponse>('/health');
};

export const fetchMLHealth = async (): Promise<MLHealthResponse> => {
  return executeGetRequest<MLHealthResponse>('/health/ml');
};

export const fetchCommunityReports = async (limit = 50): Promise<ReportsOverviewResponse> => {
  return executeGetRequest<ReportsOverviewResponse>(`/community/reports?limit=${limit}`);
};

export const submitCommunityReport = async (
  payload: ScamReportCreateRequest,
): Promise<ScamReportItem> => {
  return executeScanRequest<ScamReportItem>('/community/reports', payload);
};

export const fetchTrendingFeed = async (): Promise<TrendingFeedResponse> => {
  return executeGetRequest<TrendingFeedResponse>('/community/trending');
};

export const refreshTrendingFeed = async (): Promise<TrendingFeedResponse> => {
  return executeScanRequest<TrendingFeedResponse>('/community/trending/refresh', {});
};

export const fetchAwarenessQuiz = async (): Promise<QuizSessionResponse> => {
  return executeGetRequest<QuizSessionResponse>('/community/quiz');
};

export const submitAwarenessQuiz = async (
  payload: QuizSubmissionRequest,
): Promise<QuizSubmissionResponse> => {
  return executeScanRequest<QuizSubmissionResponse>('/community/quiz/submit', payload);
};

export const fetchTelegramStatus = async (): Promise<TelegramBotStatusResponse> => {
  return executeGetRequest<TelegramBotStatusResponse>('/telegram/status');
};

export const registerUserAccount = async (payload: {
  email: string;
  full_name: string;
  password: string;
}): Promise<AuthSessionResponse> => {
  const res = await executeScanRequest<AuthSessionResponse>('/auth/register', payload);
  setAccessToken(res.access_token);
  setAuthSessionProfile({
    userId: res.user.user_id,
    email: res.user.email,
    fullName: res.user.full_name,
    role: res.user.role,
  });
  return res;
};

export const loginWithPassword = async (payload: {
  email: string;
  password: string;
}): Promise<AuthSessionResponse> => {
  const res = await executeScanRequest<AuthSessionResponse>('/auth/login', payload);
  setAccessToken(res.access_token);
  setAuthSessionProfile({
    userId: res.user.user_id,
    email: res.user.email,
    fullName: res.user.full_name,
    role: res.user.role,
  });
  return res;
};

export const demoRoleLogin = async (role: 'USER' | 'ADMIN'): Promise<DemoLoginResponse> => {
  const res = await executeScanRequest<DemoLoginResponse>('/auth/demo-login', { role });
  setAccessToken(res.access_token);
  setAuthSessionProfile({
    userId: res.user_id ?? null,
    email: res.email ?? null,
    fullName: res.full_name ?? null,
    role: res.role ?? role,
  });
  return res;
};

export const logoutSession = (): void => {
  clearAccessToken();
};

const executePatchRequest = async <T>(path: string, body: unknown): Promise<T> => {
  const baseUrl = getApiBaseUrl().replace(/\/+$/, '');
  const targetUrl = `${baseUrl}${path}`;
  const response = await fetch(targetUrl, {
    method: 'PATCH',
    headers: getAuthHeaders(true),
    body: JSON.stringify(body),
  });

  if (response.status === 401) {
    clearAccessToken();
  }
  if (!response.ok) {
    let errorData: APIErrorResponse | null = null;
    try {
      errorData = (await response.json()) as APIErrorResponse;
    } catch {
      errorData = null;
    }
    throw new ScanServiceError(
      errorData?.message || `HTTP ${response.status} failed`,
      errorData?.error_code || `HTTP_${response.status}`,
      response.status,
      errorData?.details,
    );
  }
  return (await response.json()) as T;
};

export const fetchAuthMe = async (): Promise<AuthMeResponse> => {
  return executeGetRequest<AuthMeResponse>('/auth/me');
};

export const updateOwnProfile = async (fullName: string): Promise<AuthMeResponse> => {
  return executePatchRequest<AuthMeResponse>('/auth/profile', { full_name: fullName });
};

export const fetchAdminUsers = async (params?: {
  search?: string;
  role?: string;
  account_status?: string;
}): Promise<AdminUsersListResponse> => {
  const qs = new URLSearchParams();
  if (params?.search?.trim()) qs.set('search', params.search.trim());
  if (params?.role?.trim()) qs.set('role', params.role.trim());
  if (params?.account_status?.trim()) qs.set('account_status', params.account_status.trim());
  const suffix = qs.toString() ? `?${qs.toString()}` : '';
  return executeGetRequest<AdminUsersListResponse>(`/admin/users${suffix}`);
};

export const createAdminUser = async (
  payload: AdminCreateUserPayload,
): Promise<AdminUserRecord> => {
  return executeScanRequest<AdminUserRecord>('/admin/users', payload);
};

export const updateAdminUserStatus = async (
  userId: string,
  accountStatus: 'ACTIVE' | 'SUSPENDED',
): Promise<AdminUserRecord> => {
  return executePatchRequest<AdminUserRecord>(
    `/admin/users/${encodeURIComponent(userId)}/status`,
    { account_status: accountStatus },
  );
};

export const updateAdminUserRole = async (
  userId: string,
  role: 'USER' | 'ADMIN',
): Promise<AdminUserRecord> => {
  return executePatchRequest<AdminUserRecord>(
    `/admin/users/${encodeURIComponent(userId)}/role`,
    { role },
  );
};

export const fetchAdminReports = async (limit = 100): Promise<AdminReportsResponse> => {
  return executeGetRequest<AdminReportsResponse>(`/admin/reports?limit=${limit}`);
};

export const fetchAdminAuditLogs = async (limit = 50): Promise<AuditLogsResponse> => {
  return executeGetRequest<AuditLogsResponse>(`/admin/audit-logs?limit=${limit}`);
};

export const moderateReportStatus = async (
  reportId: string,
  statusValue: 'SUBMITTED' | 'UNDER_REVIEW' | 'VERIFIED' | 'DISMISSED',
  note?: string,
): Promise<AdminReportRecord> => {
  return executePatchRequest<AdminReportRecord>(
    `/admin/reports/${encodeURIComponent(reportId)}/status`,
    { status: statusValue, note },
  );
};
