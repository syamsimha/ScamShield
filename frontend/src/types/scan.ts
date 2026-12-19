// ==============================================================================
// ScamShield AI — Versioned API Contracts (v1.0)
// Matches docs/API_SPEC.md exactly
// ==============================================================================

export type Verdict = 'MALICIOUS' | 'SUSPICIOUS' | 'NO_KNOWN_THREAT' | 'UNVERIFIED';

export type IntelVerdict =
  | 'MALICIOUS'
  | 'SUSPICIOUS'
  | 'CLEAN'
  | 'UNKNOWN'
  | 'PROVIDER_UNAVAILABLE';

export type ProviderStatus =
  | 'AVAILABLE_CLEAN'
  | 'AVAILABLE_FLAGGED'
  | 'TIMEOUT'
  | 'ERROR'
  | 'UNCONFIGURED';

export type FindingSeverity = 'INFO' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export interface ThreatFinding {
  category: 'INTEL' | 'HEURISTIC' | 'ML' | 'LINGUISTIC' | string;
  rule_name: string;
  severity: FindingSeverity;
  title: string;
  description: string;
  raw_evidence?: Record<string, unknown>;
}

export interface ProviderReport {
  provider_name: string;
  status: ProviderStatus;
  source_verdict?: IntelVerdict | null;
  response_time_ms: number;
  threat_details?: string | null;
  check_timestamp?: string | null;
  error_category?: string | null;
  from_cache?: boolean;
  cache_expires_at?: string | null;
  sanitized_lookup?: boolean;
  raw_evidence?: Record<string, unknown> | null;
}

export interface ProviderHealthTelemetry {
  provider_name: string;
  provider_slug: string;
  configured: boolean;
  auth_mode?: 'AUTHENTICATED' | 'UNAUTHENTICATED' | 'UNCONFIGURED';
  operational_status: string;
  last_status?: ProviderStatus | null;
  last_source_verdict?: IntelVerdict | null;
  last_successful_lookup?: string | null;
  last_error_category?: string | null;
  last_response_time_ms?: number | null;
  cooldown_active: boolean;
  cooldown_remaining_seconds: number;
  cache_hits: number;
  cache_misses: number;
  last_cache_result?: 'L1_HIT' | 'L2_HIT' | 'MISS' | null;
}

export interface OptionalDomainIntel {
  domain_age_days?: number | null;
  registrar?: string | null;
  ssl_issuer?: string | null;
  ssl_valid?: boolean | null;
}

export interface URLScanRequest {
  url: string;
}

export interface URLScanResponse {
  scan_id: string;
  scanned_at: string;
  target_url: string;
  canonical_url: string;
  target_domain: string;
  verdict: Verdict;
  risk_score: number | null;
  confidence_level: 'HIGH' | 'MEDIUM' | 'PROVISIONAL';
  threat_intelligence: ProviderReport[];
  threat_intel_verdict?: IntelVerdict | null;
  intel_lookup_sanitized?: boolean;
  intel_sanitization_note?: string | null;
  reasoning_summary?: string | null;
  evidence_status?: Record<string, string>;
  findings: ThreatFinding[];
  domain_intelligence?: OptionalDomainIntel | null;
  ml_analysis: {
    prediction?: string | null;
    threat_probability: number | null;
    top_contributing_features?: Array<{ feature: string; value: number; impact: string }> | null;
    evaluation_metadata?: Record<string, unknown> | null;
  };
  execution_time_ms: number;
}

export interface MessageScanRequest {
  message_text: string;
  sender_identifier?: string;
}

export type ExtractedURLStatus =
  | 'ANALYZED'
  | 'BLOCKED_SSRF'
  | 'MALFORMED'
  | 'ERROR'
  | 'SKIPPED_LIMIT';

export interface ExtractedURLReport {
  original_url: string;
  canonical_url?: string | null;
  target_domain?: string | null;
  status: ExtractedURLStatus;
  verdict?: Verdict | null;
  risk_score?: number | null;
  threat_intel_verdict?: IntelVerdict | null;
  intel_lookup_sanitized?: boolean;
  intel_sanitization_note?: string | null;
  threat_intelligence: ProviderReport[];
  findings: ThreatFinding[];
  ml_analysis?: URLScanResponse['ml_analysis'] | null;
  error_reason?: string | null;
}

export interface MessageScanResponse {
  scan_id: string;
  scanned_at: string;
  message_preview: string;
  detected_language: 'ENGLISH' | 'TELUGU_SCRIPT' | 'TELUGISH' | 'MIXED' | string;
  extracted_urls: string[];
  extracted_url_reports?: ExtractedURLReport[];
  threat_intelligence?: ProviderReport[];
  threat_intel_verdict?: IntelVerdict | null;
  intel_lookup_sanitized?: boolean;
  intel_sanitization_note?: string | null;
  reasoning_summary?: string | null;
  evidence_status?: Record<string, string>;
  verdict: Verdict;
  risk_score: number | null;
  confidence_level: 'HIGH' | 'MEDIUM' | 'PROVISIONAL';
  findings: ThreatFinding[];
  ml_analysis: {
    threat_probability: number | null;
    top_contributing_ngrams?: string[] | null;
    evaluation_metadata?: Record<string, unknown> | null;
  };
  user_guidance: {
    english: string;
    telugu: string;
  };
  execution_time_ms: number;
}

export interface HealthResponse {
  status: 'OPERATIONAL' | 'DEGRADED' | 'UNHEALTHY' | string;
  version: string;
  environment: string;
  components: {
    api_gateway: string;
    supabase_connection: string;
    ml_models_loaded: boolean;
  };
  providers: Record<string, string>;
  provider_telemetry?: ProviderHealthTelemetry[];
  timestamp: string;
}

export interface APIErrorResponse {
  error_code: string;
  message: string;
  details?: Record<string, unknown>;
  timestamp?: string;
}

// ==============================================================================
// History & Telemetry Contracts (docs/API_SPEC.md Sections 2.3 & 2.4)
// ==============================================================================

export interface HistoryItem {
  scan_id: string;
  scanned_at: string;
  target_type: 'URL' | 'MESSAGE';
  target_preview: string;
  verdict: Verdict;
  risk_score: number | null;
  execution_time_ms: number;
}

export interface HistoryQueryParams {
  limit?: number;
  offset?: number;
  target_type?: 'URL' | 'MESSAGE' | null;
  verdict?: Verdict | null;
}

export interface HistoryResponse {
  total_count: number;
  limit: number;
  offset: number;
  items: HistoryItem[];
}

export interface HistoryScanRecord {
  scan_id: string;
  scanned_at: string;
  target_type: 'URL' | 'MESSAGE';
  target_preview: string;
  canonical_target?: string | null;
  verdict: Verdict;
  risk_score: number | null;
  risk_band?: string | null;
  confidence_level: string;
  detected_language?: string | null;
  execution_time_ms: number;
}

export interface HistoryRiskRecord {
  risk_score: number | null;
  risk_band?: string | null;
  verdict: Verdict;
  confidence_level: string;
  reasoning_summary?: string | null;
  safety_disclaimer?: string | null;
  evidence_status: Record<string, string>;
}

export interface HistoryFindingRecord {
  id: string;
  category: string;
  rule_name: string;
  severity: FindingSeverity | string;
  title: string;
  description: string;
  source?: string | null;
  is_confirmed: boolean;
  raw_evidence: Record<string, unknown>;
}

export interface HistoryProviderRecord {
  id: string;
  provider_name: string;
  status: ProviderStatus | string;
  source_verdict?: IntelVerdict | string | null;
  response_time_ms: number;
  threat_details?: string | null;
  error_category?: string | null;
  check_timestamp?: string | null;
  from_cache?: boolean;
  raw_evidence: Record<string, unknown>;
}

export interface HistoryURLAnalysisRecord {
  canonical_url?: string | null;
  target_domain?: string | null;
  ml_status?: string | null;
  ml_prediction?: string | null;
  ml_threat_probability?: number | null;
  feature_count?: number | null;
}

export interface HistoryMessageAnalysisRecord {
  detected_language?: string | null;
  mixed_script: boolean;
  nl_status?: string | null;
  nl_threat_score?: number | null;
}

export interface HistoryDetailResponse {
  scan?: HistoryScanRecord | null;
  risk?: HistoryRiskRecord | null;
  findings: HistoryFindingRecord[];
  providers: HistoryProviderRecord[];
  url_analysis?: HistoryURLAnalysisRecord | null;
  message_analysis?: HistoryMessageAnalysisRecord | null;
}

export interface AnalyticsOverviewResponse {
  total_scans: number;
  verdict_distribution: {
    MALICIOUS: number;
    SUSPICIOUS: number;
    NO_KNOWN_THREAT: number;
    UNVERIFIED: number;
  };
  average_scan_latency_ms: number;
  detected_language_distribution: Record<string, number>;
  top_threat_categories: Array<{ category: string; count: number }>;
}

export class ScanServiceError extends Error {
  public readonly errorCode: string;
  public readonly status?: number;
  public readonly details?: Record<string, unknown>;

  constructor(message: string, errorCode = 'SCAN_ERROR', status?: number, details?: Record<string, unknown>) {
    super(message);
    this.name = 'ScanServiceError';
    this.errorCode = errorCode;
    this.status = status;
    this.details = details;
  }
}

