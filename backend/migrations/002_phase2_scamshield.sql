-- ScamShield AI Phase 2: threat intel cache, ML model metadata, user reports, and trending scams
-- Preserves all tables, constraints, indexes, and RLS policies from 001_phase10_supabase.sql.

-- 1. Persistent Threat Intelligence TTL Cache
CREATE TABLE IF NOT EXISTS public.threat_intel_cache (
    cache_key TEXT PRIMARY KEY,
    canonical_url_hash CHAR(64) NOT NULL,
    provider_name TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('AVAILABLE_CLEAN', 'AVAILABLE_FLAGGED')),
    threat_details TEXT,
    error_category TEXT,
    raw_evidence JSONB NOT NULL DEFAULT '{}'::jsonb,
    cached_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc', now()),
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc', now()),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc', now())
);

CREATE INDEX IF NOT EXISTS idx_threat_intel_cache_expires ON public.threat_intel_cache(expires_at);
CREATE INDEX IF NOT EXISTS idx_threat_intel_cache_url_provider ON public.threat_intel_cache(canonical_url_hash, provider_name);

-- 2. ML Model Training & Evaluation Metadata Registry
CREATE TABLE IF NOT EXISTS public.ml_model_metadata (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    model_name TEXT NOT NULL,
    model_version TEXT NOT NULL,
    model_type TEXT NOT NULL,
    dataset_version TEXT NOT NULL,
    training_status TEXT NOT NULL,
    trained_at TIMESTAMPTZ,
    sample_count INTEGER CHECK (sample_count IS NULL OR sample_count >= 0),
    precision_score DOUBLE PRECISION CHECK (precision_score IS NULL OR (precision_score >= 0.0 AND precision_score <= 1.0)),
    recall_score DOUBLE PRECISION CHECK (recall_score IS NULL OR (recall_score >= 0.0 AND recall_score <= 1.0)),
    f1_score DOUBLE PRECISION CHECK (f1_score IS NULL OR (f1_score >= 0.0 AND f1_score <= 1.0)),
    roc_auc DOUBLE PRECISION CHECK (roc_auc IS NULL OR (roc_auc >= 0.0 AND roc_auc <= 1.0)),
    confusion_matrix JSONB NOT NULL DEFAULT '{}'::jsonb,
    artifact_sha256 TEXT,
    is_active BOOLEAN NOT NULL DEFAULT false,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc', now()),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc', now()),
    CONSTRAINT uq_ml_model_name_version UNIQUE (model_name, model_version)
);

CREATE INDEX IF NOT EXISTS idx_ml_model_active ON public.ml_model_metadata(model_name, is_active);

-- 3. User-Submitted Scam Reports
CREATE TABLE IF NOT EXISTS public.scam_reports (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    linked_scan_id UUID REFERENCES public.scans(id) ON DELETE SET NULL,
    owner_user_id TEXT NOT NULL,
    target_type TEXT NOT NULL CHECK (target_type IN ('URL', 'MESSAGE')),
    target_preview TEXT NOT NULL,
    canonical_target TEXT,
    category TEXT NOT NULL,
    detected_language TEXT,
    description TEXT NOT NULL,
    evidence JSONB NOT NULL DEFAULT '{}'::jsonb,
    status TEXT NOT NULL DEFAULT 'SUBMITTED' CHECK (status IN ('SUBMITTED', 'UNDER_REVIEW', 'VERIFIED', 'DISMISSED')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc', now()),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc', now())
);

CREATE INDEX IF NOT EXISTS idx_scam_reports_owner_created ON public.scam_reports(owner_user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_scam_reports_status ON public.scam_reports(status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_scam_reports_category ON public.scam_reports(category);

-- 4. Trending Scam Records & Awareness Feed
CREATE TABLE IF NOT EXISTS public.trending_scams (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    slug TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    category TEXT NOT NULL,
    target_type TEXT NOT NULL CHECK (target_type IN ('URL', 'MESSAGE', 'MIXED')),
    primary_language TEXT,
    risk_level TEXT NOT NULL CHECK (risk_level IN ('LOW', 'MODERATE', 'HIGH', 'CRITICAL')),
    sample_pattern TEXT,
    report_count INTEGER NOT NULL DEFAULT 0 CHECK (report_count >= 0),
    advisory_en TEXT NOT NULL,
    advisory_te TEXT NOT NULL,
    evidence_summary JSONB NOT NULL DEFAULT '{}'::jsonb,
    is_active BOOLEAN NOT NULL DEFAULT true,
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc', now()),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc', now()),
    created_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc', now()),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc', now())
);

CREATE INDEX IF NOT EXISTS idx_trending_scams_active_count ON public.trending_scams(is_active, report_count DESC, last_seen_at DESC);
CREATE INDEX IF NOT EXISTS idx_trending_scams_category ON public.trending_scams(category);

-- Row-Level Security & Least-Privilege Foundations (for Phase F Supabase Auth activation)
ALTER TABLE public.threat_intel_cache ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ml_model_metadata ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.scam_reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.trending_scams ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE public.threat_intel_cache, public.ml_model_metadata, public.scam_reports, public.trending_scams FROM anon;
GRANT SELECT, INSERT, UPDATE ON public.scam_reports TO authenticated;
GRANT SELECT ON public.trending_scams, public.ml_model_metadata TO authenticated;

DROP POLICY IF EXISTS scam_reports_own_rows ON public.scam_reports;
CREATE POLICY scam_reports_own_rows ON public.scam_reports
    FOR ALL TO authenticated
    USING (owner_user_id = auth.uid()::text)
    WITH CHECK (owner_user_id = auth.uid()::text);

DROP POLICY IF EXISTS trending_scams_read_authenticated ON public.trending_scams;
CREATE POLICY trending_scams_read_authenticated ON public.trending_scams
    FOR SELECT TO authenticated
    USING (is_active = true);

DROP POLICY IF EXISTS ml_model_metadata_read_authenticated ON public.ml_model_metadata;
CREATE POLICY ml_model_metadata_read_authenticated ON public.ml_model_metadata
    FOR SELECT TO authenticated
    USING (true);
