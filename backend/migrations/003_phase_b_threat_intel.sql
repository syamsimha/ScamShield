-- ScamShield AI Phase B Threat Intelligence Migration (Additive & Safe)
-- Extends persistent threat_intel_cache and provider_reports for multi-source provider metadata.
-- Safe to run against live Supabase PostgreSQL without dropping tables or data.

ALTER TABLE public.threat_intel_cache
    ADD COLUMN IF NOT EXISTS response_time_ms INTEGER NOT NULL DEFAULT 0 CHECK (response_time_ms >= 0);

ALTER TABLE public.threat_intel_cache
    ADD COLUMN IF NOT EXISTS source_verdict TEXT;

ALTER TABLE public.threat_intel_cache
    ADD COLUMN IF NOT EXISTS provider_expires_at TIMESTAMPTZ;

ALTER TABLE public.threat_intel_cache
    DROP CONSTRAINT IF EXISTS threat_intel_cache_status_check;

ALTER TABLE public.threat_intel_cache
    ADD CONSTRAINT threat_intel_cache_status_check
    CHECK (status IN ('AVAILABLE_CLEAN', 'AVAILABLE_FLAGGED', 'UNKNOWN'));

ALTER TABLE public.threat_intel_cache
    DROP CONSTRAINT IF EXISTS threat_intel_cache_source_verdict_check;

ALTER TABLE public.threat_intel_cache
    ADD CONSTRAINT threat_intel_cache_source_verdict_check
    CHECK (
        source_verdict IS NULL
        OR source_verdict IN ('MALICIOUS', 'SUSPICIOUS', 'CLEAN', 'UNKNOWN', 'PROVIDER_UNAVAILABLE')
    );

CREATE INDEX IF NOT EXISTS idx_threat_intel_cache_provider_expires
    ON public.threat_intel_cache (provider_expires_at)
    WHERE provider_expires_at IS NOT NULL;

ALTER TABLE public.provider_reports
    ADD COLUMN IF NOT EXISTS source_verdict TEXT;

ALTER TABLE public.provider_reports
    ADD COLUMN IF NOT EXISTS from_cache BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE public.provider_reports
    DROP CONSTRAINT IF EXISTS provider_reports_source_verdict_check;

ALTER TABLE public.provider_reports
    ADD CONSTRAINT provider_reports_source_verdict_check
    CHECK (
        source_verdict IS NULL
        OR source_verdict IN ('MALICIOUS', 'SUSPICIOUS', 'CLEAN', 'UNKNOWN', 'PROVIDER_UNAVAILABLE')
    );
