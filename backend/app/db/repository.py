"""Parameterized PostgreSQL repository for Phase 10 scan persistence."""

import json
import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4

from app.schemas.analytics import AnalyticsOverviewResponse, ThreatCategoryCount, VerdictDistribution
from app.schemas.enums import IntelVerdict, ProviderStatus, SortOrder, TargetType, Verdict
from app.schemas.history import (
    HistoryDetailResponse,
    HistoryFindingRecord,
    HistoryItem,
    HistoryMessageAnalysisRecord,
    HistoryProviderRecord,
    HistoryQueryParams,
    HistoryResponse,
    HistoryRiskRecord,
    HistoryScanRecord,
    HistoryURLAnalysisRecord,
)
from app.schemas.threat_intelligence import ProviderReport

logger = logging.getLogger(__name__)

_CACHEABLE_INTEL_STATUSES = frozenset(
    {
        ProviderStatus.AVAILABLE_CLEAN,
        ProviderStatus.AVAILABLE_FLAGGED,
    }
)


def _to_iso(value: Any) -> Optional[str]:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.isoformat()
    return str(value)


def _parse_jsonb(value: Any) -> Dict[str, Any]:
    if value is None:
        return {}
    if isinstance(value, dict):
        return dict(value)
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            return {}
    return {}


class ScanRepository:
    """Persist and retrieve user-owned scan records through an asyncpg pool."""

    def __init__(self, database_manager) -> None:
        self.database = database_manager

    @property
    def pool(self):
        return getattr(self.database, "pool", None)

    async def save_completed_scan(
        self,
        *,
        scan_id: Optional[str] = None,
        owner_user_id: str,
        target_type: TargetType,
        target_preview: str,
        canonical_target: Optional[str],
        verdict: Verdict,
        risk_score: Optional[int],
        risk_band: Optional[str],
        confidence_level: str,
        detected_language: Optional[str],
        execution_time_ms: int,
        findings: Optional[list] = None,
        provider_reports: Optional[list] = None,
        url_analysis: Optional[Dict[str, Any]] = None,
        message_analysis: Optional[Dict[str, Any]] = None,
        reasoning_summary: Optional[str] = None,
        evidence_status: Optional[Dict[str, str]] = None,
    ) -> str:
        if self.pool is None:
            return ""

        resolved_scan_id = str(uuid4())
        if scan_id:
            try:
                resolved_scan_id = str(UUID(str(scan_id)))
            except ValueError:
                resolved_scan_id = str(uuid4())
        scan_id = resolved_scan_id
        findings = findings or []
        provider_reports = provider_reports or []
        evidence_status = evidence_status or {}

        async with self.pool.acquire() as connection:
            async with connection.transaction():
                await connection.execute(
                    """
                    INSERT INTO public.user_profiles (auth_user_id)
                    VALUES ($1)
                    ON CONFLICT (auth_user_id) DO UPDATE SET updated_at = timezone('utc', now())
                    """,
                    owner_user_id,
                )
                await connection.execute(
                    """
                    INSERT INTO public.scans
                        (id, owner_user_id, target_type, target_preview, canonical_target,
                         verdict, risk_score, risk_band, confidence_level, detected_language,
                         execution_time_ms)
                    VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
                    """,
                    scan_id,
                    owner_user_id,
                    target_type.value,
                    target_preview,
                    canonical_target,
                    verdict.value,
                    risk_score,
                    risk_band,
                    confidence_level,
                    detected_language,
                    execution_time_ms,
                )

                if target_type == TargetType.URL and url_analysis:
                    await connection.execute(
                        """
                        INSERT INTO public.url_analysis_records
                            (scan_id, canonical_url, target_domain, ml_status, ml_prediction,
                             ml_threat_probability, feature_count)
                        VALUES ($1,$2,$3,$4,$5,$6,$7)
                        """,
                        scan_id,
                        url_analysis.get("canonical_url"),
                        url_analysis.get("target_domain"),
                        url_analysis.get("ml_status"),
                        url_analysis.get("ml_prediction"),
                        url_analysis.get("ml_threat_probability"),
                        url_analysis.get("feature_count"),
                    )

                if target_type == TargetType.MESSAGE and message_analysis:
                    await connection.execute(
                        """
                        INSERT INTO public.message_analysis_records
                            (scan_id, detected_language, mixed_script, nl_status, nl_threat_score)
                        VALUES ($1,$2,$3,$4,$5)
                        """,
                        scan_id,
                        detected_language,
                        message_analysis.get("mixed_script", False),
                        message_analysis.get("status"),
                        message_analysis.get("threat_score"),
                    )

                await connection.execute(
                    """
                    INSERT INTO public.risk_assessments
                        (scan_id, risk_score, risk_band, verdict, confidence_level,
                         reasoning_summary, safety_disclaimer, evidence_status)
                    VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
                    """,
                    scan_id,
                    risk_score,
                    risk_band,
                    verdict.value,
                    confidence_level,
                    reasoning_summary,
                    "No known indicators do not guarantee safety.",
                    json.dumps(evidence_status),
                )

                for finding in findings:
                    await connection.execute(
                        """
                        INSERT INTO public.threat_findings
                            (scan_id, category, rule_name, severity, title, description,
                             source, is_confirmed, raw_evidence)
                        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
                        """,
                        scan_id,
                        finding.category.value,
                        finding.rule_name,
                        finding.severity.value,
                        finding.title,
                        finding.description,
                        finding.source,
                        finding.is_confirmed,
                        json.dumps(finding.raw_evidence or {}),
                    )

                for report in provider_reports:
                    check_timestamp = None
                    if report.check_timestamp:
                        try:
                            check_timestamp = datetime.fromisoformat(
                                report.check_timestamp.replace("Z", "+00:00")
                            )
                        except (TypeError, ValueError):
                            check_timestamp = None
                    await connection.execute(
                        """
                        INSERT INTO public.provider_reports
                            (scan_id, provider_name, status, source_verdict, response_time_ms,
                             threat_details, error_category, check_timestamp, from_cache, raw_evidence)
                        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
                        """,
                        scan_id,
                        report.provider_name,
                        report.status.value,
                        report.source_verdict.value if report.source_verdict else None,
                        report.response_time_ms,
                        report.threat_details,
                        report.error_category,
                        check_timestamp,
                        bool(getattr(report, "from_cache", False)),
                        json.dumps(report.raw_evidence or {}),
                    )

        return scan_id

    async def record_audit_event(
        self,
        *,
        owner_user_id: Optional[str],
        event_type: str,
        action: str,
        details: Optional[Dict[str, Any]] = None,
        ip_address: Optional[str] = None,
        request_id: Optional[str] = None,
    ) -> str:
        if self.pool is None:
            return ""
        event_id = str(uuid4())
        async with self.pool.acquire() as connection:
            await connection.execute(
                """
                INSERT INTO public.audit_events
                    (id, owner_user_id, event_type, action, details, ip_address, request_id)
                VALUES ($1,$2,$3,$4,$5,$6,$7)
                """,
                event_id,
                owner_user_id,
                event_type,
                action,
                json.dumps(details or {}),
                ip_address,
                request_id,
            )
        return event_id

    async def list_history(self, owner_user_id: str, query: HistoryQueryParams) -> HistoryResponse:
        if self.pool is None:
            return HistoryResponse(total_count=0, limit=query.limit, offset=query.offset, items=[])

        where = ["owner_user_id = $1"]
        params: List[Any] = [owner_user_id]
        position = 2
        if query.target_type:
            where.append(f"target_type = ${position}")
            params.append(query.target_type.value)
            position += 1
        if query.verdict:
            where.append(f"verdict = ${position}")
            params.append(query.verdict.value)
            position += 1

        where_sql = " AND ".join(where)
        order = "ASC" if query.sort_order == SortOrder.OLDEST else "DESC"

        async with self.pool.acquire() as connection:
            count_row = await connection.fetchrow(
                f"SELECT COUNT(*) AS count FROM public.scans WHERE {where_sql}", *params
            )
            rows = await connection.fetch(
                f"""
                SELECT id, created_at, target_type, target_preview, verdict,
                       risk_score, execution_time_ms
                FROM public.scans
                WHERE {where_sql}
                ORDER BY created_at {order}
                LIMIT $%d OFFSET $%d
                """ % (position, position + 1),
                *params,
                query.limit,
                query.offset,
            )

        items = [
            HistoryItem(
                scan_id=str(row["id"]),
                scanned_at=row["created_at"].isoformat(),
                target_type=TargetType(row["target_type"]),
                target_preview=row["target_preview"],
                verdict=Verdict(row["verdict"]),
                risk_score=row["risk_score"],
                execution_time_ms=row["execution_time_ms"],
            )
            for row in rows
        ]
        return HistoryResponse(
            total_count=int(count_row["count"]),
            limit=query.limit,
            offset=query.offset,
            items=items,
        )

    async def get_scan_detail(self, owner_user_id: str, scan_id: str) -> Optional[HistoryDetailResponse]:
        if self.pool is None:
            return None
        try:
            normalized_scan_id = str(UUID(str(scan_id)))
        except ValueError:
            return None

        async with self.pool.acquire() as connection:
            scan = await connection.fetchrow(
                """
                SELECT * FROM public.scans
                WHERE id = $1 AND owner_user_id = $2
                """,
                normalized_scan_id,
                owner_user_id,
            )
            if scan is None:
                return None
            findings = await connection.fetch(
                "SELECT * FROM public.threat_findings WHERE scan_id = $1 ORDER BY severity DESC",
                normalized_scan_id,
            )
            providers = await connection.fetch(
                "SELECT * FROM public.provider_reports WHERE scan_id = $1",
                normalized_scan_id,
            )
            risk = await connection.fetchrow(
                "SELECT * FROM public.risk_assessments WHERE scan_id = $1",
                normalized_scan_id,
            )
            url = await connection.fetchrow(
                "SELECT * FROM public.url_analysis_records WHERE scan_id = $1",
                normalized_scan_id,
            )
            message = await connection.fetchrow(
                "SELECT * FROM public.message_analysis_records WHERE scan_id = $1",
                normalized_scan_id,
            )

        scan_record = HistoryScanRecord(
            scan_id=str(scan["id"]),
            scanned_at=_to_iso(scan["created_at"]) or "",
            target_type=TargetType(scan["target_type"]),
            target_preview=scan["target_preview"],
            canonical_target=scan["canonical_target"],
            verdict=Verdict(scan["verdict"]),
            risk_score=scan["risk_score"],
            risk_band=scan["risk_band"],
            confidence_level=scan["confidence_level"],
            detected_language=scan["detected_language"],
            execution_time_ms=int(scan["execution_time_ms"]),
        )

        risk_record = None
        if risk is not None:
            raw_evidence_status = _parse_jsonb(risk["evidence_status"])
            risk_record = HistoryRiskRecord(
                risk_score=risk["risk_score"],
                risk_band=risk["risk_band"],
                verdict=Verdict(risk["verdict"]),
                confidence_level=risk["confidence_level"],
                reasoning_summary=risk["reasoning_summary"],
                safety_disclaimer=risk["safety_disclaimer"],
                evidence_status={str(k): str(v) for k, v in raw_evidence_status.items()},
            )

        finding_records = [
            HistoryFindingRecord(
                id=str(row["id"]),
                category=row["category"],
                rule_name=row["rule_name"],
                severity=row["severity"],
                title=row["title"],
                description=row["description"],
                source=row["source"],
                is_confirmed=bool(row["is_confirmed"]),
                raw_evidence=_parse_jsonb(row["raw_evidence"]),
            )
            for row in findings
        ]

        provider_records = [
            HistoryProviderRecord(
                id=str(row["id"]),
                provider_name=row["provider_name"],
                status=row["status"],
                source_verdict=row["source_verdict"] if "source_verdict" in row else None,
                response_time_ms=int(row["response_time_ms"]),
                threat_details=row["threat_details"],
                error_category=row["error_category"],
                check_timestamp=_to_iso(row["check_timestamp"]),
                from_cache=bool(row["from_cache"]) if "from_cache" in row else False,
                raw_evidence=_parse_jsonb(row["raw_evidence"]),
            )
            for row in providers
        ]

        url_record = None
        if url is not None:
            url_record = HistoryURLAnalysisRecord(
                canonical_url=url["canonical_url"],
                target_domain=url["target_domain"],
                ml_status=url["ml_status"],
                ml_prediction=url["ml_prediction"],
                ml_threat_probability=url["ml_threat_probability"],
                feature_count=url["feature_count"],
            )

        message_record = None
        if message is not None:
            message_record = HistoryMessageAnalysisRecord(
                detected_language=message["detected_language"],
                mixed_script=bool(message["mixed_script"]),
                nl_status=message["nl_status"],
                nl_threat_score=message["nl_threat_score"],
            )

        return HistoryDetailResponse(
            scan=scan_record,
            risk=risk_record,
            findings=finding_records,
            providers=provider_records,
            url_analysis=url_record,
            message_analysis=message_record,
        )

    async def get_analytics(self, owner_user_id: str) -> AnalyticsOverviewResponse:
        if self.pool is None:
            return AnalyticsOverviewResponse(
                total_scans=0,
                verdict_distribution=VerdictDistribution(),
                average_scan_latency_ms=0,
                detected_language_distribution={},
                top_threat_categories=[],
            )

        async with self.pool.acquire() as connection:
            summary = await connection.fetchrow(
                """
                SELECT COUNT(*) AS total,
                       COALESCE(ROUND(AVG(execution_time_ms)), 0)::INTEGER AS avg_ms
                FROM public.scans WHERE owner_user_id = $1
                """,
                owner_user_id,
            )
            verdict_rows = await connection.fetch(
                "SELECT verdict, COUNT(*) AS count FROM public.scans WHERE owner_user_id = $1 GROUP BY verdict",
                owner_user_id,
            )
            language_rows = await connection.fetch(
                """
                SELECT detected_language, COUNT(*) AS count
                FROM public.scans
                WHERE owner_user_id = $1 AND target_type = 'MESSAGE' AND detected_language IS NOT NULL
                GROUP BY detected_language
                """,
                owner_user_id,
            )
            category_rows = await connection.fetch(
                """
                SELECT category, COUNT(*) AS count
                FROM public.threat_findings f
                JOIN public.scans s ON s.id = f.scan_id
                WHERE s.owner_user_id = $1
                GROUP BY category
                ORDER BY count DESC
                LIMIT 10
                """,
                owner_user_id,
            )

        verdicts = {"MALICIOUS": 0, "SUSPICIOUS": 0, "NO_KNOWN_THREAT": 0, "UNVERIFIED": 0}
        for row in verdict_rows:
            verdicts[row["verdict"]] = int(row["count"])
        languages = {row["detected_language"]: int(row["count"]) for row in language_rows}
        categories = [
            ThreatCategoryCount(category=row["category"], count=int(row["count"]))
            for row in category_rows
        ]

        return AnalyticsOverviewResponse(
            total_scans=int(summary["total"]),
            verdict_distribution=VerdictDistribution(**verdicts),
            average_scan_latency_ms=int(summary["avg_ms"]),
            detected_language_distribution=languages,
            top_threat_categories=categories,
        )

    async def get_cached_intel(self, cache_key: str) -> Optional[ProviderReport]:
        """Retrieve non-expired cached provider intelligence by cache key."""
        if self.pool is None or not cache_key:
            return None

        async with self.pool.acquire() as connection:
            row = await connection.fetchrow(
                """
                SELECT provider_name, status, source_verdict, response_time_ms,
                       threat_details, error_category, raw_evidence,
                       cached_at, expires_at, provider_expires_at
                FROM public.threat_intel_cache
                WHERE cache_key = $1
                  AND expires_at > timezone('utc', now())
                  AND (provider_expires_at IS NULL OR provider_expires_at > timezone('utc', now()))
                """,
                cache_key,
            )

        if row is None:
            return None

        try:
            status = ProviderStatus(row["status"])
        except ValueError:
            return None

        source_verdict: Optional[IntelVerdict] = None
        raw_source_verdict = row["source_verdict"] if "source_verdict" in row else None
        if raw_source_verdict:
            try:
                source_verdict = IntelVerdict(raw_source_verdict)
            except ValueError:
                source_verdict = None

        expires_at = row["expires_at"]
        provider_expires_at = row["provider_expires_at"] if "provider_expires_at" in row else None
        effective_expires = expires_at
        if isinstance(expires_at, datetime) and isinstance(provider_expires_at, datetime):
            effective_expires = min(expires_at, provider_expires_at)

        return ProviderReport(
            provider_name=row["provider_name"],
            status=status,
            source_verdict=source_verdict,
            response_time_ms=int(row["response_time_ms"]) if "response_time_ms" in row and row["response_time_ms"] is not None else 0,
            threat_details=row["threat_details"],
            error_category=row["error_category"],
            check_timestamp=_to_iso(row["cached_at"]),
            from_cache=True,
            cache_expires_at=_to_iso(effective_expires),
            raw_evidence=_parse_jsonb(row["raw_evidence"]),
        )

    async def upsert_cached_intel(
        self,
        *,
        cache_key: str,
        canonical_url_hash: str,
        report: ProviderReport,
        expires_at: datetime,
        provider_expires_at: Optional[datetime] = None,
    ) -> bool:
        """Persist cacheable threat intelligence results with TTL and optional provider expiry.

        Never caches outage/error states (TIMEOUT, ERROR, RATE_LIMITED, UNCONFIGURED).
        """
        if self.pool is None or not cache_key:
            return False
        if report.status not in _CACHEABLE_INTEL_STATUSES:
            return False
        if len(canonical_url_hash) != 64:
            raise ValueError("canonical_url_hash must be a 64-character SHA-256 hex digest.")

        cached_at = datetime.now(timezone.utc)
        if report.check_timestamp:
            try:
                cached_at = datetime.fromisoformat(report.check_timestamp.replace("Z", "+00:00"))
            except ValueError:
                cached_at = datetime.now(timezone.utc)
        if cached_at.tzinfo is None:
            cached_at = cached_at.replace(tzinfo=timezone.utc)

        ttl_expires = expires_at if expires_at.tzinfo is not None else expires_at.replace(tzinfo=timezone.utc)
        upstream_expires = (
            provider_expires_at
            if provider_expires_at is None or provider_expires_at.tzinfo is not None
            else provider_expires_at.replace(tzinfo=timezone.utc)
        )

        async with self.pool.acquire() as connection:
            await connection.execute(
                """
                INSERT INTO public.threat_intel_cache (
                    cache_key, canonical_url_hash, provider_name, status,
                    source_verdict, response_time_ms, threat_details, error_category,
                    raw_evidence, cached_at, expires_at, provider_expires_at, updated_at
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, timezone('utc', now()))
                ON CONFLICT (cache_key) DO UPDATE SET
                    canonical_url_hash = EXCLUDED.canonical_url_hash,
                    provider_name = EXCLUDED.provider_name,
                    status = EXCLUDED.status,
                    source_verdict = EXCLUDED.source_verdict,
                    response_time_ms = EXCLUDED.response_time_ms,
                    threat_details = EXCLUDED.threat_details,
                    error_category = EXCLUDED.error_category,
                    raw_evidence = EXCLUDED.raw_evidence,
                    cached_at = EXCLUDED.cached_at,
                    expires_at = EXCLUDED.expires_at,
                    provider_expires_at = EXCLUDED.provider_expires_at,
                    updated_at = timezone('utc', now())
                """,
                cache_key,
                canonical_url_hash,
                report.provider_name,
                report.status.value,
                report.source_verdict.value if report.source_verdict else None,
                max(0, int(report.response_time_ms)),
                report.threat_details,
                report.error_category,
                json.dumps(report.raw_evidence or {}),
                cached_at,
                ttl_expires,
                upstream_expires,
            )
        return True

    async def purge_expired_intel(self) -> int:
        """Delete expired threat intelligence cache rows and return the deleted count."""
        if self.pool is None:
            return 0

        async with self.pool.acquire() as connection:
            tag = await connection.execute(
                """
                DELETE FROM public.threat_intel_cache
                WHERE expires_at <= timezone('utc', now())
                   OR (provider_expires_at IS NOT NULL AND provider_expires_at <= timezone('utc', now()))
                """
            )

        if isinstance(tag, str) and tag.startswith("DELETE "):
            try:
                return int(tag.split(" ", 1)[1])
            except ValueError:
                return 0
        return 0
