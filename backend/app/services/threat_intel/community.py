"""Local community-feed providers for URLhaus and OpenPhish.

These providers read the in-process snapshot. They do not download a feed during a scan,
so a missing snapshot is PROVIDER_UNAVAILABLE rather than a fabricated CLEAN result.
"""

from typing import Any, Optional

import httpx

from app.schemas.enums import IntelVerdict, ProviderStatus
from app.services.threat_intel.base import BaseThreatIntelProvider, ProviderQueryResult
from app.services.threat_intel.local_feed_store import FEED_OPENPHISH, FEED_URLHAUS, LocalThreatFeedStore


class LocalCommunityFeedProvider(BaseThreatIntelProvider):
    """Membership test against one ingested public threat feed."""

    def __init__(
        self,
        *,
        provider_name: str,
        feed_id: str,
        store: LocalThreatFeedStore,
        threat_label: str,
        **kwargs: Any,
    ):
        super().__init__(
            provider_name=provider_name,
            api_key=None,
            require_api_key=False,
            **kwargs,
        )
        self.feed_id = feed_id
        self.store = store
        self.threat_label = threat_label

    @property
    def feed_ready(self) -> bool:
        return self.store.can_assert_absence(self.feed_id)

    async def query_feed(
        self, canonical_url: str, client: httpx.AsyncClient
    ) -> ProviderQueryResult:
        del client  # Lookups stay local. Refresh is scheduled outside the scan timeout.
        found = self.store.lookup(self.feed_id, canonical_url)
        evidence = {
            "feed_id": self.feed_id,
            "ingestion": "local_community_feed",
            "entry_count": found.entry_count,
            "fetched_at": found.fetched_at,
            "source_url": found.source_url,
        }
        if found.state == "MATCH":
            return ProviderQueryResult(
                status=ProviderStatus.AVAILABLE_FLAGGED,
                source_verdict=IntelVerdict.MALICIOUS,
                threat_details=f"Listed on the {self.provider_name} community feed ({self.threat_label}).",
                raw_evidence={**evidence, "matched": True},
            )
        if found.state == "ABSENT":
            return ProviderQueryResult(
                status=ProviderStatus.AVAILABLE_CLEAN,
                source_verdict=IntelVerdict.CLEAN,
                threat_details=None,
                raw_evidence={**evidence, "matched": False},
            )
        return ProviderQueryResult(
            status=ProviderStatus.ERROR,
            source_verdict=IntelVerdict.PROVIDER_UNAVAILABLE,
            error_category=found.error_category or "FEED_NOT_LOADED",
            raw_evidence=evidence,
        )


def build_urlhaus_community_provider(
    store: LocalThreatFeedStore, **kwargs: Any
) -> LocalCommunityFeedProvider:
    return LocalCommunityFeedProvider(
        provider_name="URLhaus",
        feed_id=FEED_URLHAUS,
        store=store,
        threat_label="malware URL",
        **kwargs,
    )


def build_openphish_provider(
    store: LocalThreatFeedStore, **kwargs: Any
) -> LocalCommunityFeedProvider:
    return LocalCommunityFeedProvider(
        provider_name="OpenPhish",
        feed_id=FEED_OPENPHISH,
        store=store,
        threat_label="phishing URL",
        **kwargs,
    )
