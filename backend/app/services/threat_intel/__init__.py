"""External threat intelligence adapters.

VirusTotal v3, URLhaus, OpenPhish community feed, PhishTank, and optional Google Web Risk.
"""

from app.services.threat_intel.base import BaseThreatIntelProvider, ProviderQueryResult
from app.services.threat_intel.community import LocalCommunityFeedProvider
from app.services.threat_intel.phishtank import PhishTankClient
from app.services.threat_intel.urlhaus import URLhausClient
from app.services.threat_intel.virustotal import VirusTotalClient
from app.services.threat_intel.webrisk import GoogleWebRiskClient

__all__ = [
    "BaseThreatIntelProvider",
    "GoogleWebRiskClient",
    "LocalCommunityFeedProvider",
    "PhishTankClient",
    "ProviderQueryResult",
    "URLhausClient",
    "VirusTotalClient",
]
