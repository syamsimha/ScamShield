"""External threat intelligence adapters (VirusTotal v3, Google Web Risk, URLhaus, PhishTank)."""

from app.services.threat_intel.base import BaseThreatIntelProvider, ProviderQueryResult
from app.services.threat_intel.phishtank import PhishTankClient
from app.services.threat_intel.urlhaus import URLhausClient
from app.services.threat_intel.virustotal import VirusTotalClient
from app.services.threat_intel.webrisk import GoogleWebRiskClient

__all__ = [
    "BaseThreatIntelProvider",
    "GoogleWebRiskClient",
    "PhishTankClient",
    "ProviderQueryResult",
    "URLhausClient",
    "VirusTotalClient",
]
