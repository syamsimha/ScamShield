(function (root) {
  "use strict";

  const DEFAULT_API_BASE_URL = "http://127.0.0.1:8000/api/v1";

  const VERDICT_RANK = Object.freeze({
    MALICIOUS: 0,
    SUSPICIOUS: 1,
    UNVERIFIED: 2,
    NO_KNOWN_THREAT: 3,
  });

  function sanitizeApiBaseUrl(rawUrl) {
    if (typeof rawUrl !== "string" || !rawUrl.trim()) {
      return DEFAULT_API_BASE_URL;
    }
    const trimmed = rawUrl.trim().replace(/\/+$/, "");
    try {
      const parsed = new URL(trimmed);
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
        return DEFAULT_API_BASE_URL;
      }
      return parsed.toString().replace(/\/+$/, "");
    } catch {
      return DEFAULT_API_BASE_URL;
    }
  }

  function extractValidHttpUrls(rawHrefs, maxUrls = 20) {
    if (!Array.isArray(rawHrefs) || maxUrls <= 0) {
      return [];
    }
    const seen = new Set();
    const collected = [];
    for (const candidate of rawHrefs) {
      if (typeof candidate !== "string") {
        continue;
      }
      const trimmed = candidate.trim();
      if (!trimmed || trimmed.startsWith("#")) {
        continue;
      }
      let parsed;
      try {
        parsed = new URL(trimmed);
      } catch {
        continue;
      }
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
        continue;
      }
      if (!parsed.hostname) {
        continue;
      }
      const normalizedHref = parsed.href;
      if (seen.has(normalizedHref)) {
        continue;
      }
      seen.add(normalizedHref);
      collected.push(normalizedHref);
      if (collected.length >= maxUrls) {
        break;
      }
    }
    return collected;
  }

  function sortScanResults(results) {
    if (!Array.isArray(results)) {
      return [];
    }
    return [...results].sort((left, right) => {
      const leftRank =
        left && left.status === "BLOCKED_SSRF"
          ? 0
          : VERDICT_RANK[left && left.verdict ? left.verdict : "UNVERIFIED"] ?? 2;
      const rightRank =
        right && right.status === "BLOCKED_SSRF"
          ? 0
          : VERDICT_RANK[right && right.verdict ? right.verdict : "UNVERIFIED"] ?? 2;
      if (leftRank !== rightRank) {
        return leftRank - rightRank;
      }
      const leftScore = typeof left?.risk_score === "number" ? left.risk_score : -1;
      const rightScore = typeof right?.risk_score === "number" ? right.risk_score : -1;
      return rightScore - leftScore;
    });
  }

  function formatVerdictBadge(verdict, status) {
    if (status === "BLOCKED_SSRF") {
      return { label: "Blocked SSRF", tone: "danger" };
    }
    if (status === "MALFORMED") {
      return { label: "Malformed", tone: "neutral" };
    }
    if (verdict === "MALICIOUS") {
      return { label: "Malicious", tone: "danger" };
    }
    if (verdict === "SUSPICIOUS") {
      return { label: "Suspicious", tone: "warn" };
    }
    if (verdict === "NO_KNOWN_THREAT") {
      return { label: "No Threat", tone: "safe" };
    }
    return { label: "Unverified", tone: "neutral" };
  }

  function computeBadgeMeta(batchResponse) {
    if (!batchResponse || typeof batchResponse !== "object") {
      return { text: "", color: "#0f766e", tooltip: "ScamShield AI" };
    }
    const malicious = Number(batchResponse.malicious_count || 0);
    const suspicious = Number(batchResponse.suspicious_count || 0);
    const total = Number(batchResponse.total_links || 0);
    if (malicious > 0) {
      return {
        text: String(malicious),
        color: "#dc2626",
        tooltip: `ScamShield AI: ${malicious} malicious link(s) detected across ${total} checked.`,
      };
    }
    if (suspicious > 0) {
      return {
        text: String(suspicious),
        color: "#d97706",
        tooltip: `ScamShield AI: ${suspicious} suspicious link(s) detected across ${total} checked.`,
      };
    }
    if (total > 0) {
      return {
        text: "OK",
        color: "#0f766e",
        tooltip: `ScamShield AI: Checked ${total} link(s); no known threats flagged.`,
      };
    }
    return { text: "0", color: "#475569", tooltip: "ScamShield AI: No HTTP/HTTPS links on page." };
  }

  const exported = {
    DEFAULT_API_BASE_URL,
    sanitizeApiBaseUrl,
    extractValidHttpUrls,
    sortScanResults,
    formatVerdictBadge,
    computeBadgeMeta,
  };

  root.ScamShieldLinkUtils = exported;
  if (typeof module !== "undefined" && module.exports) {
    module.exports = exported;
  }
})(typeof globalThis !== "undefined" ? globalThis : self);
