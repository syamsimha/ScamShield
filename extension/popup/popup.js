(function () {
  "use strict";

  const {
    DEFAULT_API_BASE_URL,
    sanitizeApiBaseUrl,
    extractValidHttpUrls,
    sortScanResults,
    formatVerdictBadge,
  } = globalThis.ScamShieldLinkUtils;

  const STORAGE_API_KEY = "scamshield_api_base_url";

  const state = {
    activeTabId: null,
    activeTabUrl: "",
    apiBaseUrl: DEFAULT_API_BASE_URL,
    lastBatch: null,
    highlightsActive: false,
    quickMode: "url",
  };

  const el = {
    backendStatusPill: document.getElementById("backendStatusPill"),
    settingsToggleBtn: document.getElementById("settingsToggleBtn"),
    settingsPanel: document.getElementById("settingsPanel"),
    apiBaseInput: document.getElementById("apiBaseInput"),
    saveSettingsBtn: document.getElementById("saveSettingsBtn"),
    settingsFeedback: document.getElementById("settingsFeedback"),
    tabPageLinks: document.getElementById("tabPageLinks"),
    tabQuickCheck: document.getElementById("tabQuickCheck"),
    panelPageLinks: document.getElementById("panelPageLinks"),
    panelQuickCheck: document.getElementById("panelQuickCheck"),
    activeTabUrl: document.getElementById("activeTabUrl"),
    batchLatencyBadge: document.getElementById("batchLatencyBadge"),
    scanPageBtn: document.getElementById("scanPageBtn"),
    highlightLinksBtn: document.getElementById("highlightLinksBtn"),
    pageErrorBox: document.getElementById("pageErrorBox"),
    summaryGrid: document.getElementById("summaryGrid"),
    countMalicious: document.getElementById("countMalicious"),
    countSuspicious: document.getElementById("countSuspicious"),
    countUnverified: document.getElementById("countUnverified"),
    countSafe: document.getElementById("countSafe"),
    resultsList: document.getElementById("resultsList"),
    quickModeUrl: document.getElementById("quickModeUrl"),
    quickModeMessage: document.getElementById("quickModeMessage"),
    quickUrlGroup: document.getElementById("quickUrlGroup"),
    quickMessageGroup: document.getElementById("quickMessageGroup"),
    quickUrlInput: document.getElementById("quickUrlInput"),
    quickMessageInput: document.getElementById("quickMessageInput"),
    runQuickScanBtn: document.getElementById("runQuickScanBtn"),
    quickErrorBox: document.getElementById("quickErrorBox"),
    quickResultCard: document.getElementById("quickResultCard"),
  };

  function showError(node, message) {
    if (!message) {
      node.textContent = "";
      node.classList.add("hidden");
      return;
    }
    node.textContent = message;
    node.classList.remove("hidden");
  }

  async function refreshBackendHealth() {
    el.backendStatusPill.textContent = "Checking...";
    el.backendStatusPill.className = "status-pill status-neutral";
    try {
      const response = await chrome.runtime.sendMessage({ type: "CHECK_HEALTH" });
      if (response && response.ok) {
        el.backendStatusPill.textContent = "Backend Ready";
        el.backendStatusPill.className = "status-pill status-safe";
      } else {
        el.backendStatusPill.textContent = "Backend Offline";
        el.backendStatusPill.className = "status-pill status-danger";
      }
    } catch {
      el.backendStatusPill.textContent = "Backend Offline";
      el.backendStatusPill.className = "status-pill status-danger";
    }
  }

  function renderBatchResponse(batch) {
    state.lastBatch = batch;
    if (!batch) {
      return;
    }

    el.batchLatencyBadge.textContent = `${batch.execution_time_ms} ms`;
    el.batchLatencyBadge.classList.remove("hidden");

    el.summaryGrid.classList.remove("hidden");
    el.countMalicious.textContent = String(batch.malicious_count || 0);
    el.countSuspicious.textContent = String(batch.suspicious_count || 0);
    el.countUnverified.textContent = String(batch.unverified_count || 0);
    el.countSafe.textContent = String(batch.safe_count || 0);

    const riskyCount = Number(batch.malicious_count || 0) + Number(batch.suspicious_count || 0);
    el.highlightLinksBtn.disabled = riskyCount === 0 && !state.highlightsActive;

    el.resultsList.textContent = "";
    const sorted = sortScanResults(batch.results || []);
    if (sorted.length === 0) {
      const empty = document.createElement("p");
      empty.className = "empty-state";
      empty.textContent = "No valid HTTP/HTTPS links found on this page.";
      el.resultsList.appendChild(empty);
      return;
    }

    for (const item of sorted) {
      const badge = formatVerdictBadge(item.verdict, item.status);
      const card = document.createElement("article");
      card.className = "result-card";

      const top = document.createElement("div");
      top.className = "result-card-top";

      const domainSpan = document.createElement("span");
      domainSpan.className = "result-domain";
      domainSpan.textContent = item.target_domain || item.url;

      const badgeSpan = document.createElement("span");
      badgeSpan.className = `verdict-badge tone-${badge.tone}`;
      badgeSpan.textContent =
        typeof item.risk_score === "number"
          ? `${badge.label} (${item.risk_score}/100)`
          : badge.label;

      top.appendChild(domainSpan);
      top.appendChild(badgeSpan);

      const urlP = document.createElement("p");
      urlP.className = "result-url";
      urlP.textContent = item.canonical_url || item.url;

      const reasonP = document.createElement("p");
      reasonP.className = "result-reason";
      reasonP.textContent =
        item.reasoning_summary || item.error_reason || "No explanation reported.";

      const meta = document.createElement("div");
      meta.className = "result-meta";
      const intelSpan = document.createElement("span");
      intelSpan.textContent = `Intel: ${item.threat_intel_verdict || item.status}`;
      const statusSpan = document.createElement("span");
      statusSpan.textContent = item.status;
      meta.appendChild(intelSpan);
      meta.appendChild(statusSpan);

      card.appendChild(top);
      card.appendChild(urlP);
      card.appendChild(reasonP);
      card.appendChild(meta);
      el.resultsList.appendChild(card);
    }
  }

  async function collectActiveTabHrefs(tabId) {
    const [{ result }] = await chrome.scripting.executeScript({
      target: { tabId },
      func: () => {
        const anchors = document.querySelectorAll("a[href]");
        const collected = [];
        for (let i = 0; i < anchors.length && collected.length < 150; i += 1) {
          if (anchors[i].href) {
            collected.push(anchors[i].href);
          }
        }
        return collected;
      },
    });
    return Array.isArray(result) ? result : [];
  }

  async function applyPageHighlights(tabId, flaggedEntries, enable) {
    await chrome.scripting.executeScript({
      target: { tabId },
      args: [flaggedEntries, enable],
      func: (entries, shouldEnable) => {
        const map = new Map();
        for (const entry of entries || []) {
          map.set(entry.url, entry);
        }
        const anchors = Array.from(document.querySelectorAll("a[href]"));
        const BATCH_SIZE = 20;
        let index = 0;

        function processBatch() {
          const end = Math.min(index + BATCH_SIZE, anchors.length);
          for (; index < end; index += 1) {
            const anchor = anchors[index];
            if (!shouldEnable) {
              if (anchor.dataset.scamshieldMarked) {
                anchor.style.outline = "";
                anchor.style.outlineOffset = "";
                anchor.removeAttribute("data-scamshield-marked");
              }
              continue;
            }
            const match = map.get(anchor.href);
            if (!match) {
              continue;
            }
            anchor.dataset.scamshieldMarked = match.verdict;
            anchor.style.outline =
              match.verdict === "MALICIOUS" || match.status === "BLOCKED_SSRF"
                ? "2px solid #dc2626"
                : "2px solid #d97706";
            anchor.style.outlineOffset = "2px";
            anchor.title = `ScamShield AI: ${match.verdict} (${match.risk_score ?? "?"}/100) - ${match.reasoning_summary || ""}`;
          }
          if (index < anchors.length) {
            requestAnimationFrame(processBatch);
          }
        }

        requestAnimationFrame(processBatch);
      },
    });
  }

  async function handleScanPageClick() {
    showError(el.pageErrorBox, "");
    if (typeof state.activeTabId !== "number") {
      showError(el.pageErrorBox, "No active browser tab available.");
      return;
    }
    if (
      !state.activeTabUrl.startsWith("http://") &&
      !state.activeTabUrl.startsWith("https://")
    ) {
      showError(
        el.pageErrorBox,
        "Chrome blocks scripting on internal browser pages. Open any http:// or https:// page first."
      );
      return;
    }

    el.scanPageBtn.disabled = true;
    el.scanPageBtn.textContent = "Scanning...";
    try {
      const rawHrefs = await collectActiveTabHrefs(state.activeTabId);
      const uniqueUrls = extractValidHttpUrls(rawHrefs, 20);
      if (uniqueUrls.length === 0) {
        showError(el.pageErrorBox, "No HTTP or HTTPS links were found on this page.");
        return;
      }

      const response = await chrome.runtime.sendMessage({
        type: "SCAN_BATCH",
        tabId: state.activeTabId,
        pageUrl: state.activeTabUrl,
        urls: uniqueUrls,
      });

      if (!response || !response.ok) {
        showError(
          el.pageErrorBox,
          (response && response.error) || "Batch scan request failed."
        );
        return;
      }

      state.highlightsActive = false;
      el.highlightLinksBtn.textContent = "Highlight Risky";
      renderBatchResponse(response.data);
    } catch (err) {
      showError(el.pageErrorBox, (err && err.message) || "Unable to inspect active page.");
    } finally {
      el.scanPageBtn.disabled = false;
      el.scanPageBtn.textContent = "Scan Page Links";
    }
  }

  async function handleHighlightToggle() {
    if (typeof state.activeTabId !== "number" || !state.lastBatch) {
      return;
    }
    const flagged = (state.lastBatch.results || []).filter(
      (item) =>
        item.verdict === "MALICIOUS" ||
        item.verdict === "SUSPICIOUS" ||
        item.status === "BLOCKED_SSRF"
    );
    const nextState = !state.highlightsActive;
    try {
      await applyPageHighlights(state.activeTabId, flagged, nextState);
      state.highlightsActive = nextState;
      el.highlightLinksBtn.textContent = nextState ? "Clear Highlights" : "Highlight Risky";
    } catch (err) {
      showError(el.pageErrorBox, (err && err.message) || "Could not highlight page links.");
    }
  }

  function renderQuickResult(kind, data) {
    el.quickResultCard.textContent = "";
    el.quickResultCard.classList.remove("hidden");

    const badge = formatVerdictBadge(data.verdict, "ANALYZED");
    const top = document.createElement("div");
    top.className = "result-card-top";

    const titleSpan = document.createElement("span");
    titleSpan.className = "result-domain";
    titleSpan.textContent =
      kind === "url" ? data.canonical_url || "URL Scan Result" : "Message Scan Result";

    const badgeSpan = document.createElement("span");
    badgeSpan.className = `verdict-badge tone-${badge.tone}`;
    badgeSpan.textContent = `${badge.label} (${data.risk_score}/100)`;

    top.appendChild(titleSpan);
    top.appendChild(badgeSpan);

    const reasonP = document.createElement("p");
    reasonP.className = "result-reason";
    reasonP.textContent = data.reasoning_summary || "Inspection complete.";

    const meta = document.createElement("div");
    meta.className = "result-meta";
    const leftMeta = document.createElement("span");
    leftMeta.textContent =
      kind === "url"
        ? `Intel: ${data.threat_intel_verdict || "UNKNOWN"}`
        : `Lang: ${data.detected_language || "en"} | Links: ${(data.extracted_urls || []).length}`;
    const rightMeta = document.createElement("span");
    rightMeta.textContent = `${data.execution_time_ms} ms`;

    meta.appendChild(leftMeta);
    meta.appendChild(rightMeta);

    el.quickResultCard.appendChild(top);
    el.quickResultCard.appendChild(reasonP);
    el.quickResultCard.appendChild(meta);
  }

  async function handleQuickScan() {
    showError(el.quickErrorBox, "");
    el.quickResultCard.classList.add("hidden");

    const stored = await chrome.storage.local.get(STORAGE_API_KEY);
    const apiBase = sanitizeApiBaseUrl(stored[STORAGE_API_KEY] || state.apiBaseUrl);

    const endpoint = state.quickMode === "url" ? "/scan/url" : "/scan/message";
    const payload =
      state.quickMode === "url"
        ? { url: el.quickUrlInput.value.trim() }
        : { message_text: el.quickMessageInput.value.trim() };

    if ((state.quickMode === "url" && !payload.url) || (state.quickMode === "message" && !payload.message_text)) {
      showError(el.quickErrorBox, "Enter a URL or message first.");
      return;
    }

    el.runQuickScanBtn.disabled = true;
    el.runQuickScanBtn.textContent = "Analyzing...";
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    try {
      const res = await fetch(`${apiBase}${endpoint}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
        signal: controller.signal,
      });
      const json = await res.json();
      if (!res.ok) {
        showError(el.quickErrorBox, json.message || json.detail || `HTTP ${res.status}`);
        return;
      }
      renderQuickResult(state.quickMode, json);
    } catch (err) {
      showError(
        el.quickErrorBox,
        err && err.name === "AbortError"
          ? "Request timed out. Verify the backend server is running."
          : (err && err.message) || "Failed to contact ScamShield backend."
      );
    } finally {
      clearTimeout(timer);
      el.runQuickScanBtn.disabled = false;
      el.runQuickScanBtn.textContent = "Analyze Now";
    }
  }

  function switchTab(tabName) {
    const isPage = tabName === "page";
    el.tabPageLinks.classList.toggle("active", isPage);
    el.tabQuickCheck.classList.toggle("active", !isPage);
    el.tabPageLinks.setAttribute("aria-selected", String(isPage));
    el.tabQuickCheck.setAttribute("aria-selected", String(!isPage));
    el.panelPageLinks.classList.toggle("hidden", !isPage);
    el.panelQuickCheck.classList.toggle("hidden", isPage);
  }

  function switchQuickMode(mode) {
    state.quickMode = mode;
    const isUrl = mode === "url";
    el.quickModeUrl.classList.toggle("active", isUrl);
    el.quickModeMessage.classList.toggle("active", !isUrl);
    el.quickUrlGroup.classList.toggle("hidden", !isUrl);
    el.quickMessageGroup.classList.toggle("hidden", isUrl);
    showError(el.quickErrorBox, "");
  }

  async function init() {
    const stored = await chrome.storage.local.get(STORAGE_API_KEY);
    state.apiBaseUrl = sanitizeApiBaseUrl(stored[STORAGE_API_KEY] || DEFAULT_API_BASE_URL);
    el.apiBaseInput.value = state.apiBaseUrl;

    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    if (tabs && tabs[0]) {
      state.activeTabId = tabs[0].id ?? null;
      state.activeTabUrl = tabs[0].url || "";
      el.activeTabUrl.textContent = state.activeTabUrl || "Unknown tab URL";
      if (state.activeTabUrl.startsWith("http")) {
        el.quickUrlInput.value = state.activeTabUrl;
      }

      if (typeof state.activeTabId === "number") {
        const cached = await chrome.runtime.sendMessage({
          type: "GET_CACHED_BATCH",
          tabId: state.activeTabId,
        });
        if (cached && cached.ok && cached.data && cached.data.page_url === state.activeTabUrl) {
          renderBatchResponse(cached.data);
        }
      }
    }

    el.tabPageLinks.addEventListener("click", () => switchTab("page"));
    el.tabQuickCheck.addEventListener("click", () => switchTab("quick"));
    el.quickModeUrl.addEventListener("click", () => switchQuickMode("url"));
    el.quickModeMessage.addEventListener("click", () => switchQuickMode("message"));
    el.scanPageBtn.addEventListener("click", handleScanPageClick);
    el.highlightLinksBtn.addEventListener("click", handleHighlightToggle);
    el.runQuickScanBtn.addEventListener("click", handleQuickScan);

    el.settingsToggleBtn.addEventListener("click", () => {
      const opening = el.settingsPanel.classList.contains("hidden");
      el.settingsPanel.classList.toggle("hidden", !opening);
      el.settingsToggleBtn.setAttribute("aria-expanded", String(opening));
    });

    el.saveSettingsBtn.addEventListener("click", async () => {
      const normalized = sanitizeApiBaseUrl(el.apiBaseInput.value);
      state.apiBaseUrl = normalized;
      el.apiBaseInput.value = normalized;
      await chrome.storage.local.set({ [STORAGE_API_KEY]: normalized });
      el.settingsFeedback.textContent = `Saved: ${normalized}`;
      await refreshBackendHealth();
    });

    await refreshBackendHealth();
  }

  document.addEventListener("DOMContentLoaded", () => {
    init().catch((err) => {
      showError(el.pageErrorBox, (err && err.message) || "Extension initialization failed.");
    });
  });
})();
