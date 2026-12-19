importScripts("../shared/linkUtils.js");

const {
  DEFAULT_API_BASE_URL,
  sanitizeApiBaseUrl,
  computeBadgeMeta,
} = globalThis.ScamShieldLinkUtils;

const STORAGE_KEYS = {
  API_BASE_URL: "scamshield_api_base_url",
  LAST_BATCH_PREFIX: "scamshield_last_batch_",
};

async function getApiBaseUrl() {
  const stored = await chrome.storage.local.get(STORAGE_KEYS.API_BASE_URL);
  return sanitizeApiBaseUrl(stored[STORAGE_KEYS.API_BASE_URL] || DEFAULT_API_BASE_URL);
}

async function setBadgeForTab(tabId, batchResponse) {
  if (typeof tabId !== "number" || tabId < 0) {
    return;
  }
  const meta = computeBadgeMeta(batchResponse);
  try {
    await chrome.action.setBadgeText({ tabId, text: meta.text });
    await chrome.action.setBadgeBackgroundColor({ tabId, color: meta.color });
    await chrome.action.setTitle({ tabId, title: meta.tooltip });
  } catch {
    // Tab may have closed before badge update completed.
  }
}

async function fetchJsonWithTimeout(url, options = {}, timeoutMs = 4500) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetch(url, {
      ...options,
      signal: controller.signal,
    });
    const text = await response.text();
    let parsed = null;
    try {
      parsed = text ? JSON.parse(text) : null;
    } catch {
      parsed = null;
    }
    if (!response.ok) {
      const detail =
        (parsed && (parsed.message || parsed.detail)) ||
        `HTTP ${response.status} from ScamShield backend.`;
      const error = new Error(detail);
      error.status = response.status;
      throw error;
    }
    return parsed;
  } finally {
    clearTimeout(timer);
  }
}

chrome.runtime.onInstalled.addListener(async () => {
  const stored = await chrome.storage.local.get(STORAGE_KEYS.API_BASE_URL);
  if (!stored[STORAGE_KEYS.API_BASE_URL]) {
    await chrome.storage.local.set({ [STORAGE_KEYS.API_BASE_URL]: DEFAULT_API_BASE_URL });
  }
});

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (!message || typeof message.type !== "string") {
    return false;
  }

  (async () => {
    const apiBaseUrl = await getApiBaseUrl();

    if (message.type === "CHECK_HEALTH") {
      const data = await fetchJsonWithTimeout(`${apiBaseUrl}/health`, { method: "GET" }, 2500);
      return { ok: true, data, apiBaseUrl };
    }

    if (message.type === "SCAN_BATCH") {
      const payload = {
        urls: Array.isArray(message.urls) ? message.urls : [],
        page_url: typeof message.pageUrl === "string" ? message.pageUrl : undefined,
      };
      const data = await fetchJsonWithTimeout(
        `${apiBaseUrl}/scan/url/batch`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        },
        5000
      );
      if (typeof message.tabId === "number") {
        const storageArea = chrome.storage.session || chrome.storage.local;
        await storageArea.set({ [`${STORAGE_KEYS.LAST_BATCH_PREFIX}${message.tabId}`]: data });
        await setBadgeForTab(message.tabId, data);
      }
      return { ok: true, data };
    }

    if (message.type === "GET_CACHED_BATCH") {
      if (typeof message.tabId !== "number") {
        return { ok: true, data: null };
      }
      const storageArea = chrome.storage.session || chrome.storage.local;
      const key = `${STORAGE_KEYS.LAST_BATCH_PREFIX}${message.tabId}`;
      const saved = await storageArea.get(key);
      return { ok: true, data: saved[key] || null };
    }

    return { ok: false, error: `Unknown message type: ${message.type}` };
  })()
    .then(sendResponse)
    .catch((err) => {
      sendResponse({
        ok: false,
        error: err && err.name === "AbortError"
          ? "Backend request timed out. Ensure ScamShield FastAPI server is running."
          : (err && err.message) || "Unexpected extension background error.",
      });
    });

  return true;
});
