/**
 * NetWatch Background Service Worker (Manifest V3)
 * Monitors visited URLs, queries local FastAPI ML server (with offline heuristic fallback),
 * updates toolbar badge, and triggers content.js Shadow DOM warning overlays.
 */

const API_BASE = "http://127.0.0.1:8000";
const PREDICT_URL = `${API_BASE}/api/v1/predict`;
const CACHE_TTL_MS = 5 * 60 * 1000;

const scanCache = new Map();
const tabResults = new Map();
const bypassedHosts = new Set();

const SUSPICIOUS_TLDS = new Set([
  "xyz", "top", "tk", "ml", "ga", "cf", "gq", "pw", "cc", "buzz",
  "click", "loan", "work", "zip", "mov", "icu", "rest", "cfd", "sbs",
  "site", "online", "live", "shop", "club", "info", "biz"
]);

const SUSPICIOUS_KEYWORDS = [
  "login", "signin", "verify", "secure", "account", "update", "banking",
  "bank", "confirm", "password", "wallet", "billing", "suspend", "unlock",
  "paypal", "apple", "microsoft", "google", "payme", "uzcard", "humo", "bonus"
];

const TRUSTED_ROOTS = new Set([
  "google.com", "google.uz", "youtube.com", "github.com", "wikipedia.org",
  "stackoverflow.com", "microsoft.com", "apple.com", "amazon.com", "openai.com",
  "python.org", "mozilla.org", "cloudflare.com", "telegram.org", "t.me",
  "payme.uz", "click.uz", "uzum.uz", "kun.uz", "daryo.uz", "gazeta.uz", "gov.uz"
]);

function isInspectableUrl(url) {
  if (!url) return false;
  return url.startsWith("http://") || url.startsWith("https://");
}

function getHostname(url) {
  try {
    return new URL(url).hostname.toLowerCase();
  } catch {
    return "";
  }
}

function getRootDomain(hostname) {
  const parts = hostname.split(".").filter(Boolean);
  if (parts.length <= 2) return parts.join(".");
  if (["co", "com", "org", "net", "gov", "edu"].includes(parts[parts.length - 2]) && parts[parts.length - 1].length === 2) {
    return parts.slice(-3).join(".");
  }
  return parts.slice(-2).join(".");
}

/**
 * Lightweight offline heuristic fallback if local FastAPI ML server is offline.
 */
function offlineHeuristicPredict(url) {
  const start = performance.now();
  let parsed;
  try {
    parsed = new URL(url.startsWith("http") ? url : `http://${url}`);
  } catch {
    return {
      url,
      is_phishing: false,
      risk_score: 0.0,
      risk_level: "safe",
      reasons: [],
      model_name: "Offline Heuristic",
      source: "offline",
      latency_ms: 1.0
    };
  }

  const host = parsed.hostname.toLowerCase();
  const root = getRootDomain(host);
  if (host === "localhost" || host === "127.0.0.1" || TRUSTED_ROOTS.has(root)) {
    return {
      url,
      is_phishing: false,
      risk_score: 0.02,
      risk_level: "safe",
      reasons: [],
      model_name: "Offline Heuristic",
      source: "offline",
      latency_ms: Number((performance.now() - start).toFixed(2))
    };
  }

  let score = 0.08;
  const reasons = [];
  const lower = url.toLowerCase();

  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(host)) {
    score += 0.45;
    reasons.push({
      severity: "high",
      uz: "Domen nomi o'rniga to'g'ridan-to'g'ri IP manzil ishlatilgan",
      en: "Uses a raw IP address instead of a domain name"
    });
  }

  if (url.includes("@")) {
    score += 0.35;
    reasons.push({
      severity: "high",
      uz: "URL tarkibida '@' belgisi bor (haqiqiy manzilni yashirish usuli)",
      en: "Contains '@' symbol, often used to obscure the true destination"
    });
  }

  if (host.includes("xn--")) {
    score += 0.35;
    reasons.push({
      severity: "high",
      uz: "Punycode (xn--) aniqlangan — soxta o'xshash harflar ishlatilgan bo'lishi mumkin",
      en: "Contains Punycode (xn--), potential homograph spoofing attack"
    });
  }

  const tld = host.split(".").pop() || "";
  if (SUSPICIOUS_TLDS.has(tld)) {
    score += 0.22;
    reasons.push({
      severity: "medium",
      uz: `Fishing saytlarida ko'p uchraydigan shubhali domen zonasi (.${tld})`,
      en: `Uses a top-level domain (.${tld}) frequently abused in phishing`
    });
  }

  const matchedKeywords = SUSPICIOUS_KEYWORDS.filter((kw) => lower.includes(kw));
  if (matchedKeywords.length >= 2) {
    score += Math.min(0.35, matchedKeywords.length * 0.12);
    reasons.push({
      severity: "medium",
      uz: `Shubhali kalit so'zlar aniqlandi: ${matchedKeywords.slice(0, 4).join(", ")}`,
      en: `Suspicious phishing keywords detected: ${matchedKeywords.slice(0, 4).join(", ")}`
    });
  }

  if (parsed.protocol !== "https:") {
    score += 0.15;
    reasons.push({
      severity: "medium",
      uz: "Xavfsiz HTTPS shifrlash protokoli mavjud emas",
      en: "Does not use HTTPS encryption"
    });
  }

  if (url.length >= 85) {
    score += 0.12;
    reasons.push({
      severity: "medium",
      uz: `URL noodatiy darajada uzun (${url.length} belgi)`,
      en: `Unusually long URL (${url.length} characters)`
    });
  }

  const risk_score = Number(Math.min(0.99, score).toFixed(4));
  const risk_level = risk_score >= 0.7 ? "phishing" : risk_score >= 0.45 ? "suspicious" : "safe";

  return {
    url,
    is_phishing: risk_level === "phishing",
    risk_score,
    risk_level,
    reasons,
    model_name: "Offline Heuristic",
    source: "offline",
    latency_ms: Number((performance.now() - start).toFixed(2))
  };
}

async function getSettings() {
  const data = await chrome.storage.local.get({
    enabled: true,
    lang: "uz",
    history: []
  });
  return data;
}

async function recordHistory(result) {
  const { history } = await chrome.storage.local.get({ history: [] });
  const entry = {
    url: result.url,
    host: getHostname(result.url) || result.url,
    risk_score: result.risk_score,
    risk_level: result.risk_level,
    timestamp: Date.now()
  };
  const filtered = history.filter((item) => item.url !== result.url);
  filtered.unshift(entry);
  await chrome.storage.local.set({ history: filtered.slice(0, 10) });
}

async function analyzeUrl(url, forceFresh = false) {
  const cached = scanCache.get(url);
  if (!forceFresh && cached && Date.now() - cached.savedAt < CACHE_TTL_MS) {
    return cached.result;
  }

  let result;
  try {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 3000);
    const resp = await fetch(PREDICT_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
      signal: controller.signal
    });
    clearTimeout(timeoutId);

    if (!resp.ok) {
      throw new Error(`HTTP ${resp.status}`);
    }
    result = await resp.json();
    result.source = "ml_api";
  } catch {
    result = offlineHeuristicPredict(url);
  }

  scanCache.set(url, { result, savedAt: Date.now() });
  await recordHistory(result);
  return result;
}

function updateBadge(tabId, riskLevel, enabled) {
  if (!enabled) {
    chrome.action.setBadgeText({ tabId, text: "OFF" });
    chrome.action.setBadgeBackgroundColor({ tabId, color: "#64748B" });
    return;
  }

  if (riskLevel === "phishing") {
    chrome.action.setBadgeText({ tabId, text: "!" });
    chrome.action.setBadgeBackgroundColor({ tabId, color: "#EF4444" });
  } else if (riskLevel === "suspicious") {
    chrome.action.setBadgeText({ tabId, text: "?" });
    chrome.action.setBadgeBackgroundColor({ tabId, color: "#F59E0B" });
  } else {
    chrome.action.setBadgeText({ tabId, text: "OK" });
    chrome.action.setBadgeBackgroundColor({ tabId, color: "#10B981" });
  }
}

async function notifyTabIfRisky(tabId, result, lang) {
  if (result.risk_level === "safe") return;
  const host = getHostname(result.url);
  if (bypassedHosts.has(host)) return;

  try {
    await chrome.tabs.sendMessage(tabId, {
      type: "NETWATCH_SHOW_WARNING",
      payload: result,
      lang
    });
  } catch {
    // Content script may not be injected yet; content.js also pulls status on load
  }
}

async function inspectTab(tabId, url) {
  const settings = await getSettings();
  if (!isInspectableUrl(url)) {
    chrome.action.setBadgeText({ tabId, text: "" });
    return;
  }

  if (!settings.enabled) {
    updateBadge(tabId, "safe", false);
    return;
  }

  const result = await analyzeUrl(url);
  tabResults.set(tabId, result);
  updateBadge(tabId, result.risk_level, true);
  await notifyTabIfRisky(tabId, result, settings.lang);
}

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status === "complete" && tab.url) {
    inspectTab(tabId, tab.url);
  }
});

chrome.tabs.onRemoved.addListener((tabId) => {
  tabResults.delete(tabId);
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  (async () => {
    const settings = await getSettings();

    if (message.type === "CHECK_MY_TAB" && sender.tab && sender.tab.url) {
      if (!settings.enabled || !isInspectableUrl(sender.tab.url)) {
        sendResponse({ show: false });
        return;
      }
      const result = tabResults.get(sender.tab.id) || (await analyzeUrl(sender.tab.url));
      tabResults.set(sender.tab.id, result);
      updateBadge(sender.tab.id, result.risk_level, true);
      const host = getHostname(result.url);
      sendResponse({
        show: result.risk_level !== "safe" && !bypassedHosts.has(host),
        payload: result,
        lang: settings.lang
      });
      return;
    }

    if (message.type === "GET_CURRENT_STATUS") {
      const [activeTab] = await chrome.tabs.query({ active: true, currentWindow: true });
      let current = null;
      if (activeTab && isInspectableUrl(activeTab.url)) {
        current = tabResults.get(activeTab.id) || (await analyzeUrl(activeTab.url));
        tabResults.set(activeTab.id, current);
        updateBadge(activeTab.id, current.risk_level, settings.enabled);
      }
      sendResponse({
        current,
        settings,
        tabId: activeTab ? activeTab.id : null
      });
      return;
    }

    if (message.type === "SCAN_URL") {
      const result = await analyzeUrl(message.url, true);
      sendResponse({ result });
      return;
    }

    if (message.type === "BYPASS_HOST") {
      const host = getHostname(message.url);
      if (host) bypassedHosts.add(host);
      sendResponse({ ok: true });
      return;
    }

    if (message.type === "GO_BACK_SAFE" && sender.tab) {
      chrome.tabs.update(sender.tab.id, { url: "chrome://newtab" });
      sendResponse({ ok: true });
      return;
    }

    if (message.type === "SET_SETTINGS") {
      const next = {};
      if (typeof message.enabled === "boolean") next.enabled = message.enabled;
      if (message.lang === "uz" || message.lang === "en") next.lang = message.lang;
      await chrome.storage.local.set(next);

      const [activeTab] = await chrome.tabs.query({ active: true, currentWindow: true });
      if (activeTab && activeTab.url && isInspectableUrl(activeTab.url)) {
        const current = tabResults.get(activeTab.id);
        updateBadge(activeTab.id, current ? current.risk_level : "safe", next.enabled ?? settings.enabled);
      }
      sendResponse({ ok: true });
      return;
    }

    if (message.type === "PREVIEW_WARNING") {
      const [activeTab] = await chrome.tabs.query({ active: true, currentWindow: true });
      if (activeTab && activeTab.id) {
        try {
          await chrome.tabs.sendMessage(activeTab.id, {
            type: "NETWATCH_SHOW_WARNING",
            payload: message.payload,
            lang: settings.lang
          });
          sendResponse({ ok: true });
        } catch {
          sendResponse({ ok: false });
        }
      } else {
        sendResponse({ ok: false });
      }
    }
  })();
  return true;
});
