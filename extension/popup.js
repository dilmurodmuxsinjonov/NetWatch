const I18N = {
  uz: {
    tagline: "Kuzatuvchi ML Himoya",
    tabMonitor: "Nazorat",
    tabHistory: "Tarix",
    riskShort: "Xavf",
    modelLabel: "Model:",
    manualTitle: "Havolani qo'lda tekshirish",
    scanBtn: "Tekshirish",
    historyTitle: "Oxirgi tekshiruvlar",
    clearBtn: "Tozalash",
    safe: "XAVFSIZ",
    suspicious: "SHUBHALI",
    phishing: "FISHING XAVFI",
    noPage: "Ichki brauzer sahifasi",
    emptyHistory: "Hali tekshiruvlar tarixi bo'sh. Saytlarga kirganingizda natijalar shu yerda saqlanadi.",
    previewBtn: "Ogohlantirish oynasini sinab ko'rish",
    mlOnline: "ML API",
    offlineMode: "Offline Evristika",
    footerActive: "Real-vaqt himoya faol",
    footerPaused: "Himoya vaqtincha o'chirilgan",
    invalidUrl: "Iltimos, to'g'ri URL manzilini kiriting (masalan: https://example.com)"
  },
  en: {
    tagline: "Watching ML Protection",
    tabMonitor: "Monitor",
    tabHistory: "History",
    riskShort: "Risk",
    modelLabel: "Model:",
    manualTitle: "Manual URL Scanner",
    scanBtn: "Scan",
    historyTitle: "Recent Scans",
    clearBtn: "Clear",
    safe: "SAFE",
    suspicious: "SUSPICIOUS",
    phishing: "PHISHING RISK",
    noPage: "Internal browser page",
    emptyHistory: "No scan history yet. Visited websites will appear here automatically.",
    previewBtn: "Preview Warning Overlay on Tab",
    mlOnline: "ML API",
    offlineMode: "Offline Heuristic",
    footerActive: "Real-time protection active",
    footerPaused: "Protection paused",
    invalidUrl: "Please enter a valid URL (e.g. https://example.com)"
  }
};

const GAUGE_CIRCUMFERENCE = 2 * Math.PI * 40;
let currentLang = "uz";
let latestState = null;

function getLevelColor(level) {
  if (level === "phishing") return "#EF4444";
  if (level === "suspicious") return "#F59E0B";
  return "#10B981";
}

function extractHost(url) {
  try {
    return new URL(url).hostname;
  } catch {
    return url;
  }
}

function applyLanguage(lang) {
  currentLang = lang === "en" ? "en" : "uz";
  const t = I18N[currentLang];

  document.getElementById("t-tagline").textContent = t.tagline;
  document.getElementById("t-tab-monitor").textContent = t.tabMonitor;
  document.getElementById("t-tab-history").textContent = t.tabHistory;
  document.getElementById("t-risk-short").textContent = t.riskShort;
  document.getElementById("t-model-label").textContent = t.modelLabel;
  document.getElementById("t-manual-title").textContent = t.manualTitle;
  document.getElementById("t-scan-btn").textContent = t.scanBtn;
  document.getElementById("t-history-title").textContent = t.historyTitle;
  document.getElementById("clear-history").textContent = t.clearBtn;

  document.getElementById("lang-uz").classList.toggle("active", currentLang === "uz");
  document.getElementById("lang-en").classList.toggle("active", currentLang === "en");

  if (latestState) renderState(latestState);
}

function updateGauge(pct, level) {
  const arc = document.getElementById("gauge-arc");
  const clamped = Math.max(0, Math.min(100, pct));
  const offset = GAUGE_CIRCUMFERENCE * (1 - clamped / 100);
  const color = getLevelColor(level);

  arc.style.strokeDasharray = String(GAUGE_CIRCUMFERENCE);
  arc.style.strokeDashoffset = String(offset);
  arc.style.stroke = color;
  document.documentElement.style.setProperty("--active-accent", color);
}

function renderState(state) {
  latestState = state;
  const t = I18N[currentLang];
  const { current, settings } = state;
  const enabled = settings.enabled !== false;

  document.getElementById("toggle-enabled").checked = enabled;
  document.getElementById("footer-dot").classList.toggle("off", !enabled);
  document.getElementById("t-footer-status").textContent = enabled ? t.footerActive : t.footerPaused;

  const card = document.getElementById("status-card");
  const badge = document.getElementById("status-badge");
  const hostEl = document.getElementById("current-host");
  const urlEl = document.getElementById("current-url");
  const pctEl = document.getElementById("risk-percent");
  const signalsEl = document.getElementById("signals-list");
  const sourceEl = document.getElementById("api-source");
  const modelEl = document.getElementById("model-name");
  const latencyEl = document.getElementById("latency-val");

  signalsEl.innerHTML = "";

  if (!current) {
    card.dataset.level = "safe";
    badge.className = "status-badge safe";
    badge.textContent = t.safe;
    hostEl.textContent = t.noPage;
    urlEl.textContent = "chrome://";
    pctEl.textContent = "0%";
    sourceEl.textContent = "NetWatch";
    modelEl.textContent = "XGBoost";
    latencyEl.textContent = "—";
    updateGauge(0, "safe");
  } else {
    const level = current.risk_level || "safe";
    const pct = Math.round((current.risk_score || 0) * 100);
    card.dataset.level = level;
    badge.className = `status-badge ${level}`;
    badge.textContent = t[level] || level.toUpperCase();
    hostEl.textContent = extractHost(current.url);
    urlEl.textContent = current.url;
    urlEl.title = current.url;
    pctEl.textContent = `${pct}%`;
    sourceEl.textContent = current.source === "ml_api" ? t.mlOnline : t.offlineMode;
    modelEl.textContent = current.model_name || "XGBoost";
    latencyEl.textContent = `${current.latency_ms ?? 0} ms`;
    updateGauge(pct, level);

    (current.reasons || []).slice(0, 4).forEach((r) => {
      const li = document.createElement("li");
      const dot = document.createElement("span");
      dot.className = "signal-dot";
      dot.style.background = r.severity === "high" ? "#EF4444" : "#F59E0B";

      const txt = document.createElement("span");
      txt.textContent = currentLang === "en" ? r.en : r.uz;

      li.appendChild(dot);
      li.appendChild(txt);
      signalsEl.appendChild(li);
    });
  }

  const items = settings.history || [];
  document.getElementById("history-count").textContent = String(items.length);
  const historyEl = document.getElementById("history-list");
  historyEl.innerHTML = "";

  if (!items.length) {
    const empty = document.createElement("li");
    empty.className = "history-empty";
    empty.textContent = t.emptyHistory;
    historyEl.appendChild(empty);
  } else {
    items.slice(0, 10).forEach((item) => {
      const li = document.createElement("li");
      li.className = "history-item";
      const pct = Math.round((item.risk_score || 0) * 100);

      const left = document.createElement("div");
      left.className = "history-left";

      const dot = document.createElement("span");
      dot.className = `history-dot ${item.risk_level}`;

      const hostSpan = document.createElement("span");
      hostSpan.className = "history-host";
      hostSpan.title = item.url;
      hostSpan.textContent = item.host;

      left.appendChild(dot);
      left.appendChild(hostSpan);

      const pctSpan = document.createElement("span");
      pctSpan.className = `history-pct ${item.risk_level}`;
      pctSpan.textContent = `${pct}%`;

      li.appendChild(left);
      li.appendChild(pctSpan);
      historyEl.appendChild(li);
    });
  }
}

function loadStatus() {
  chrome.runtime.sendMessage({ type: "GET_CURRENT_STATUS" }, (response) => {
    if (!response) return;
    currentLang = response.settings?.lang || "uz";
    latestState = response;
    applyLanguage(currentLang);
  });
}

document.querySelectorAll(".tab-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    const target = btn.dataset.tab;
    document.querySelectorAll(".tab-btn").forEach((b) => {
      const active = b.dataset.tab === target;
      b.classList.toggle("active", active);
      b.setAttribute("aria-selected", String(active));
    });
    document.getElementById("panel-monitor").classList.toggle("active", target === "monitor");
    document.getElementById("panel-history").classList.toggle("active", target === "history");
  });
});

document.getElementById("lang-uz").addEventListener("click", () => {
  chrome.runtime.sendMessage({ type: "SET_SETTINGS", lang: "uz" }, () => applyLanguage("uz"));
});

document.getElementById("lang-en").addEventListener("click", () => {
  chrome.runtime.sendMessage({ type: "SET_SETTINGS", lang: "en" }, () => applyLanguage("en"));
});

document.getElementById("toggle-enabled").addEventListener("change", (e) => {
  chrome.runtime.sendMessage({ type: "SET_SETTINGS", enabled: e.target.checked }, loadStatus);
});

document.getElementById("clear-history").addEventListener("click", () => {
  chrome.storage.local.set({ history: [] }, loadStatus);
});

document.getElementById("manual-form").addEventListener("submit", (e) => {
  e.preventDefault();
  const input = document.getElementById("manual-url");
  const errorEl = document.getElementById("manual-error");
  const box = document.getElementById("manual-result");
  const url = input.value.trim();
  const t = I18N[currentLang];

  if (!url || url.length < 4 || !url.includes(".")) {
    errorEl.textContent = t.invalidUrl;
    errorEl.classList.remove("hidden");
    return;
  }

  errorEl.classList.add("hidden");
  box.classList.remove("hidden");
  box.innerHTML = "";

  const skel1 = document.createElement("div");
  skel1.className = "skeleton-line";
  skel1.style.width = "60%";
  const skel2 = document.createElement("div");
  skel2.className = "skeleton-line";
  skel2.style.width = "90%";
  box.appendChild(skel1);
  box.appendChild(skel2);

  chrome.runtime.sendMessage({ type: "SCAN_URL", url }, (resp) => {
    if (!resp || !resp.result) return;
    const r = resp.result;
    const pct = Math.round(r.risk_score * 100);

    box.innerHTML = "";
    const topRow = document.createElement("div");
    topRow.style.cssText = "display:flex;justify-content:space-between;align-items:center;";

    const badgeEl = document.createElement("span");
    badgeEl.className = `status-badge ${r.risk_level}`;
    badgeEl.textContent = t[r.risk_level];

    const scoreEl = document.createElement("strong");
    scoreEl.style.cssText = `font-family:var(--font-mono);font-size:13px;color:${getLevelColor(r.risk_level)};`;
    scoreEl.textContent = `${pct}%`;

    topRow.appendChild(badgeEl);
    topRow.appendChild(scoreEl);
    box.appendChild(topRow);

    if (r.reasons && r.reasons.length) {
      const reasonsWrap = document.createElement("div");
      reasonsWrap.style.cssText = "color:#CBD5E1;font-size:11.5px;display:flex;flex-direction:column;gap:4px;";
      r.reasons.slice(0, 3).forEach((item) => {
        const line = document.createElement("div");
        line.textContent = `• ${currentLang === "en" ? item.en : item.uz}`;
        reasonsWrap.appendChild(line);
      });
      box.appendChild(reasonsWrap);
    }

    if (r.risk_level !== "safe") {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "preview-btn";
      btn.textContent = t.previewBtn;
      btn.addEventListener("click", () => {
        chrome.runtime.sendMessage({ type: "PREVIEW_WARNING", payload: r });
      });
      box.appendChild(btn);
    }

    loadStatus();
  });
});

loadStatus();
