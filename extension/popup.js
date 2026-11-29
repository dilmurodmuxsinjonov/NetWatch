const I18N = {
  uz: {
    tagline: "Kuzatuvchi ML Himoya",
    riskLabel: "Xavf ehtimoli",
    manualTitle: "Havolani qo'lda tekshirish",
    scanBtn: "Tekshirish",
    historyTitle: "Oxirgi tekshiruvlar",
    safe: "XAVFSIZ",
    suspicious: "SHUBHALI",
    phishing: "FISHING XAVFI",
    noPage: "Ichki brauzer sahifasi",
    emptyHistory: "Hali tekshiruvlar yo'q",
    previewBtn: "Ogohlantirish oynasini sinab ko'rish",
    mlOnline: "ML API Faol",
    offlineMode: "Offline Evristika"
  },
  en: {
    tagline: "Watching ML Protection",
    riskLabel: "Phishing Risk",
    manualTitle: "Manual URL Scanner",
    scanBtn: "Scan",
    historyTitle: "Recent Scans",
    safe: "SAFE",
    suspicious: "SUSPICIOUS",
    phishing: "PHISHING RISK",
    noPage: "Internal browser page",
    emptyHistory: "No scans yet",
    previewBtn: "Preview Warning Overlay on Tab",
    mlOnline: "ML API Online",
    offlineMode: "Offline Heuristic"
  }
};

let currentLang = "uz";
let latestState = null;

function applyLanguage(lang) {
  currentLang = lang === "en" ? "en" : "uz";
  const t = I18N[currentLang];

  document.getElementById("t-tagline").textContent = t.tagline;
  document.getElementById("t-risk-label").textContent = t.riskLabel;
  document.getElementById("t-manual-title").textContent = t.manualTitle;
  document.getElementById("t-scan-btn").textContent = t.scanBtn;
  document.getElementById("t-history-title").textContent = t.historyTitle;

  document.getElementById("lang-uz").classList.toggle("active", currentLang === "uz");
  document.getElementById("lang-en").classList.toggle("active", currentLang === "en");

  if (latestState) renderState(latestState);
}

function getBarColor(level) {
  if (level === "phishing") return "#EF4444";
  if (level === "suspicious") return "#F59E0B";
  return "#10B981";
}

function renderState(state) {
  latestState = state;
  const t = I18N[currentLang];
  const { current, settings } = state;

  document.getElementById("toggle-enabled").checked = settings.enabled !== false;

  const badge = document.getElementById("status-badge");
  const urlEl = document.getElementById("current-url");
  const pctEl = document.getElementById("risk-percent");
  const fillEl = document.getElementById("meter-fill");
  const signalsEl = document.getElementById("signals-list");
  const sourceEl = document.getElementById("api-source");

  signalsEl.innerHTML = "";

  if (!current) {
    badge.className = "status-badge safe";
    badge.textContent = t.safe;
    urlEl.textContent = t.noPage;
    pctEl.textContent = "0%";
    fillEl.style.width = "0%";
    sourceEl.textContent = "NetWatch";
  } else {
    const level = current.risk_level || "safe";
    const pct = Math.round((current.risk_score || 0) * 100);
    badge.className = `status-badge ${level}`;
    badge.textContent = t[level] || level.toUpperCase();
    urlEl.textContent = current.url;
    pctEl.textContent = `${pct}%`;
    fillEl.style.width = `${pct}%`;
    fillEl.style.background = getBarColor(level);
    sourceEl.textContent = current.source === "ml_api" ? t.mlOnline : t.offlineMode;

    (current.reasons || []).slice(0, 4).forEach((r) => {
      const li = document.createElement("li");
      li.textContent = currentLang === "en" ? r.en : r.uz;
      signalsEl.appendChild(li);
    });
  }

  const historyEl = document.getElementById("history-list");
  historyEl.innerHTML = "";
  const items = settings.history || [];
  if (!items.length) {
    const li = document.createElement("li");
    li.className = "history-item";
    li.textContent = t.emptyHistory;
    historyEl.appendChild(li);
  } else {
    items.slice(0, 6).forEach((item) => {
      const li = document.createElement("li");
      li.className = "history-item";
      const pct = Math.round((item.risk_score || 0) * 100);

      const hostSpan = document.createElement("span");
      hostSpan.className = "history-host";
      hostSpan.title = item.url;
      hostSpan.textContent = item.host;

      const pctSpan = document.createElement("span");
      pctSpan.className = `history-pct ${item.risk_level}`;
      pctSpan.textContent = `${pct}%`;

      li.appendChild(hostSpan);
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

document.getElementById("lang-uz").addEventListener("click", () => {
  chrome.runtime.sendMessage({ type: "SET_SETTINGS", lang: "uz" }, () => applyLanguage("uz"));
});

document.getElementById("lang-en").addEventListener("click", () => {
  chrome.runtime.sendMessage({ type: "SET_SETTINGS", lang: "en" }, () => applyLanguage("en"));
});

document.getElementById("toggle-enabled").addEventListener("change", (e) => {
  chrome.runtime.sendMessage({ type: "SET_SETTINGS", enabled: e.target.checked }, loadStatus);
});

document.getElementById("manual-form").addEventListener("submit", (e) => {
  e.preventDefault();
  const input = document.getElementById("manual-url");
  const url = input.value.trim();
  if (!url) return;

  const box = document.getElementById("manual-result");
  box.classList.remove("hidden");
  box.textContent = "...";

  chrome.runtime.sendMessage({ type: "SCAN_URL", url }, (resp) => {
    if (!resp || !resp.result) return;
    const r = resp.result;
    const t = I18N[currentLang];
    const pct = Math.round(r.risk_score * 100);

    box.innerHTML = "";
    const topRow = document.createElement("div");
    topRow.style.cssText = "display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;";
    const badgeEl = document.createElement("span");
    badgeEl.className = `status-badge ${r.risk_level}`;
    badgeEl.textContent = t[r.risk_level];
    const scoreEl = document.createElement("strong");
    scoreEl.textContent = `${pct}%`;
    topRow.appendChild(badgeEl);
    topRow.appendChild(scoreEl);
    box.appendChild(topRow);

    const reasonsWrap = document.createElement("div");
    reasonsWrap.style.cssText = "color:#CBD5E1;font-size:11.5px;display:flex;flex-direction:column;gap:4px;";
    (r.reasons || []).slice(0, 3).forEach((item) => {
      const line = document.createElement("div");
      line.textContent = `• ${currentLang === "en" ? item.en : item.uz}`;
      reasonsWrap.appendChild(line);
    });
    box.appendChild(reasonsWrap);

    if (r.risk_level !== "safe") {
      const btn = document.createElement("button");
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
