/**
 * NetWatch Content Script — Shadow DOM Bilingual (UZ/EN) Phishing Warning Overlay
 */

(() => {
  const HOST_ID = "netwatch-protection-root";

  const I18N = {
    uz: {
      phishingTitle: "Xavfli Fishing Sayti Aniqlandi",
      phishingSub:
        "NetWatch sun'iy intellekt tizimi ushbu havolada parol, bank kartasi yoki shaxsiy ma'lumotlarni o'g'irlash xavfini aniqladi.",
      suspiciousTitle: "Shubhali havola aniqlandi",
      suspiciousSub: "Ushbu sahifada shaxsiy ma'lumot kiritishda ehtiyot bo'ling.",
      riskLabel: "Xavf darajasi",
      reasonsTitle: "Aniqlangan xavf belgilari",
      backBtn: "Xavfsiz joyga qaytish",
      proceedBtn: "Xavfni bilib davom etish",
      dismissBtn: "Yopish",
      poweredBy: "NetWatch ML Himoya"
    },
    en: {
      phishingTitle: "Dangerous Phishing Site Detected",
      phishingSub:
        "NetWatch Machine Learning detected high phishing risk on this URL. It may attempt to steal your passwords, card details, or personal data.",
      suspiciousTitle: "Suspicious website detected",
      suspiciousSub: "Be cautious before entering passwords or sensitive data on this page.",
      riskLabel: "Risk Score",
      reasonsTitle: "Detected risk signals",
      backBtn: "Go Back Safely",
      proceedBtn: "Proceed Anyway (Unsafe)",
      dismissBtn: "Dismiss",
      poweredBy: "NetWatch ML Protection"
    }
  };

  function removeExistingOverlay() {
    const existing = document.getElementById(HOST_ID);
    if (existing) existing.remove();
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function renderOverlay(result, initialLang = "uz") {
    removeExistingOverlay();

    let lang = initialLang === "en" ? "en" : "uz";
    const isPhishing = result.risk_level === "phishing";
    const pct = Math.round((result.risk_score || 0) * 100);

    const host = document.createElement("div");
    host.id = HOST_ID;
    host.style.cssText = "all: initial; position: fixed; inset: 0; z-index: 2147483647; pointer-events: none;";
    const shadow = host.attachShadow({ mode: "open" });

    function draw() {
      const t = I18N[lang];
      const reasonsHtml = (result.reasons || [])
        .map((r) => {
          const text = lang === "en" ? r.en : r.uz;
          const badgeColor = r.severity === "high" ? "#EF4444" : "#F59E0B";
          return `<li><span class="dot" style="background:${badgeColor}"></span><span>${escapeHtml(text)}</span></li>`;
        })
        .join("");

      if (isPhishing) {
        shadow.innerHTML = `
          <style>
            * { box-sizing: border-box; font-family: "Plus Jakarta Sans", "Segoe UI", system-ui, -apple-system, sans-serif; }
            .backdrop {
              pointer-events: auto;
              position: fixed; inset: 0;
              background:
                radial-gradient(circle at 50% 20%, rgba(239, 68, 68, 0.16), transparent 55%),
                rgba(6, 9, 16, 0.94);
              backdrop-filter: blur(14px);
              display: flex; align-items: center; justify-content: center;
              padding: 20px;
              animation: fadeIn 0.22s ease-out;
            }
            @keyframes fadeIn { from { opacity: 0; } to { opacity: 1; } }
            .card {
              width: 100%; max-width: 560px;
              background: #0F1623;
              border: 1px solid rgba(239, 68, 68, 0.38);
              border-radius: 18px;
              padding: 26px;
              color: #F8FAFC;
              box-shadow:
                inset 0 1px 0 rgba(255, 255, 255, 0.06),
                0 28px 70px rgba(0, 0, 0, 0.72);
            }
            .topbar {
              display: flex; align-items: center; justify-content: space-between;
              padding-bottom: 16px;
              margin-bottom: 18px;
              border-bottom: 1px solid rgba(255, 255, 255, 0.08);
            }
            .brand {
              display: flex; align-items: center; gap: 8px;
              font-size: 12px; font-weight: 700; letter-spacing: 0.05em;
              color: #94A3B8; text-transform: uppercase;
            }
            .brand-dot { width: 8px; height: 8px; border-radius: 50%; background: #EF4444; }
            .lang-switch {
              display: flex; gap: 2px; background: #090D16; padding: 3px;
              border-radius: 8px; border: 1px solid rgba(255, 255, 255, 0.08);
            }
            .lang-btn {
              border: none; background: transparent; color: #64748B;
              font-size: 11px; font-weight: 700; padding: 4px 9px; border-radius: 6px; cursor: pointer;
            }
            .lang-btn.active { background: #1E293B; color: #F8FAFC; }
            .hero { display: flex; gap: 16px; align-items: flex-start; margin-bottom: 18px; }
            .icon-box {
              flex-shrink: 0; width: 48px; height: 48px; border-radius: 12px;
              background: rgba(239, 68, 68, 0.14); border: 1px solid rgba(239, 68, 68, 0.35);
              display: flex; align-items: center; justify-content: center;
              color: #F87171;
            }
            h1 { margin: 0 0 6px; font-size: 20px; font-weight: 800; letter-spacing: -0.02em; line-height: 1.25; color: #FEF2F2; }
            p.sub { margin: 0; font-size: 13.5px; line-height: 1.5; color: #94A3B8; }
            .url-box {
              background: #060910; border: 1px solid rgba(255, 255, 255, 0.08); border-radius: 10px;
              padding: 10px 12px; font-family: "JetBrains Mono", Consolas, monospace; font-size: 12px;
              color: #FCA5A5; word-break: break-all; margin-bottom: 16px;
            }
            .risk-row {
              display: flex; justify-content: space-between; align-items: center;
              font-size: 12.5px; margin-bottom: 7px; color: #94A3B8;
            }
            .risk-val { font-family: "JetBrains Mono", Consolas, monospace; font-weight: 800; color: #F87171; font-size: 15px; }
            .bar-bg { height: 7px; background: #1E293B; border-radius: 99px; overflow: hidden; margin-bottom: 18px; }
            .bar-fill { height: 100%; width: ${pct}%; background: #EF4444; border-radius: 99px; }
            .reasons-title { font-size: 11px; font-weight: 700; color: #64748B; text-transform: uppercase; letter-spacing: 0.05em; margin-bottom: 8px; }
            ul.reasons { list-style: none; padding: 0; margin: 0 0 22px; display: flex; flex-direction: column; gap: 8px; }
            ul.reasons li { display: flex; align-items: flex-start; gap: 10px; font-size: 13px; color: #E2E8F0; line-height: 1.4; }
            .dot { width: 7px; height: 7px; border-radius: 50%; margin-top: 6px; flex-shrink: 0; }
            .actions { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; justify-content: space-between; }
            .btn-primary {
              flex: 1; min-width: 190px; padding: 12px 18px; border-radius: 10px; border: none;
              background: #10B981; color: #032219; font-weight: 700; font-size: 13.5px; cursor: pointer;
              transition: background-color 0.15s ease, transform 0.1s ease;
            }
            .btn-primary:hover { background: #34D399; }
            .btn-primary:active { transform: scale(0.98); }
            .btn-secondary {
              padding: 12px 14px; border-radius: 10px; border: 1px solid rgba(255, 255, 255, 0.12);
              background: transparent; color: #94A3B8; font-weight: 600; font-size: 12.5px; cursor: pointer;
              transition: color 0.15s ease, border-color 0.15s ease;
            }
            .btn-secondary:hover { color: #F8FAFC; border-color: rgba(255, 255, 255, 0.25); }
          </style>
          <div class="backdrop">
            <div class="card" role="alertdialog" aria-modal="true">
              <div class="topbar">
                <div class="brand"><span class="brand-dot"></span> ${t.poweredBy}</div>
                <div class="lang-switch">
                  <button class="lang-btn ${lang === "uz" ? "active" : ""}" data-lang="uz">UZ</button>
                  <button class="lang-btn ${lang === "en" ? "active" : ""}" data-lang="en">EN</button>
                </div>
              </div>
              <div class="hero">
                <div class="icon-box" aria-hidden="true">
                  <svg width="24" height="24" viewBox="0 0 24 24" fill="none">
                    <path d="M12 3L4 6.5V11.5C4 16.5 7.4 20.9 12 22C16.6 20.9 20 16.5 20 11.5V6.5L12 3Z" stroke="currentColor" stroke-width="1.9" stroke-linejoin="round"/>
                    <path d="M12 8.5V13" stroke="currentColor" stroke-width="2" stroke-linecap="round"/>
                    <circle cx="12" cy="16" r="1" fill="currentColor"/>
                  </svg>
                </div>
                <div>
                  <h1>${t.phishingTitle}</h1>
                  <p class="sub">${t.phishingSub}</p>
                </div>
              </div>
              <div class="url-box">${escapeHtml(result.url)}</div>
              <div class="risk-row">
                <span>${t.riskLabel} (${escapeHtml(result.model_name || "XGBoost")})</span>
                <span class="risk-val">${pct}%</span>
              </div>
              <div class="bar-bg"><div class="bar-fill"></div></div>
              ${reasonsHtml ? `<div class="reasons-title">${t.reasonsTitle}</div><ul class="reasons">${reasonsHtml}</ul>` : ""}
              <div class="actions">
                <button class="btn-primary" id="nw-back">${t.backBtn}</button>
                <button class="btn-secondary" id="nw-proceed">${t.proceedBtn}</button>
              </div>
            </div>
          </div>
        `;
      } else {
        shadow.innerHTML = `
          <style>
            * { box-sizing: border-box; font-family: "Plus Jakarta Sans", "Segoe UI", system-ui, -apple-system, sans-serif; }
            .banner {
              pointer-events: auto;
              position: fixed; top: 16px; right: 16px; max-width: 400px;
              background: #0F1623; color: #F8FAFC;
              border: 1px solid rgba(245, 158, 11, 0.45); border-radius: 14px;
              padding: 16px;
              box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.06), 0 18px 42px rgba(0, 0, 0, 0.55);
            }
            .row { display: flex; justify-content: space-between; align-items: center; gap: 10px; margin-bottom: 8px; }
            .title { display: flex; align-items: center; gap: 8px; font-weight: 700; font-size: 13.5px; color: #FBBF24; }
            .badge { font-family: "JetBrains Mono", Consolas, monospace; background: rgba(245, 158, 11, 0.16); color: #FCD34D; font-size: 11.5px; font-weight: 700; padding: 2px 8px; border-radius: 6px; }
            .sub { font-size: 12.5px; color: #94A3B8; margin: 0 0 12px; line-height: 1.45; }
            .actions { display: flex; gap: 8px; justify-content: flex-end; }
            button { border: none; border-radius: 8px; padding: 7px 12px; font-size: 12px; font-weight: 700; cursor: pointer; }
            .btn-back { background: #F59E0B; color: #1E1B08; }
            .btn-close { background: #1E293B; color: #CBD5E1; }
          </style>
          <div class="banner" role="alert">
            <div class="row">
              <span class="title">
                <svg width="16" height="16" viewBox="0 0 24 24" fill="none" aria-hidden="true">
                  <path d="M12 3L4 6.5V11.5C4 16.5 7.4 20.9 12 22C16.6 20.9 20 16.5 20 11.5V6.5L12 3Z" stroke="currentColor" stroke-width="2" stroke-linejoin="round"/>
                </svg>
                NetWatch: ${t.suspiciousTitle}
              </span>
              <span class="badge">${pct}%</span>
            </div>
            <p class="sub">${t.suspiciousSub}</p>
            <div class="actions">
              <button class="btn-back" id="nw-back">${t.backBtn}</button>
              <button class="btn-close" id="nw-proceed">${t.dismissBtn}</button>
            </div>
          </div>
        `;
      }

      shadow.querySelectorAll(".lang-btn").forEach((btn) => {
        btn.addEventListener("click", () => {
          lang = btn.getAttribute("data-lang");
          chrome.runtime.sendMessage({ type: "SET_SETTINGS", lang });
          draw();
        });
      });

      const backBtn = shadow.getElementById("nw-back");
      if (backBtn) {
        backBtn.addEventListener("click", () => {
          if (window.history.length > 1) {
            window.history.back();
          } else {
            chrome.runtime.sendMessage({ type: "GO_BACK_SAFE" });
          }
        });
      }

      const proceedBtn = shadow.getElementById("nw-proceed");
      if (proceedBtn) {
        proceedBtn.addEventListener("click", () => {
          chrome.runtime.sendMessage({ type: "BYPASS_HOST", url: result.url });
          removeExistingOverlay();
        });
      }
    }

    draw();
    document.documentElement.appendChild(host);
  }

  chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
    if (message.type === "NETWATCH_SHOW_WARNING" && message.payload) {
      renderOverlay(message.payload, message.lang || "uz");
      sendResponse({ shown: true });
    }
  });

  chrome.runtime.sendMessage({ type: "CHECK_MY_TAB" }, (response) => {
    if (chrome.runtime.lastError) return;
    if (response && response.show && response.payload) {
      renderOverlay(response.payload, response.lang || "uz");
    }
  });
})();
