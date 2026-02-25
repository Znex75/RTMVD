const API_URL = "http://localhost:3000/api/telemetry/browser-visit";
const SEND_INTERVAL_MS = 8000;
const recentSends = new Map();

function detectBrowser() {
  const ua = navigator.userAgent.toLowerCase();
  if (ua.includes("brave")) return "brave";
  return "chrome";
}

function shouldSend(key) {
  const now = Date.now();
  const last = recentSends.get(key) || 0;
  if (now - last < SEND_INTERVAL_MS) return false;
  recentSends.set(key, now);
  return true;
}

async function sendVisit(url, title) {
  if (!url || (!url.startsWith("http://") && !url.startsWith("https://"))) return;
  const key = `${url}|${title || ""}`;
  if (!shouldSend(key)) return;

  try {
    await fetch(API_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        browser: detectBrowser(),
        url,
        title: title || ""
      })
    });
  } catch (_error) {
    // Backend can be offline; ignore and retry on next event.
  }
}

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.url) {
    sendVisit(changeInfo.url, tab?.title || "");
  }
});

chrome.tabs.onActivated.addListener(async ({ tabId }) => {
  try {
    const tab = await chrome.tabs.get(tabId);
    sendVisit(tab?.url || "", tab?.title || "");
  } catch (_error) {
    // Ignore lookup failures.
  }
});
