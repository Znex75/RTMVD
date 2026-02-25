const SESSION_KEY = "rtmvd_session";
const USERS_KEY = "rtmvd_users";
const DEFAULT_EMAIL = "znexjason@gmail.com";
const DEFAULT_PASSWORD = "Sameer12345";

const loginView = document.getElementById("loginView");
const dashboardView = document.getElementById("dashboardView");
const logoutBtn = document.getElementById("logoutBtn");
const loginForm = document.getElementById("loginForm");
const loginError = document.getElementById("loginError");
const authSuccess = document.getElementById("authSuccess");
const signInTabBtn = document.getElementById("signInTabBtn");
const signUpTabBtn = document.getElementById("signUpTabBtn");
const confirmPasswordWrap = document.getElementById("confirmPasswordWrap");
const authSubmitBtn = document.getElementById("authSubmitBtn");
const themeToggleBtn = document.getElementById("themeToggleBtn");
const eventStream = document.getElementById("eventStream");
const scanForm = document.getElementById("scanForm");
const scanResult = document.getElementById("scanResult");
const opsButtons = document.querySelectorAll(".ops-btn");
const fileLog = document.getElementById("fileLog");
const networkLog = document.getElementById("networkLog");
const tabButtons = document.querySelectorAll(".tab-btn");
const tabPanels = document.querySelectorAll(".tab-panel");

const fileScanForm = document.getElementById("fileScanForm");
const urlScanForm = document.getElementById("urlScanForm");
const ipScanForm = document.getElementById("ipScanForm");
const domainScanForm = document.getElementById("domainScanForm");
const filePicker = document.getElementById("filePicker");
const folderPicker = document.getElementById("folderPicker");
const fileScanResult = document.getElementById("fileScanResult");
const urlScanResult = document.getElementById("urlScanResult");
const ipScanResult = document.getElementById("ipScanResult");
const domainScanResult = document.getElementById("domainScanResult");
const latestFileResult = document.getElementById("latestFileResult");
const latestUrlResult = document.getElementById("latestUrlResult");
const latestIpResult = document.getElementById("latestIpResult");
const latestDomainResult = document.getElementById("latestDomainResult");
const recentResultsList = document.getElementById("recentResultsList");

const totalScansEl = document.getElementById("totalScans");
const threatsDetectedEl = document.getElementById("threatsDetected");
const highRiskAlertsEl = document.getElementById("highRiskAlerts");

const metrics = {
  totalScans: 0,
  threatsDetected: 0,
  highRiskAlerts: 0
};

let streamTimer = null;
const THEME_KEY = "rtmvd_theme";
const API_BASE = "http://localhost:3000/api/scan";
const TELEMETRY_API = "http://localhost:3000/api/telemetry/live";
let authMode = "signin";
let previousLiveKeys = new Set();
let telemetryErrorShown = false;

function getUsers() {
  const raw = localStorage.getItem(USERS_KEY);
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch (_error) {
    return [];
  }
}

function saveUsers(users) {
  localStorage.setItem(USERS_KEY, JSON.stringify(users));
}

function ensureDefaultUser() {
  const users = getUsers();
  const hasDefault = users.some((u) => u.email === DEFAULT_EMAIL);
  if (!hasDefault) {
    users.push({ email: DEFAULT_EMAIL, password: DEFAULT_PASSWORD });
    saveUsers(users);
  }
}

function setAuthMode(mode) {
  authMode = mode;
  const isSignUp = mode === "signup";
  signInTabBtn.classList.toggle("active", !isSignUp);
  signUpTabBtn.classList.toggle("active", isSignUp);
  confirmPasswordWrap.classList.toggle("hidden", !isSignUp);
  authSubmitBtn.textContent = isSignUp ? "Sign Up" : "Sign In";
  loginError.classList.add("hidden");
  authSuccess.classList.add("hidden");
}

function setAuthState(isLoggedIn) {
  loginView.classList.toggle("hidden", isLoggedIn);
  dashboardView.classList.toggle("hidden", !isLoggedIn);
  logoutBtn.classList.toggle("hidden", !isLoggedIn);
  if (isLoggedIn) {
    startStream();
  } else {
    stopStream();
  }
}

function setTheme(mode) {
  const darkMode = mode === "dark";
  document.body.classList.toggle("dark", darkMode);
  themeToggleBtn.textContent = darkMode ? "White Mode" : "Black Mode";
  localStorage.setItem(THEME_KEY, darkMode ? "dark" : "light");
}

function updateMetrics() {
  totalScansEl.textContent = String(metrics.totalScans);
  threatsDetectedEl.textContent = String(metrics.threatsDetected);
  highRiskAlertsEl.textContent = String(metrics.highRiskAlerts);
}

function escapeHtml(str) {
  return str
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function getRiskClass(risk) {
  if (risk >= 75) return "risk-high";
  if (risk >= 40) return "risk-medium";
  return "risk-safe";
}

function getRiskLabel(risk) {
  if (risk >= 75) return "High";
  if (risk >= 40) return "Medium";
  return "Low";
}

function detectFile(inputRaw) {
  const input = inputRaw.trim().toLowerCase();
  const suspiciousTerms = ["crack", "keygen", "dropper", "payload", "obfusc", "stealer"];
  const extMatch = input.match(/\.([a-z0-9]+)$/);
  const ext = extMatch ? extMatch[1] : "";
  let risk = 10;
  let reason = "No obvious malicious indicators.";

  if (!["apk", "pdf", "exe", "doc", "docx"].includes(ext)) {
    risk += 25;
    reason = "Unsupported or uncommon extension for this scanner.";
  }

  if (ext === "exe" || ext === "apk") risk += 20;
  if (ext === "doc" || ext === "docx") risk += 8;
  if (ext === "pdf") risk += 5;

  if (suspiciousTerms.some((term) => input.includes(term))) {
    risk += 45;
    reason = "Filename includes high-risk malware-related keywords.";
  }

  if (input.includes("invoice") && (ext === "exe" || ext === "apk")) {
    risk += 25;
    reason = "Possible masquerading behavior (invoice-like name with executable type).";
  }

  return { risk: Math.min(risk, 100), reason };
}

function detectUrl(inputRaw) {
  const input = inputRaw.trim().toLowerCase();
  let risk = 15;
  let reason = "No obvious malicious indicators.";

  if (!/^https?:\/\//.test(input)) {
    risk += 15;
    reason = "URL missing protocol, often used in suspicious copy/paste links.";
  }

  const suspicious = ["free-gift", "verify-account", "secure-update", "login-check", "token-airdrop"];
  if (suspicious.some((s) => input.includes(s))) {
    risk += 45;
    reason = "URL pattern resembles phishing or malware lure campaign.";
  }

  if (input.includes("@")) {
    risk += 30;
    reason = "Contains @ which can hide the real host in crafted URLs.";
  }

  if (input.split(".").length > 4) {
    risk += 20;
    reason = "Abnormally deep subdomain chain.";
  }

  return { risk: Math.min(risk, 100), reason };
}

function detectIp(inputRaw) {
  const input = inputRaw.trim();
  let risk = 10;
  let reason = "No obvious malicious indicators.";

  const parts = input.split(".");
  const valid = parts.length === 4 && parts.every((part) => /^\d+$/.test(part) && Number(part) >= 0 && Number(part) <= 255);

  if (!valid) {
    return { risk: 90, reason: "Invalid IPv4 format. Potentially malformed IOC entry." };
  }

  if (input.startsWith("185.") || input.startsWith("45.") || input.startsWith("103.")) {
    risk += 35;
    reason = "IP range appears in multiple known abuse-hosting reports (heuristic).";
  }

  if (input === "127.0.0.1" || input.startsWith("10.") || input.startsWith("192.168.")) {
    risk = Math.max(5, risk - 5);
    reason = "Private or loopback address; low external threat probability.";
  }

  return { risk: Math.min(risk, 100), reason };
}

function detectDomain(inputRaw) {
  const input = inputRaw.trim().toLowerCase();
  let risk = 12;
  let reason = "No obvious malicious indicators.";

  if (!/^[a-z0-9.-]+\.[a-z]{2,}$/.test(input)) {
    return { risk: 88, reason: "Invalid domain format." };
  }

  const badWords = ["secure-login", "wallet-verify", "support-reset", "gift-card", "freebonus"];
  if (badWords.some((w) => input.includes(w))) {
    risk += 45;
    reason = "Domain text resembles social engineering keywords.";
  }

  const tld = input.split(".").pop();
  if (["zip", "click", "top", "gq"].includes(tld)) {
    risk += 25;
    reason = "TLD is frequently abused in threat campaigns (heuristic).";
  }

  if (input.split(".").length > 3) {
    risk += 10;
  }

  return { risk: Math.min(risk, 100), reason };
}

function evaluate(type, value) {
  switch (type) {
    case "file":
      return detectFile(value);
    case "url":
      return detectUrl(value);
    case "ip":
      return detectIp(value);
    case "domain":
      return detectDomain(value);
    default:
      return { risk: 50, reason: "Unknown scan type." };
  }
}

async function scanWithBackend(type, input, fileHash) {
  const body = { input };
  if (type === "file") {
    if (!fileHash) {
      throw new Error("File hash missing.");
    }
    body.hash = fileHash;
    body.name = input;
  }

  const response = await fetch(`${API_BASE}/${type}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body)
  });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(payload.error || `Backend ${type} scan failed.`);
  }
  return payload;
}

async function hashFileSha256(file) {
  const data = await file.arrayBuffer();
  const hashBuffer = await crypto.subtle.digest("SHA-256", data);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  return hashArray.map((b) => b.toString(16).padStart(2, "0")).join("");
}

function appendLog(target, text, risk) {
  const li = document.createElement("li");
  li.innerHTML = `<span class="${getRiskClass(risk)}">${getRiskLabel(risk)} Risk</span> - ${escapeHtml(text)}`;
  target.prepend(li);
  while (target.children.length > 8) {
    target.removeChild(target.lastChild);
  }
}

function appendEvent(text, risk) {
  const event = document.createElement("div");
  event.className = "event";
  const now = new Date().toLocaleTimeString();
  event.innerHTML = `<strong>${now}</strong> - <span class="${getRiskClass(risk)}">${getRiskLabel(risk)}</span> - ${escapeHtml(text)}`;
  eventStream.prepend(event);
  while (eventStream.children.length > 40) {
    eventStream.removeChild(eventStream.lastChild);
  }
}

function recordScan(type, input, risk, reason) {
  metrics.totalScans += 1;
  if (risk >= 40) metrics.threatsDetected += 1;
  if (risk >= 75) metrics.highRiskAlerts += 1;
  updateMetrics();

  const text = `${type.toUpperCase()} | ${input} | score=${risk} | ${reason}`;
  appendEvent(text, risk);

  if (type === "file") {
    appendLog(fileLog, `${input} (${reason})`, risk);
  } else {
    appendLog(networkLog, `${input} (${reason})`, risk);
  }
}

function renderResult(target, risk, reason) {
  const label = getRiskLabel(risk);
  target.className = `scan-result ${getRiskClass(risk)}`;
  target.innerHTML = `<strong>${label} Risk (${risk}/100)</strong><br>${escapeHtml(reason)}`;
  target.classList.remove("hidden");
}

async function runScan(type, input, resultEl) {
  if (!input.trim()) return;
  try {
    let result;
    if (type === "url" || type === "ip" || type === "domain") {
      result = await scanWithBackend(type, input);
      recordScan(type, input, result.risk, result.summary);
      renderResult(resultEl, result.risk, result.summary);
      recordManualResult(type, input, result.risk, result.summary);
      return;
    }

    result = evaluate(type, input);
    recordScan(type, input, result.risk, result.reason);
    renderResult(resultEl, result.risk, result.reason);
    recordManualResult(type, input, result.risk, result.reason);
  } catch (error) {
    resultEl.className = "scan-result risk-high";
    resultEl.textContent = error.message || "Scan failed.";
    resultEl.classList.remove("hidden");
  }
}

function setActiveTab(tabId) {
  tabPanels.forEach((panel) => {
    panel.classList.toggle("hidden", panel.id !== tabId);
  });
  tabButtons.forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.tab === tabId);
  });
}

function latestResultElement(type) {
  switch (type) {
    case "file":
      return latestFileResult;
    case "url":
      return latestUrlResult;
    case "ip":
      return latestIpResult;
    case "domain":
      return latestDomainResult;
    default:
      return null;
  }
}

function typeLabel(type) {
  switch (type) {
    case "file":
      return "File";
    case "url":
      return "URL";
    case "ip":
      return "IP";
    case "domain":
      return "Domain";
    default:
      return type.toUpperCase();
  }
}

function recordManualResult(type, input, risk, reason) {
  const target = latestResultElement(type);
  const now = new Date().toLocaleTimeString();
  const shortInput = input.length > 50 ? `${input.slice(0, 50)}...` : input;
  const summary = `${getRiskLabel(risk)} (${risk}/100) | ${shortInput} | ${now}`;

  if (target) {
    target.className = getRiskClass(risk);
    target.textContent = summary;
  }

  const li = document.createElement("li");
  li.innerHTML = `<strong>${typeLabel(type)}</strong> - <span class="${getRiskClass(risk)}">${getRiskLabel(risk)}</span> (${risk}/100) - ${escapeHtml(shortInput)} - ${escapeHtml(reason)} - ${now}`;
  recentResultsList.prepend(li);
  while (recentResultsList.children.length > 12) {
    recentResultsList.removeChild(recentResultsList.lastChild);
  }
}

async function fetchLiveTelemetry() {
  const response = await fetch(TELEMETRY_API);
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(payload.error || "Live telemetry request failed.");
  }
  return payload;
}

function applyLiveEvents(payload) {
  const events = Array.isArray(payload.events) ? payload.events : [];
  const currentKeys = new Set();

  for (const rawEvent of events) {
    const key = String(rawEvent.key || `${rawEvent.type}|${rawEvent.input}|${rawEvent.reason}`);
    if (currentKeys.has(key)) continue;
    currentKeys.add(key);
    if (previousLiveKeys.has(key)) continue;

    const type = String(rawEvent.type || "system").toLowerCase();
    const input = String(rawEvent.input || "unknown");
    const risk = Number(rawEvent.risk || 0);
    const reason = String(rawEvent.reason || "Live telemetry event.");
    recordScan(type, input, risk, reason);
  }

  previousLiveKeys = currentKeys;
}

async function pollLiveStream() {
  try {
    const payload = await fetchLiveTelemetry();
    applyLiveEvents(payload);
    telemetryErrorShown = false;
  } catch (error) {
    if (!telemetryErrorShown) {
      appendEvent(`Live telemetry unavailable: ${error.message || "Unknown error."}`, 70);
      telemetryErrorShown = true;
    }
  }
}

function startStream() {
  if (streamTimer) return;
  previousLiveKeys = new Set();
  pollLiveStream();
  streamTimer = setInterval(pollLiveStream, 4000);
}

function stopStream() {
  if (!streamTimer) return;
  clearInterval(streamTimer);
  streamTimer = null;
  previousLiveKeys = new Set();
  telemetryErrorShown = false;
}

loginForm.addEventListener("submit", (e) => {
  e.preventDefault();
  const formData = new FormData(loginForm);
  const email = String(formData.get("email") || "").trim().toLowerCase();
  const password = String(formData.get("password") || "");
  const confirmPassword = String(formData.get("confirmPassword") || "");
  const users = getUsers();

  if (authMode === "signup") {
    if (!email || !password) {
      loginError.textContent = "Email and password are required.";
      loginError.classList.remove("hidden");
      authSuccess.classList.add("hidden");
      return;
    }
    if (password !== confirmPassword) {
      loginError.textContent = "Password and confirm password do not match.";
      loginError.classList.remove("hidden");
      authSuccess.classList.add("hidden");
      return;
    }
    if (users.some((u) => u.email === email)) {
      loginError.textContent = "Email already registered. Please sign in.";
      loginError.classList.remove("hidden");
      authSuccess.classList.add("hidden");
      return;
    }
    users.push({ email, password });
    saveUsers(users);
    authSuccess.textContent = "Account created. You can now sign in.";
    authSuccess.classList.remove("hidden");
    loginError.classList.add("hidden");
    setAuthMode("signin");
    return;
  }

  const matched = users.find((u) => u.email === email && u.password === password);
  if (matched) {
    sessionStorage.setItem(SESSION_KEY, "1");
    loginError.classList.add("hidden");
    authSuccess.classList.add("hidden");
    setAuthState(true);
  } else {
    loginError.textContent = "Invalid email or password.";
    loginError.classList.remove("hidden");
  }
});

logoutBtn.addEventListener("click", () => {
  sessionStorage.removeItem(SESSION_KEY);
  setAuthState(false);
});

if (scanForm && scanResult) {
  scanForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const formData = new FormData(scanForm);
    const type = String(formData.get("scanType"));
    const input = String(formData.get("scanInput") || "").trim();
    await runScan(type, input, scanResult);
  });
}

fileScanForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const formData = new FormData(fileScanForm);
  const manualInput = String(formData.get("fileInput") || "").trim();
  const names = [];
  const selectedFiles = [];

  if (manualInput) {
    names.push(manualInput);
  }

  for (const file of filePicker.files) {
    names.push(file.name);
    selectedFiles.push(file);
  }

  for (const file of folderPicker.files) {
    names.push(file.webkitRelativePath || file.name);
    selectedFiles.push(file);
  }

  if (!names.length) {
    fileScanResult.className = "scan-result risk-medium";
    fileScanResult.innerHTML = "Select at least one file or folder, or enter a file name.";
    fileScanResult.classList.remove("hidden");
    return;
  }

  let maxRisk = 0;
  let highCount = 0;
  let scannedCount = 0;

  for (const file of selectedFiles) {
    try {
      const fileName = file.webkitRelativePath || file.name;
      const hash = await hashFileSha256(file);
      const result = await scanWithBackend("file", fileName, hash);
      recordScan("file", fileName, result.risk, result.summary);
      if (result.risk > maxRisk) maxRisk = result.risk;
      if (result.risk >= 75) highCount += 1;
      scannedCount += 1;
    } catch (_error) {
      const fileName = file.webkitRelativePath || file.name;
      const result = evaluate("file", fileName);
      recordScan("file", fileName, result.risk, `Fallback heuristic: ${result.reason}`);
      if (result.risk > maxRisk) maxRisk = result.risk;
      if (result.risk >= 75) highCount += 1;
      scannedCount += 1;
    }
  }

  if (manualInput) {
    const manualResult = evaluate("file", manualInput);
    recordScan("file", manualInput, manualResult.risk, manualResult.reason);
    if (manualResult.risk > maxRisk) maxRisk = manualResult.risk;
    if (manualResult.risk >= 75) highCount += 1;
    scannedCount += 1;
  }

  const summary = `Scanned ${scannedCount} item(s). High-risk: ${highCount}.`;
  renderResult(fileScanResult, maxRisk, summary);
  recordManualResult("file", names[0] || "batch", maxRisk, summary);
});

urlScanForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const formData = new FormData(urlScanForm);
  await runScan("url", String(formData.get("urlInput") || ""), urlScanResult);
});

ipScanForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const formData = new FormData(ipScanForm);
  await runScan("ip", String(formData.get("ipInput") || ""), ipScanResult);
});

domainScanForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const formData = new FormData(domainScanForm);
  await runScan("domain", String(formData.get("domainInput") || ""), domainScanResult);
});

tabButtons.forEach((btn) => {
  btn.addEventListener("click", () => {
    setActiveTab(btn.dataset.tab);
  });
});

opsButtons.forEach((btn) => {
  btn.addEventListener("click", () => {
    const target = btn.dataset.tabTarget;
    if (target) {
      setActiveTab(target);
    }
  });
});

themeToggleBtn.addEventListener("click", () => {
  const isDark = document.body.classList.contains("dark");
  setTheme(isDark ? "light" : "dark");
});

signInTabBtn.addEventListener("click", () => setAuthMode("signin"));
signUpTabBtn.addEventListener("click", () => setAuthMode("signup"));

ensureDefaultUser();
if (sessionStorage.getItem(SESSION_KEY) === "1") {
  setAuthState(true);
} else {
  setAuthState(false);
}

const savedTheme = localStorage.getItem(THEME_KEY) || "light";
setTheme(savedTheme);
setAuthMode("signin");
setActiveTab("overviewTab");
updateMetrics();
