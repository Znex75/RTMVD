require("dotenv").config();

const express = require("express");
const cors = require("cors");
const { execFile } = require("child_process");
const { promisify } = require("util");
const fs = require("fs/promises");
const path = require("path");
const os = require("os");
const initSqlJs = require("sql.js");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const VT_API_KEY = process.env.VT_API_KEY;
const VT_BASE_URL = "https://www.virustotal.com/api/v3";
const fetch = (...args) => import("node-fetch").then(({default: fetch}) => fetch(...args));
const execFileAsync = promisify(execFile);
const LOCAL_APP_DATA = process.env.LOCALAPPDATA || "";
let sqlReadyPromise = null;
const extensionVisitEvents = [];

app.use(cors());
app.use(express.json());
app.use(express.static(__dirname));

function ensureApiKey(req, res, next) {
  if (!VT_API_KEY) {
    return res.status(500).json({
      error: "VT_API_KEY is not set. Add it to your .env file."
    });
  }
  return next();
}

function computeRisk(stats) {
  const malicious = Number(stats?.malicious || 0);
  const suspicious = Number(stats?.suspicious || 0);
  const harmless = Number(stats?.harmless || 0);
  const undetected = Number(stats?.undetected || 0);
  const timeout = Number(stats?.timeout || 0);
  const total = malicious + suspicious + harmless + undetected + timeout;
  if (!total) {
    return 0;
  }

  const weightedBad = malicious + suspicious * 0.7;
  return Math.min(100, Math.round((weightedBad / total) * 100));
}

function makeSummary(type, input, stats) {
  const malicious = Number(stats?.malicious || 0);
  const suspicious = Number(stats?.suspicious || 0);
  const harmless = Number(stats?.harmless || 0);
  const undetected = Number(stats?.undetected || 0);
  const timeout = Number(stats?.timeout || 0);

  return `${type.toUpperCase()} ${input}: malicious=${malicious}, suspicious=${suspicious}, harmless=${harmless}, undetected=${undetected}, timeout=${timeout}`;
}

async function vtGet(path) {
  const response = await fetch(`${VT_BASE_URL}${path}`, {
    method: "GET",
    headers: {
      "x-apikey": VT_API_KEY
    }
  });

  const payload = await response.json().catch(() => ({}));
  if (!response.ok) {
    const message = payload?.error?.message || "VirusTotal request failed";
    const err = new Error(message);
    err.statusCode = response.status;
    throw err;
  }
  return payload;
}

async function vtPostUrl(url) {
  const body = new URLSearchParams({ url });
  const response = await fetch(`${VT_BASE_URL}/urls`, {
    method: "POST",
    headers: {
      "x-apikey": VT_API_KEY,
      "Content-Type": "application/x-www-form-urlencoded"
    },
    body
  });
  if (!response.ok) {
    const payload = await response.json().catch(() => ({}));
    const message = payload?.error?.message || "VirusTotal URL submission failed";
    const err = new Error(message);
    err.statusCode = response.status;
    throw err;
  }
}

function mapResponse(type, input, data) {
  const stats = data?.data?.attributes?.last_analysis_stats || {};
  const risk = computeRisk(stats);
  return {
    source: "virustotal",
    type,
    input,
    risk,
    summary: makeSummary(type, input, stats),
    stats
  };
}

function normalizeArray(value) {
  if (!value) return [];
  return Array.isArray(value) ? value : [value];
}

function getSqlEngine() {
  if (!sqlReadyPromise) {
    sqlReadyPromise = initSqlJs({
      locateFile: (file) => path.join(__dirname, "node_modules", "sql.js", "dist", file)
    });
  }
  return sqlReadyPromise;
}

function isPrivateIpv4(ip) {
  return (
    ip === "127.0.0.1" ||
    ip.startsWith("10.") ||
    ip.startsWith("192.168.") ||
    /^172\.(1[6-9]|2\d|3[0-1])\./.test(ip)
  );
}

function toNumber(value, fallback = 0) {
  const num = Number(value);
  return Number.isFinite(num) ? num : fallback;
}

function toMB(bytes) {
  return Math.round(toNumber(bytes) / (1024 * 1024));
}

function chromeTimeToUnixMs(chromeTimeRaw) {
  const chromeTime = toNumber(chromeTimeRaw, 0);
  if (!chromeTime) return 0;
  return Math.floor(chromeTime / 1000) - 11644473600000;
}

function scoreVisitedUrl(rawUrl) {
  const url = String(rawUrl || "").toLowerCase().trim();
  if (!url) {
    return { risk: 0, reason: "Empty URL." };
  }

  let risk = 12;
  let reason = "No obvious malicious indicators.";
  const suspiciousTokens = ["login-check", "verify-account", "secure-update", "wallet-verify", "freebonus", "token-airdrop"];

  if (suspiciousTokens.some((token) => url.includes(token))) {
    risk += 45;
    reason = "URL contains phishing/malware lure keywords.";
  }

  if (url.includes("@")) {
    risk += 25;
    reason = "URL contains @ which can mask the real destination host.";
  }

  const deepSubdomainCount = url.split(".").length;
  if (deepSubdomainCount > 5) {
    risk += 15;
    reason = "URL has deep subdomain nesting.";
  }

  try {
    const parsed = new URL(url);
    const tld = parsed.hostname.split(".").pop() || "";
    if (["zip", "click", "top", "gq", "xyz"].includes(tld)) {
      risk += 20;
      reason = "TLD is frequently abused in threat campaigns.";
    }
  } catch (_error) {
    risk += 20;
    reason = "Malformed URL format.";
  }

  return { risk: Math.min(risk, 100), reason };
}

function pushExtensionVisitEvent(browser, url, title) {
  const safeBrowser = String(browser || "browser").toLowerCase();
  const safeUrl = String(url || "").trim();
  const safeTitle = String(title || "").trim();
  const scored = scoreVisitedUrl(safeUrl);
  const timestamp = new Date().toISOString();
  const key = `ext:${safeBrowser}:${Date.now()}:${safeUrl}`;

  extensionVisitEvents.unshift({
    key,
    type: "url",
    input: safeUrl,
    risk: scored.risk,
    reason: `${safeBrowser} active tab visited. ${scored.reason}${safeTitle ? ` title=${safeTitle}` : ""}`,
    visitTime: timestamp
  });

  while (extensionVisitEvents.length > 250) {
    extensionVisitEvents.pop();
  }
}

function getRecentExtensionEvents(maxAgeMs = 30 * 60 * 1000) {
  const now = Date.now();
  return extensionVisitEvents.filter((event) => {
    const ts = Date.parse(event.visitTime || "");
    if (!Number.isFinite(ts)) return false;
    return now - ts <= maxAgeMs;
  });
}

async function listProfileDirs(userDataRoot) {
  try {
    const entries = await fs.readdir(userDataRoot, { withFileTypes: true });
    return entries
      .filter((entry) => entry.isDirectory() && (entry.name === "Default" || entry.name.startsWith("Profile ")))
      .map((entry) => entry.name)
      .slice(0, 4);
  } catch (_error) {
    return [];
  }
}

async function readHistoryRows(dbPath, limit) {
  const SQL = await getSqlEngine();
  const tempPath = path.join(os.tmpdir(), `rtmvd-history-${Date.now()}-${Math.random().toString(16).slice(2)}.db`);
  let db;

  try {
    let fileBuffer;
    try {
      await fs.copyFile(dbPath, tempPath);
      fileBuffer = await fs.readFile(tempPath);
    } catch (_copyError) {
      fileBuffer = await fs.readFile(dbPath);
    }
    db = new SQL.Database(new Uint8Array(fileBuffer));
    const query = `
      SELECT urls.url AS url, urls.title AS title, visits.visit_time AS visit_time
      FROM visits
      INNER JOIN urls ON urls.id = visits.url
      WHERE visits.visit_time > 0
      ORDER BY visits.visit_time DESC
      LIMIT ${Math.max(1, Math.min(50, Number(limit) || 25))}
    `;
    const rows = [];
    const stmt = db.prepare(query);
    while (stmt.step()) {
      rows.push(stmt.getAsObject());
    }
    stmt.free();
    return rows;
  } catch (_error) {
    return [];
  } finally {
    if (db) db.close();
    await fs.unlink(tempPath).catch(() => {});
  }
}

async function collectBrowserHistoryEvents() {
  const browsers = [
    { name: "chrome", root: path.join(LOCAL_APP_DATA, "Google", "Chrome", "User Data") },
    { name: "brave", root: path.join(LOCAL_APP_DATA, "BraveSoftware", "Brave-Browser", "User Data") }
  ];

  const nowMs = Date.now();
  const maxAgeMs = 24 * 60 * 60 * 1000;
  const events = [];
  const dedupe = new Set();

  for (const browser of browsers) {
    const profiles = await listProfileDirs(browser.root);
    for (const profile of profiles) {
      const historyDb = path.join(browser.root, profile, "History");
      const rows = await readHistoryRows(historyDb, 15);
      for (const row of rows) {
        const url = String(row.url || "").trim();
        if (!url || !(url.startsWith("http://") || url.startsWith("https://"))) continue;

        const visitMs = chromeTimeToUnixMs(row.visit_time);
        if (!visitMs || nowMs - visitMs > maxAgeMs) continue;

        const key = `hist:${browser.name}:${profile}:${row.visit_time}:${url}`;
        if (dedupe.has(key)) continue;
        dedupe.add(key);

        const scored = scoreVisitedUrl(url);
        events.push({
          key,
          type: "url",
          input: url,
          risk: scored.risk,
          reason: `${browser.name} ${profile} visited URL. ${scored.reason}`,
          visitTime: new Date(visitMs).toISOString()
        });
      }
    }
  }

  return events.sort((a, b) => String(b.visitTime).localeCompare(String(a.visitTime))).slice(0, 30);
}

function buildLiveEvents(snapshot) {
  const processEvents = normalizeArray(snapshot.processes).map((proc) => {
    const pid = toNumber(proc.Id);
    const name = String(proc.ProcessName || "browser").toLowerCase();
    const memoryMb = toMB(proc.WorkingSet64);
    const cpuSeconds = Math.round(toNumber(proc.CPU));
    let risk = 8;

    if (memoryMb >= 800) risk += 25;
    else if (memoryMb >= 450) risk += 12;

    if (cpuSeconds >= 1000) risk += 10;

    return {
      key: `proc:${name}:${pid}:${memoryMb}`,
      type: "system",
      input: `${name}.exe pid=${pid}`,
      risk: Math.min(risk, 100),
      reason: `Live browser process on host. memory=${memoryMb}MB cpu=${cpuSeconds}s`
    };
  });

  const connectionEvents = normalizeArray(snapshot.connections).map((conn) => {
    const pid = toNumber(conn.OwningProcess);
    const remoteAddress = String(conn.RemoteAddress || "");
    const remotePort = toNumber(conn.RemotePort);
    let risk = 10;
    let reason = "Local or private connection observed.";

    if (remoteAddress && !isPrivateIpv4(remoteAddress) && remoteAddress !== "::1") {
      risk = 35;
      reason = "External browser connection observed in real time.";
      if ([22, 3389, 4444, 8080, 8443].includes(remotePort)) {
        risk += 15;
        reason = "External connection uses a commonly abused admin/tunnel port.";
      }
    }

    return {
      key: `conn:${pid}:${remoteAddress}:${remotePort}`,
      type: "ip",
      input: `${remoteAddress}:${remotePort} (pid ${pid})`,
      risk: Math.min(risk, 100),
      reason
    };
  });

  return [...processEvents, ...connectionEvents].slice(0, 40);
}

async function getLiveTelemetrySnapshot() {
  if (process.platform !== "win32") {
    throw new Error("Live system telemetry endpoint currently supports Windows only.");
  }

  const script = [
    "$ErrorActionPreference = 'SilentlyContinue'",
    "$browserNames = @('chrome','brave')",
    "$processes = Get-Process | Where-Object { $browserNames -contains $_.ProcessName.ToLower() } | Select-Object Id,ProcessName,CPU,WorkingSet64,StartTime",
    "$ids = @($processes | ForEach-Object { $_.Id })",
    "$connections = @()",
    "if ($ids.Count -gt 0) {",
    "  $connections = Get-NetTCPConnection -State Established | Where-Object { $ids -contains $_.OwningProcess } | Select-Object OwningProcess,RemoteAddress,RemotePort,State",
    "}",
    "$payload = [pscustomobject]@{ timestamp = (Get-Date).ToString('o'); processes = $processes; connections = $connections }",
    "$payload | ConvertTo-Json -Depth 5 -Compress"
  ].join("; ");

  const { stdout } = await execFileAsync("powershell.exe", ["-NoProfile", "-Command", script], {
    windowsHide: true,
    maxBuffer: 1024 * 1024 * 4
  });

  if (!stdout || !stdout.trim()) {
    return { timestamp: new Date().toISOString(), processes: [], connections: [] };
  }

  return JSON.parse(stdout);
}

app.get("/api/health", (_req, res) => {
  res.json({ ok: true, service: "rtmvd-backend" });
});

app.post("/api/telemetry/browser-visit", (req, res) => {
  const browser = String(req.body?.browser || "").trim().toLowerCase();
  const url = String(req.body?.url || "").trim();
  const title = String(req.body?.title || "").trim();

  if (!url || !/^https?:\/\//i.test(url)) {
    return res.status(400).json({ error: "Valid http/https url is required." });
  }

  pushExtensionVisitEvent(browser || "browser", url, title);
  return res.json({ ok: true });
});

app.get("/api/telemetry/browser-visit", (_req, res) => {
  return res.json({
    ok: true,
    message: "Use POST with JSON body: { browser, url, title }",
    recentBufferedEvents: getRecentExtensionEvents(24 * 60 * 60 * 1000).length
  });
});

app.get("/api/telemetry/live", async (_req, res) => {
  try {
    const snapshot = await getLiveTelemetrySnapshot();
    const events = buildLiveEvents(snapshot);
    const historyEvents = await collectBrowserHistoryEvents();
    const extensionEvents = getRecentExtensionEvents();
    return res.json({
      source: "system-live",
      timestamp: snapshot.timestamp || new Date().toISOString(),
      processCount: normalizeArray(snapshot.processes).length,
      connectionCount: normalizeArray(snapshot.connections).length,
      events: [...extensionEvents, ...historyEvents, ...events].slice(0, 60)
    });
  } catch (error) {
    return res.status(500).json({ error: error.message || "Failed to read live telemetry." });
  }
});

app.post("/api/scan/url", ensureApiKey, async (req, res) => {
  try {
    const input = String(req.body?.input || "").trim();
    if (!input) {
      return res.status(400).json({ error: "URL input is required." });
    }

    await vtPostUrl(input);
    const urlId = Buffer.from(input).toString("base64").replace(/=/g, "");
    const report = await vtGet(`/urls/${urlId}`);
    return res.json(mapResponse("url", input, report));
  } catch (error) {
    const status = error.statusCode || 500;
    return res.status(status).json({ error: error.message || "URL scan failed." });
  }
});

app.post("/api/scan/ip", ensureApiKey, async (req, res) => {
  try {
    const input = String(req.body?.input || "").trim();
    if (!input) {
      return res.status(400).json({ error: "IP input is required." });
    }
    const report = await vtGet(`/ip_addresses/${encodeURIComponent(input)}`);
    return res.json(mapResponse("ip", input, report));
  } catch (error) {
    const status = error.statusCode || 500;
    return res.status(status).json({ error: error.message || "IP scan failed." });
  }
});

app.post("/api/scan/domain", ensureApiKey, async (req, res) => {
  try {
    const input = String(req.body?.input || "").trim().toLowerCase();
    if (!input) {
      return res.status(400).json({ error: "Domain input is required." });
    }
    const report = await vtGet(`/domains/${encodeURIComponent(input)}`);
    return res.json(mapResponse("domain", input, report));
  } catch (error) {
    const status = error.statusCode || 500;
    return res.status(status).json({ error: error.message || "Domain scan failed." });
  }
});

app.post("/api/scan/file", ensureApiKey, async (req, res) => {
  try {
    const hash = String(req.body?.hash || "").trim().toLowerCase();
    const name = String(req.body?.name || "").trim();
    if (!hash) {
      return res.status(400).json({ error: "File hash is required." });
    }

    const report = await vtGet(`/files/${encodeURIComponent(hash)}`);
    const mapped = mapResponse("file", name || hash, report);
    mapped.hash = hash;
    return res.json(mapped);
  } catch (error) {
    const status = error.statusCode || 500;
    return res.status(status).json({ error: error.message || "File scan failed." });
  }
});

app.listen(PORT, () => {
  console.log(`RTM&VD backend running on http://localhost:${PORT}`);
});
