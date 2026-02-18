require("dotenv").config();

const express = require("express");
const cors = require("cors");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const VT_API_KEY = process.env.VT_API_KEY;
const VT_BASE_URL = "https://www.virustotal.com/api/v3";
const fetch = (...args) => import("node-fetch").then(({default: fetch}) => fetch(...args));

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

app.get("/api/health", (_req, res) => {
  res.json({ ok: true, service: "rtmvd-backend" });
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
