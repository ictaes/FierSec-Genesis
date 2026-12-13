import { getSettings, isRiskyFile, siteKey } from "../shared.js";

const $ = (id) => document.getElementById(id);
const send = (msg) => chrome.runtime.sendMessage(msg);
const app = (request) => send({ type: "app", request });

function fmt(n) {
  return Number(n || 0).toLocaleString();
}

function minutesLeft(ms) {
  const m = Math.max(1, Math.round(ms / 60000));
  return m === 1 ? "1 min" : `${m} min`;
}

// ---------- This page ----------
async function showSite() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  let host = "";
  try {
    const u = new URL(tab?.url || "");
    if (u.protocol === "http:" || u.protocol === "https:") host = u.hostname;
  } catch { /* not a web page */ }

  if (!host) {
    $("siteName").textContent = "This page";
    $("siteCount").textContent = "FierSec doesn't filter browser pages like this one.";
    $("siteOn").disabled = true;
    return;
  }
  const site = siteKey(host);
  $("siteName").textContent = site;
  const s = await getSettings();
  const paused = !!(s.pausedSites || {})[site];
  $("siteOn").checked = !paused;
  $("siteNote").hidden = !paused;

  const r = await send({ type: "tabCount", tabId: tab.id });
  $("siteCount").textContent = r?.ok
    ? `Ads and trackers blocked on this page: ${fmt(r.count)}`
    : "Ads and trackers blocked on this page: not available";

  $("siteOn").onchange = async () => {
    await send({ type: "toggleSite", host });
    chrome.tabs.reload(tab.id);
    window.close();
  };
}

// ---------- The FierSec app ----------
function setState(text, cls) {
  const el = $("state");
  el.textContent = text;
  el.className = `pill ${cls || ""}`;
}

function problem(text) {
  $("appProblem").textContent = text;
  $("appProblem").hidden = !text;
}

async function showApp() {
  const r = await app({ cmd: "status" });
  if (!r.ok) {
    setState("Not connected");
    $("pcSection").hidden = true;
    $("openApp").hidden = true;
    problem(r.missing
      ? "Can't reach the FierSec app. Install or update FierSec Genesis (0.1.21 or later), then restart the browser. In-page blocking works without it."
      : r.error);
    return;
  }

  const attack = !!r.attackMode;
  $("attackNote").hidden = !attack;
  if (r.agh !== "ok") {
    setState("Problem", "off");
    $("pauseRow").hidden = true;
    $("resumeRow").hidden = true;
    $("pcStats").textContent =
      r.agh === "nologin" ? "Sign in to the panel in the FierSec app (Settings) so the extension can show blocking." :
      r.agh === "auth" ? "The panel password saved in the FierSec app is wrong. Fix it there under Settings." :
      "FierSec's blocking service isn't answering. Open the FierSec app to see why.";
    return;
  }

  if (r.protection) setState("Protected", "on");
  else if (r.pausedMs > 0) setState(`Paused, ${minutesLeft(r.pausedMs)} left`, "paused");
  else setState("Blocking off", "off");

  const threats = r.threats ? `, ${fmt(r.threats)} dangerous` : "";
  $("pcStats").textContent = `${fmt(r.blocked)} of ${fmt(r.queries)} lookups blocked in the last 24 hours${threats}.`;

  const blocking = !!r.protection;
  $("pauseRow").hidden = !blocking || attack;
  $("resumeRow").hidden = blocking;
  if (r.app) $("openApp").textContent = `Open the FierSec app (${r.app})`;
}

for (const b of document.querySelectorAll("#pauseRow button")) {
  b.onclick = async () => {
    b.disabled = true;
    const r = await app({ cmd: "pause", minutes: Number(b.dataset.min) });
    if (!r.ok) problem(r.error);
    await showApp();
    b.disabled = false;
  };
}

$("resume").onclick = async () => {
  const r = await app({ cmd: "resume" });
  if (!r.ok) problem(r.error);
  await showApp();
};

$("openApp").onclick = async () => {
  await app({ cmd: "open_app" });
  window.close();
};

// ---------- Recent downloads ----------
async function showDownloads() {
  const s = await getSettings();
  if (!s.checkDownloads) return;
  const items = await chrome.downloads.search({ state: "complete", exists: true, orderBy: ["-endTime"], limit: 20 });
  const risky = items.filter((i) => i.filename && isRiskyFile(i.filename)).slice(0, 3);
  if (!risky.length) return;
  const list = $("downloadList");
  for (const item of risky) {
    const li = document.createElement("li");
    const name = document.createElement("span");
    name.textContent = item.filename.split(/[\\/]/).pop();
    name.title = item.filename;
    const btn = document.createElement("button");
    btn.textContent = "Check";
    btn.onclick = async () => {
      btn.disabled = true;
      const r = await app({ cmd: "check_file", path: item.filename });
      btn.textContent = r.ok ? "Opened" : "Failed";
      if (!r.ok) problem(r.error);
    };
    li.append(name, btn);
    list.append(li);
  }
  $("downloads").hidden = false;
}

// ---------- Settings ----------
async function showSettings() {
  const s = await getSettings();
  for (const box of document.querySelectorAll("input[data-key]")) {
    box.checked = !!s[box.dataset.key];
    box.onchange = () => chrome.storage.local.set({ [box.dataset.key]: box.checked });
  }
}

showSite();
showApp();
showDownloads();
showSettings();
