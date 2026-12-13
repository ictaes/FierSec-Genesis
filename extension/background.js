// FierSec Genesis browser extension: background service worker.
//
// - Blocks ad and tracker requests inside pages (rules/ads.json), which
//   catches what DNS blocking can't: ad paths on a site's own domain.
// - Lets you turn the extension off for one site (a dynamic allow rule).
// - When a page fails to load because FierSec blocked its domain, shows
//   a FierSec page that says why, instead of the browser's error page.
// - Offers to check risky downloads with the FierSec file checker.
//
// Talking to the FierSec app goes through native messaging only
// (windows/gui/native-host.ps1). The extension never holds the AdGuard
// Home password.

import { DEFAULTS, getSettings, isRiskyFile, siteKey } from "./shared.js";

const HOST = "com.fiersec.genesis";
const SITE_RULE_BASE = 1000; // dynamic rule ids for paused sites start here

// ---------- Native messaging ----------
export function askApp(message) {
  return new Promise((resolve) => {
    try {
      chrome.runtime.sendNativeMessage(HOST, message, (reply) => {
        if (chrome.runtime.lastError) {
          resolve({ ok: false, missing: true, error: chrome.runtime.lastError.message });
        } else {
          resolve(reply || { ok: false, error: "No answer from the FierSec app." });
        }
      });
    } catch (e) {
      resolve({ ok: false, missing: true, error: String(e) });
    }
  });
}

// ---------- Settings → rules ----------
async function applySettings() {
  const s = await getSettings();

  await chrome.declarativeNetRequest.updateEnabledRulesets(
    s.blockAds ? { enableRulesetIds: ["fiersec_ads"] } : { disableRulesetIds: ["fiersec_ads"] }
  );

  // One allow rule per site you turned FierSec off for. allowAllRequests
  // on the page's frame lets everything that page loads through.
  const old = await chrome.declarativeNetRequest.getDynamicRules();
  const sites = Object.keys(s.pausedSites || {});
  const add = sites.map((site, i) => ({
    id: SITE_RULE_BASE + i,
    priority: 100,
    action: { type: "allowAllRequests" },
    condition: { requestDomains: [site], resourceTypes: ["main_frame", "sub_frame"] },
  }));
  await chrome.declarativeNetRequest.updateDynamicRules({
    removeRuleIds: old.map((r) => r.id),
    addRules: add,
  });
}

chrome.runtime.onInstalled.addListener(async () => {
  const stored = await chrome.storage.local.get(null);
  const fill = {};
  for (const [k, v] of Object.entries(DEFAULTS)) if (!(k in stored)) fill[k] = v;
  if (Object.keys(fill).length) await chrome.storage.local.set(fill);
  await chrome.declarativeNetRequest.setExtensionActionOptions({ displayActionCountAsBadgeText: true });
  await chrome.action.setBadgeBackgroundColor({ color: "#16a34a" });
  await applySettings();
});

chrome.runtime.onStartup.addListener(applySettings);

chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "local" && ("blockAds" in changes || "pausedSites" in changes)) applySettings();
});

// ---------- Explain blocked sites ----------
// FierSec answers blocked domains with 0.0.0.0, so the browser shows a
// connection error. When a page fails, ask the app whether FierSec blocked
// it, and if so show our own page. Errors that can't come from DNS
// blocking are ignored.
const IGNORED_ERRORS = new Set([
  "net::ERR_ABORTED", "net::ERR_BLOCKED_BY_CLIENT", "net::ERR_INTERNET_DISCONNECTED",
  "net::ERR_NETWORK_CHANGED", "net::ERR_CACHE_MISS", "net::ERR_BLOCKED_BY_RESPONSE",
]);
const recentlyShown = new Map(); // tabId -> { host, at }, so "Go back" can't loop

chrome.webNavigation.onErrorOccurred.addListener(async (d) => {
  if (d.frameId !== 0 || IGNORED_ERRORS.has(d.error)) return;
  let url;
  try { url = new URL(d.url); } catch { return; }
  if (url.protocol !== "http:" && url.protocol !== "https:") return;
  const s = await getSettings();
  if (!s.explainBlocked) return;

  const host = url.hostname.replace(/^\[|\]$/g, "");
  const last = recentlyShown.get(d.tabId);
  if (last && last.host === host && Date.now() - last.at < 30000) return;

  const r = await askApp({ cmd: "check_host", host });
  if (!r.ok || !r.blocked) return;
  recentlyShown.set(d.tabId, { host, at: Date.now() });
  const page = new URL(chrome.runtime.getURL("pages/blocked.html"));
  page.searchParams.set("url", d.url);
  page.searchParams.set("host", host);
  page.searchParams.set("kind", r.kind);
  page.searchParams.set("list", r.list || "");
  chrome.tabs.update(d.tabId, { url: page.toString() });
});

chrome.tabs.onRemoved.addListener((tabId) => recentlyShown.delete(tabId));

// ---------- Check risky downloads ----------
const pendingChecks = new Map(); // notification id -> file path

chrome.downloads.onChanged.addListener(async (delta) => {
  if (delta.state?.current !== "complete") return;
  const s = await getSettings();
  if (!s.checkDownloads) return;
  const [item] = await chrome.downloads.search({ id: delta.id });
  if (!item || !item.filename || !isRiskyFile(item.filename)) return;
  const name = item.filename.split(/[\\/]/).pop();
  const id = `check-${item.id}`;
  pendingChecks.set(id, item.filename);
  chrome.notifications.create(id, {
    type: "basic",
    iconUrl: "icons/128.png",
    title: "Check this download with FierSec?",
    message: `${name} can run code on your PC. Click to scan it with Microsoft Defender (and VirusTotal, if you set it up).`,
    priority: 1,
  });
});

chrome.notifications.onClicked.addListener(async (id) => {
  if (!id.startsWith("check-")) return;
  chrome.notifications.clear(id);
  let path = pendingChecks.get(id);
  pendingChecks.delete(id);
  if (!path) {
    // The service worker restarted since; look the download up again.
    const [item] = await chrome.downloads.search({ id: Number(id.slice(6)) });
    path = item?.filename;
  }
  if (path) await askApp({ cmd: "check_file", path });
});

// ---------- Messages from the popup and the blocked page ----------
chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  if (sender.id !== chrome.runtime.id) return false;
  (async () => {
    switch (msg.type) {
      case "app":
        // Only the requests the popup and pages need.
        if (!["status", "pause", "resume", "check_file", "open_app"].includes(msg.request?.cmd)) {
          return reply({ ok: false, error: "Not allowed." });
        }
        return reply(await askApp(msg.request));
      case "toggleSite": {
        const s = await getSettings();
        const site = siteKey(msg.host);
        if (!site) return reply({ ok: false });
        const paused = { ...(s.pausedSites || {}) };
        if (paused[site]) delete paused[site]; else paused[site] = true;
        await chrome.storage.local.set({ pausedSites: paused });
        return reply({ ok: true, paused: !!paused[site] });
      }
      case "tabCount": {
        // Needs activeTab, which opening the popup grants for that tab.
        try {
          const r = await chrome.declarativeNetRequest.getMatchedRules({ tabId: msg.tabId });
          return reply({ ok: true, count: r.rulesMatchedInfo.length });
        } catch {
          return reply({ ok: false });
        }
      }
      default:
        return reply({ ok: false });
    }
  })();
  return true;
});
