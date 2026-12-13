// Settings and helpers shared by the background worker and the popup.

export const DEFAULTS = {
  blockAds: true,        // block ad and tracker requests inside pages
  hideAds: true,         // hide leftover ad slots
  hideCookies: true,     // hide cookie consent banners (nothing is accepted)
  explainBlocked: true,  // show FierSec's page when a site is blocked
  checkDownloads: true,  // offer to check risky downloads
  pausedSites: {},       // sites where the extension is turned off
};

export async function getSettings() {
  return { ...DEFAULTS, ...(await chrome.storage.local.get(null)) };
}

// The name a site is paused under: its host without "www.".
export function siteKey(host) {
  if (!host) return "";
  return String(host).toLowerCase().replace(/\.$/, "").replace(/^www\./, "");
}

// Files that can run code or carry macros when opened.
const RISKY = new Set([
  "exe", "msi", "msix", "msixbundle", "appx", "appxbundle", "bat", "cmd", "com", "scr", "pif",
  "ps1", "psm1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "jar", "lnk", "url", "reg",
  "dll", "cpl", "msc", "iso", "img", "vhd", "vhdx", "zip", "rar", "7z", "cab", "tar", "gz",
  "docm", "xlsm", "pptm", "dotm", "xlam", "one", "chm", "application", "appref-ms",
]);

export function isRiskyFile(path) {
  const ext = String(path).toLowerCase().split(/[\\/]/).pop().split(".").pop();
  return RISKY.has(ext);
}
