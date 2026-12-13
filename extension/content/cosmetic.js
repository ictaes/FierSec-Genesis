// Hides what DNS and request blocking leave behind: empty ad slots, and
// (if turned on) cookie consent banners. Hiding a banner accepts nothing,
// so sites that follow the rules treat it as "no consent".
// Runs at document_start in each page; does nothing on paused sites.

(() => {
  // Generic ad containers. Kept to names that are only ever used for ads,
  // so normal page content isn't hidden by mistake.
  const AD_SELECTORS = [
    "ins.adsbygoogle", ".adsbygoogle", "[id^='google_ads_iframe']", "[id^='div-gpt-ad']",
    "[data-google-query-id]", "div[data-ad-slot]", "amp-ad", "amp-embed[type='taboola']",
    "[id^='taboola-']", ".trc_rbox_container", ".OUTBRAIN", "[data-widget-id^='AR_']",
    "iframe[src*='doubleclick.net']", "iframe[src*='googlesyndication.com']",
    "iframe[id^='google_ads_']", "[id^='ezoic-pub-ad']", ".ezoic-ad", "[class^='ad-slot']",
    "div[id^='ad-slot']", "[data-ad-unit]", "[data-adunit]", "[data-testid='StandardAd']",
    "#carbonads", ".mgid-widget", "[id^='mgid_']", "[id^='rc-widget-']",
  ];

  // Consent platforms' own banner elements.
  const COOKIE_SELECTORS = [
    "#onetrust-banner-sdk", "#onetrust-consent-sdk", "#CybotCookiebotDialog",
    "#CybotCookiebotDialogBodyUnderlay", ".qc-cmp2-container", "#qc-cmp2-container",
    "#didomi-host", "#usercentrics-root", "#usercentrics-cmp-ui", ".fc-consent-root",
    "#truste-consent-track", ".truste_overlay", ".truste_box_overlay", "#cmpbox", "#cmpbox2",
    "#cookiescript_injected", ".cc-window.cc-banner", "#cookie-law-info-bar", ".cky-consent-container",
    ".cky-overlay", "#moove_gdpr_cookie_info_bar", "#iubenda-cs-banner", ".osano-cm-window",
    "#termly-code-snippet-support", "[id^='sp_message_container_']", ".sp-message-open #sp_message_iframe",
    "#gdpr-consent-tool-wrapper", "#BorlabsCookieBox", ".klaro .cookie-modal", ".klaro .cookie-notice",
    "#axeptio_overlay", "#tarteaucitronRoot", "#cmp-app-container", "#consent_blackbar",
  ];

  // Classes consent platforms put on <html>/<body> to stop scrolling.
  const SCROLL_LOCK_CLASSES = [
    "sp-message-open", "didomi-popup-open", "qc-cmp-ui-showing", "cmp-showing",
    "onetrust-consent-sdk-open", "truste-overlay-open", "with-featherlight", "modal-open-cmp",
  ];

  const STYLE_ID = "fiersec-cosmetic";

  function siteKey(host) {
    return String(host || "").toLowerCase().replace(/\.$/, "").replace(/^www\./, "");
  }

  function isPaused(paused) {
    const host = siteKey(location.hostname);
    return Object.keys(paused || {}).some((site) => host === site || host.endsWith("." + site));
  }

  function addStyle(css) {
    let el = document.getElementById(STYLE_ID);
    if (!el) {
      el = document.createElement("style");
      el.id = STYLE_ID;
      (document.head || document.documentElement).appendChild(el);
    }
    el.textContent = css;
  }

  // Once a banner we hide has appeared, give the page its scrolling back.
  function unlockScrollWhenBannerSeen() {
    let tries = 0;
    const check = () => {
      if (!document.querySelector(COOKIE_SELECTORS.join(","))) return false;
      for (const el of [document.documentElement, document.body]) {
        if (!el) continue;
        el.classList.remove(...SCROLL_LOCK_CLASSES);
        if (getComputedStyle(el).overflow === "hidden") el.style.setProperty("overflow", "auto", "important");
        if (getComputedStyle(el).position === "fixed" && el === document.body) el.style.setProperty("position", "static", "important");
      }
      return true;
    };
    const obs = new MutationObserver(() => {
      if (check() || ++tries > 400) obs.disconnect();
    });
    obs.observe(document.documentElement, { childList: true, subtree: true, attributes: true, attributeFilter: ["class", "style"] });
    setTimeout(() => obs.disconnect(), 15000);
    check();
  }

  chrome.storage.local.get(["hideAds", "hideCookies", "pausedSites"], (s) => {
    if (chrome.runtime.lastError) return;
    if (isPaused(s.pausedSites)) return;
    const hideAds = s.hideAds !== false;
    const hideCookies = s.hideCookies !== false;
    const parts = [];
    if (hideAds) parts.push(AD_SELECTORS.join(",\n") + " { display: none !important; }");
    if (hideCookies) parts.push(COOKIE_SELECTORS.join(",\n") + " { display: none !important; }");
    if (!parts.length) return;
    addStyle(parts.join("\n"));
    if (hideCookies) {
      if (document.documentElement) unlockScrollWhenBannerSeen();
      else document.addEventListener("DOMContentLoaded", unlockScrollWhenBannerSeen, { once: true });
    }
  });
})();
