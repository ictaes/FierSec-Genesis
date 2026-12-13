// Shown instead of the browser's error page when FierSec's DNS blocking
// stopped a site. The background worker asked the app why before sending
// the tab here, so "kind" and "list" come from FierSec itself.
const q = new URLSearchParams(location.search);
const target = q.get("url") || "";
const host = q.get("host") || "";
const kind = q.get("kind") || "ads";
const list = q.get("list") || "";
const $ = (id) => document.getElementById(id);

$("host").textContent = host;
if (list) $("list").textContent = `Blocked by: ${list}`;

if (kind === "threat") {
  document.body.classList.add("threat");
  $("art").src = "../icons/danger-128.png";
  document.title = "Dangerous site blocked by FierSec";
  $("title").textContent = "Dangerous site blocked";
  $("why").textContent = "This site is on a list of known malware, phishing or scam sites. Opening it could put your accounts or your PC at risk.";
  $("threatNote").hidden = false;
} else if (kind === "other") {
  $("why").textContent = "This site is blocked by a rule in FierSec's settings.";
} else {
  $("why").textContent = "This address is on FierSec's list of ad and tracking domains. If you opened it on purpose, for example from a shopping or email link that goes through a tracker, you can pause blocking for a moment.";
  $("pause").hidden = false;
}

$("back").onclick = () => {
  // Skip the failed page that sent us here, or close the tab if there's nothing before it.
  if (history.length > 2) history.go(-2);
  else chrome.tabs.getCurrent((t) => t && chrome.tabs.remove(t.id));
};

$("pause").onclick = async () => {
  $("pause").disabled = true;
  const r = await chrome.runtime.sendMessage({ type: "app", request: { cmd: "pause", minutes: 5 } });
  if (!r?.ok) {
    $("error").textContent = r?.error || "Couldn't reach the FierSec app.";
    $("error").hidden = false;
    $("pause").disabled = false;
    return;
  }
  // Give the browser's DNS cache a moment to forget the blocked answer.
  setTimeout(() => {
    if (/^https?:\/\//i.test(target)) location.replace(target);
  }, 3000);
};
