// The service worker: runs when no extension page is open. Pages schedule the alarms; this handles them.
import { getUnlocked } from "./lock";

chrome.alarms.onAlarm.addListener(async ({ name }) => {
  if (name === "idle-check" && !(await getUnlocked())) await chrome.alarms.clear("idle-check"); // getUnlocked locks an idle vault
  if (name === "clear-clipboard") {
    // a service worker has no clipboard: a hidden offscreen page clears it as it loads
    // ponytail: clears whatever is there, even if the user copied something else since; reading it first needs clipboardRead
    await chrome.offscreen.createDocument({
      url: "offscreen.html",
      reasons: [chrome.offscreen.Reason.CLIPBOARD],
      justification: "Clear a copied password from the clipboard",
    });
    await chrome.offscreen.closeDocument();
  }
});

// The in-field icon opens the popup, where the user picks a login (spec Section 4.6 step 4).
chrome.runtime.onMessage.addListener((msg, sender) => {
  if (sender.id !== chrome.runtime.id || sender.frameId !== 0 || msg?.type !== "open-popup") return;
  chrome.action.openPopup().catch(() => {}); // another window has focus: nothing to do
});
