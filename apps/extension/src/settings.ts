// Settings, in a full tab (spec Section 4.3 "Paste"). The popup's rail opens it as the options page.
import { LOCK_AFTER_DEFAULT, getUnlocked, lock } from "./session";
import { getSetupKey, saveSetupKey } from "./storage";
import { $, PADLOCK, applyTheme, drawCells } from "./ui";

const keyInput = $<HTMLInputElement>("#setupkey");
const showBtn = $<HTMLButtonElement>('[data-reveal="setupkey"]');

function hideKey() {
  keyInput.type = "password";
  showBtn.setAttribute("aria-pressed", "false");
  showBtn.textContent = "Show";
}

async function render() {
  const key = await getSetupKey();
  const unlocked = key && (await getUnlocked());
  $("#who").textContent = key ? key.email : "No account on this browser yet.";
  $("#account").hidden = !key;
  $("#locked-hint").hidden = !!unlocked;
  $("#key-group").hidden = !unlocked;
  $("#lock-now").hidden = !unlocked;
  // the setup key is only on the page while the vault is unlocked
  keyInput.value = unlocked ? key.accountSecret : "";
  if (!unlocked) hideKey();
  $<HTMLInputElement>("#sync").checked = !!(await chrome.storage.sync.get("setupKey")).setupKey;
  const { lockAfter } = await chrome.storage.local.get("lockAfter");
  $<HTMLSelectElement>("#lock-after").value = String(typeof lockAfter === "number" ? lockAfter : LOCK_AFTER_DEFAULT);
}

$<HTMLInputElement>(`input[name="theme"][value="${localStorage.getItem("theme") ?? "system"}"]`).checked = true;

document.addEventListener("change", async (event) => {
  const el = event.target as HTMLInputElement;
  if (el.name === "theme") {
    localStorage.setItem("theme", el.value);
    applyTheme();
  } else if (el.id === "lock-after") {
    await chrome.storage.local.set({ lockAfter: Number(el.value) });
  } else if (el.id === "sync") {
    const key = await getSetupKey();
    if (key) await saveSetupKey(key, el.checked);
  }
});

document.addEventListener("click", async (event) => {
  const el = (event.target as Element).closest<HTMLButtonElement>("button");
  if (el === showBtn) {
    const shown = keyInput.type === "password";
    if (!shown) return hideKey();
    keyInput.type = "text";
    el.setAttribute("aria-pressed", "true");
    el.textContent = "Hide";
  } else if (el?.id === "copy-key") {
    // ponytail: not cleared from the clipboard yet; the service worker's 30 s clear will cover this too
    await navigator.clipboard.writeText(keyInput.value);
    el.textContent = "Copied";
    setTimeout(() => (el.textContent = "Copy"), 1500);
  } else if (el?.id === "lock-now") {
    await lock(await getUnlocked());
  }
});

// locking or unlocking in the popup updates this tab
chrome.storage.session.onChanged.addListener(() => void render());
drawCells($("#art"), PADLOCK);
await render();
