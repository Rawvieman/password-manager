// Settings, in a full tab (spec Section 4.3 "Paste"). The popup's rail opens it as the options page.
import { LOCK_AFTER_DEFAULT, enrollStay, forgetStay, getUnlocked, lock, signOut } from "./lock";
import { getSetupKey, saveSetupKey } from "./storage";
import { serverName } from "./server";
import { unlockHere } from "./unlock-here";
import { $, PADLOCK, applyTheme, clearClipboardSoon, drawCells } from "./ui";

const keyText = $("#key-text");
const showBtn = $<HTMLButtonElement>("#show-key");
let secret = "";

function hideKey() {
  keyText.hidden = true;
  keyText.textContent = "";
  showBtn.setAttribute("aria-pressed", "false");
  showBtn.textContent = "Show";
}

async function render() {
  const key = await getSetupKey();
  const unlocked = key && (await getUnlocked());
  $("#who").textContent = key ? key.email : "No account on this browser yet.";
  $("#account").hidden = !key;
  $("#server-name").textContent = serverName(key?.server);
  $("#locked-hint").hidden = !!unlocked;
  $("#key-group").hidden = !unlocked;
  $("#lock-row").hidden = !unlocked;
  const slot = $("#unlock-slot");
  if (key && !unlocked && slot.hidden) await unlockHere($("#unlock-form"));
  slot.hidden = !key || !!unlocked;
  // the setup key is only on the page while the vault is unlocked
  secret = unlocked ? key.accountSecret : "";
  if (!unlocked) hideKey();
  $<HTMLInputElement>("#sync").checked = !!(await chrome.storage.sync.get("setupKey")).setupKey;
  const { lockAfter, stayUnlocked } = await chrome.storage.local.get(["lockAfter", "stayUnlocked"]);
  $<HTMLSelectElement>("#lock-after").value = String(typeof lockAfter === "number" ? lockAfter : LOCK_AFTER_DEFAULT);
  $<HTMLInputElement>("#stay").checked = !!stayUnlocked;
  $<HTMLSelectElement>("#lock-after").disabled = !!stayUnlocked;
  $("#lock-hint").textContent = stayUnlocked
    ? "Off while Stay unlocked is on. Lock from the popup when you step away."
    : "Without use. The vault always locks when Chrome closes.";
}

$<HTMLInputElement>(`input[name="theme"][value="${localStorage.getItem("theme") ?? "system"}"]`).checked = true;

document.addEventListener("change", async (event) => {
  const el = event.target as HTMLInputElement;
  if (el.name === "theme") {
    localStorage.setItem("theme", el.value);
    applyTheme();
  } else if (el.id === "lock-after") {
    await chrome.storage.local.set({ lockAfter: Number(el.value) });
  } else if (el.id === "stay") {
    await chrome.storage.local.set({ stayUnlocked: el.checked });
    const u = await getUnlocked();
    // on: takes effect now if unlocked, else at the next unlock
    if (el.checked && u) await enrollStay(u).catch((e) => (console.error(e), (el.checked = false), chrome.storage.local.set({ stayUnlocked: false })));
    if (!el.checked) await forgetStay();
    await render();
  } else if (el.id === "sync") {
    const key = await getSetupKey();
    if (key) await saveSetupKey(key, el.checked);
  }
});

document.addEventListener("click", async (event) => {
  const el = (event.target as Element).closest<HTMLButtonElement>("button");
  if (el === showBtn) {
    if (!keyText.hidden) return hideKey();
    keyText.textContent = secret;
    keyText.hidden = false;
    el.setAttribute("aria-pressed", "true");
    el.textContent = "Hide";
  } else if (el?.id === "copy-key") {
    await navigator.clipboard.writeText(secret);
    await clearClipboardSoon();
    el.textContent = "Copied";
    setTimeout(() => (el.textContent = "Copy"), 1500);
  } else if (el?.id === "sign-out") {
    // two clicks: the first says what it costs, the second signs out
    if (el.dataset.armed) return void (await signOut(), location.reload());
    el.dataset.armed = "1";
    el.textContent = "Sign out now";
    const sync = !!(await chrome.storage.sync.get("setupKey")).setupKey;
    $("#signout-hint").textContent = `Make sure you have your 24 words or another signed-in browser.${sync ? " This also removes the setup key from Chrome sync; browsers already signed in stay signed in." : ""}`;
  } else if (el?.id === "lock-now") {
    await lock(await getUnlocked());
  }
});

// locking or unlocking in the popup updates this tab
chrome.storage.session.onChanged.addListener(() => void render());
drawCells($("#art"), PADLOCK);
await render();
