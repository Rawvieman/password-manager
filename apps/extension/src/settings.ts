// Settings, in a full tab (spec Section 4.3 "Paste"). The popup's rail opens it as the options page.
import { LOCK_AFTER_DEFAULT, enrollStay, forgetStay, getUnlocked, lock, signOut } from "./lock";
import { call } from "./api";
import { getSetupKey, saveSetupKey } from "./storage";
import { serverName } from "./server";
import { thisDevice } from "./this-device";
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
  $("#devices").hidden = !key;
  if (key) void renderDevices(unlocked ? unlocked.token : undefined);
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

interface DeviceInfo {
  device_id: string;
  name: string;
  last_used: number; // seconds
  current: boolean;
}

const rtf = new Intl.RelativeTimeFormat(undefined, { numeric: "auto" });
function ago(seconds: number) {
  const m = Math.round((Date.now() / 1000 - seconds) / 60);
  if (m < 60) return rtf.format(-m, "minute");
  if (m < 1440) return rtf.format(-Math.round(m / 60), "hour");
  return rtf.format(-Math.round(m / 1440), "day");
}

/** The list needs a session; locked, or offline, it shows this device alone, so signing out still works. */
async function renderDevices(token?: string) {
  const box = $("#device-rows");
  let list: DeviceInfo[] = [];
  let note = "Devices with an open session or Stay unlocked on. Signing one out means it needs your master password again.";
  if (!token) note = "Unlock to see your other devices.";
  else
    try {
      list = await call<DeviceInfo[]>("GET", "/devices", undefined, token);
    } catch {
      note = "Can't load your other devices right now.";
    }
  if (!list.some((d) => d.current)) {
    const me = await thisDevice();
    list.unshift({ device_id: me.device_id, name: me.device_name, last_used: Date.now() / 1000, current: true });
  }
  $("#devices-note").textContent = note;
  box.replaceChildren(
    ...list.map((d) => {
      const row = document.createElement("div");
      row.className = "row";
      const text = document.createElement("div");
      text.className = "row-text";
      const name = document.createElement("b");
      name.textContent = d.name;
      const when = document.createElement("span");
      when.className = "muted";
      when.textContent = d.current ? "This device" : `Last used ${ago(d.last_used)}`;
      text.append(name, when);
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn ghost small";
      btn.textContent = "Sign out";
      if (d.current) {
        // this one also removes the account from here: see the click handler
        when.id = "signout-hint";
        btn.id = "sign-out";
        btn.setAttribute("aria-describedby", "signout-hint");
        btn.setAttribute("aria-label", "Sign out of this device");
      } else {
        btn.dataset.signOutDevice = d.device_id;
        btn.setAttribute("aria-label", `Sign out ${d.name}`);
      }
      row.append(text, btn);
      return row;
    }),
  );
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
  } else if (el?.dataset.signOutDevice) {
    const u = await getUnlocked();
    if (!u) return;
    el.disabled = true;
    await call("DELETE", `/devices/${el.dataset.signOutDevice}`, undefined, u.token).catch(() => {}); // 404: already gone
    await renderDevices(u.token);
  } else if (el?.id === "sign-out") {
    // two clicks: the first says what it costs, the second signs out
    if (el.dataset.armed) return void (await signOut(), location.reload());
    el.dataset.armed = "1";
    el.textContent = "Sign out now";
    const sync = !!(await chrome.storage.sync.get("setupKey")).setupKey;
    $("#signout-hint").textContent = `Removes your account from here. Make sure you have your 24 words or another signed-in device.${sync ? " Also removes the setup key from Chrome sync; devices already signed in stay signed in." : ""}`;
  } else if (el?.id === "lock-now") {
    await lock(await getUnlocked());
  }
});

// locking or unlocking in the popup updates this tab
chrome.storage.session.onChanged.addListener(() => void render());
drawCells($("#art"), PADLOCK);
await render();
