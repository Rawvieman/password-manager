// Vault key rotation, in a full tab (spec 4.10): new vault key, new words, every item re-encrypted.
// vkNew lives only in this tab until the server has accepted it; closing the tab changes nothing.
import { toBase64Url } from "@password-manager/sdk/bytes";
import { generateVaultKey, vaultKeyToMnemonic } from "@password-manager/sdk/key";
import { UnreadableItems, rotateVault } from "./account";
import { ApiError } from "./api";
import { WrongPassword, enrollStay, getUnlocked } from "./session";
import { getSetupKey, saveSetupKey } from "./storage";
import { $, PADLOCK, clearError, closeTab, drawCells, esc, fieldError, onReveal, transition, whenUnlockChanges } from "./ui";
import { unlockHere } from "./unlock-here";

const vkNew = generateVaultKey();
const words = vaultKeyToMnemonic(vkNew).split(" ");
let positions: number[] = [];
let done = false;
const WORD_GRID = ["######", "######", "######", "######"];

function show(name: string) {
  for (const view of document.querySelectorAll<HTMLElement>(".step-view")) view.hidden = view.id !== `s-${name}`;
  if (name === "intro") drawCells($("#art-intro"), PADLOCK);
  if (name === "phrase") drawCells($("#art-phrase"), WORD_GRID, { numbers: true });
  if (name === "confirm") {
    const asked = WORD_GRID.map((row, r) => [...row].map((_, c) => (positions.includes(r * 6 + c) ? "#" : ".")).join(""));
    drawCells($("#art-confirm"), asked, { numbers: true });
  }
  if (name === "done") drawCells($("#art-done"), PADLOCK);
  window.scrollTo(0, 0);
  $(`#s-${name} h1`).focus();
}

function renderConfirm() {
  const set = new Set<number>();
  for (const x of crypto.getRandomValues(new Uint8Array(32))) {
    if (x < 240) set.add(x % 24); // 240 = 10 × 24, so no position is favoured
    if (set.size === 3) break;
  }
  positions = [...set].sort((a, b) => a - b);
  $("#confirm-fields").innerHTML = positions
    .map(
      (p) => `<div class="field-group">
        <label for="w${p}">Word ${p + 1}</label>
        <input id="w${p}" type="text" autocomplete="off" autocapitalize="none" spellcheck="false" aria-describedby="w${p}-error">
        <p class="error" id="w${p}-error" hidden></p>
      </div>`,
    )
    .join("");
}

// locked: unlock right here, then start over
async function start() {
  if (done) return;
  const u = await getUnlocked();
  const body = $("#intro-body");
  if (!u) {
    if (!body.dataset.intro) body.dataset.intro = body.innerHTML;
    $("#intro-title").textContent = "Locked.";
    $("#intro-lead").textContent = await unlockHere(body);
  } else if (body.dataset.intro) {
    location.reload(); // fresh words for a fresh start
  }
  show("intro");
}

document.addEventListener("click", (event) => {
  const el = (event.target as Element).closest<HTMLButtonElement>("button");
  if (!el) return;
  if (el.dataset.go === "phrase") {
    $("#words").innerHTML = words.map((w, n) => `<li style="--n:${n}">${esc(w)}</li>`).join("");
    transition(() => show("phrase"));
  } else if (el.dataset.go === "confirm") {
    transition(() => {
      renderConfirm();
      show("confirm");
    });
  } else if (el.dataset.go) transition(() => show(el.dataset.go!));
  else if (el.id === "close") void closeTab();
});

$("#confirm-fields").addEventListener("input", (event) => {
  const input = event.target as HTMLInputElement;
  const p = Number(input.id.slice(1));
  clearError(input);
  $("#art-confirm").querySelector(`[data-n="${p + 1}"]`)?.classList.toggle("ok", input.value.trim().toLowerCase() === words[p]);
});
$("#master").addEventListener("input", () => clearError($("#master")));

$("#confirm-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  $("#rotate-error").hidden = true;
  const invalid: HTMLElement[] = [];
  for (const p of positions) {
    const input = $<HTMLInputElement>(`#w${p}`);
    if (input.value.trim().toLowerCase() !== words[p]) invalid.push(fieldError(input, `That isn't word ${p + 1}. Check your paper.`));
  }
  const master = $<HTMLInputElement>("#master");
  if (!master.value) invalid.push(fieldError(master, "Enter your master password."));
  if (invalid.length) return invalid[0].focus();

  const button = $<HTMLButtonElement>("#rotate-btn");
  button.disabled = true;
  button.textContent = "Re-encrypting your vault…";
  try {
    const u = await getUnlocked();
    const key = await getSetupKey();
    if (!u || !key) return void start();
    const next = await rotateVault(master.value, key, u, vkNew);
    done = true;
    master.value = "";
    // keep sync as it was: on means the other browsers get the new key by themselves
    const { setupKey: synced } = await chrome.storage.sync.get("setupKey");
    await saveSetupKey(next, !!synced);
    const now = { ...u, vk: toBase64Url(vkNew), lastUsed: Date.now() };
    await chrome.storage.session.set({ unlocked: now });
    await chrome.storage.local.remove([`cache:${u.userId}`, `previous:${u.userId}`]); // encrypted under the old key
    const { stayUnlocked } = await chrome.storage.local.get("stayUnlocked");
    if (stayUnlocked) await enrollStay(now).catch((e) => console.error("stay unlocked:", e));
    vkNew.fill(0);
    words.fill("");
    $("#words").innerHTML = "";
    $("#confirm-fields").innerHTML = "";
    $("#done-lead").textContent = synced
      ? "Your old words no longer work. Your other Chrome browsers pick up the new setup key and ask only for your password."
      : "Your old words no longer work. Other browsers will ask you to set them up again: use the new words, or approve them from this browser.";
    transition(() => show("done"));
  } catch (e) {
    button.disabled = false;
    button.textContent = "Replace the phrase";
    if (e instanceof WrongPassword) return void fieldError(master, "That isn't your master password.").focus();
    console.error("rotation failed", e);
    $("#rotate-error").textContent =
      e instanceof UnreadableItems
        ? "Some items on the server can't be read with your current key, so they can't be carried over. Nothing was changed."
        : e instanceof ApiError && e.status === 409
          ? "Another browser keeps changing your vault. Close it and try again. Nothing was changed."
          : e instanceof ApiError && e.status === 429
            ? `Too many tries. Wait ${e.retryAfter} seconds.`
            : e instanceof TypeError
              ? "Can't reach the server. Nothing was changed."
              : "Something went wrong. Nothing was changed.";
    $("#rotate-error").hidden = false;
  }
});

onReveal();
whenUnlockChanges(start);
await start();
