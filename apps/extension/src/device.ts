// A browser with no setup key yet (spec Section 4.3): the recovery phrase or a pasted setup key,
// plus the master password, then a normal unlock. A wrong secret fails exactly like a wrong password.
import { fromBase64Url, toBase64Url } from "@password-manager/sdk/bytes";
import { deriveAccountSecret, mnemonicToVaultKey } from "@password-manager/sdk/key";
import { ApiError, post, serverUrl } from "./api";
import { chooseServer } from "./server";
import { pairFromNewDevice } from "./pairing";
import { WrongPassword, unlock } from "./session";
import { saveSetupKey, type SetupKey } from "./storage";
import { $, PADLOCK, clearError, drawCells, fieldError, transition } from "./ui";

const input = (id: string) => $<HTMLInputElement>(`#${id}`);
const method = () => $<HTMLInputElement>('input[name="method"]:checked').value;

$("#device-form").addEventListener("change", (e) => {
  $("#pair-group").hidden = method() !== "pair";
  $("#phrase-group").hidden = method() !== "phrase";
  $("#setupkey-group").hidden = method() !== "key";
  if ((e.target as HTMLInputElement).name === "method") stopPairing();
});

// ---- approving from a signed-in browser ----------------------------------------

let paired: { accountSecret: Uint8Array; vkEpoch: number; email: string } | undefined;
let pairing: AbortController | undefined;
const pairStatus = (text: string) => ($("#pair-status").textContent = text);
function stopPairing() {
  pairing?.abort();
  pairing = undefined;
  paired?.accountSecret.fill(0);
  paired = undefined;
  $("#pair-code").hidden = true;
  $("#pair-btn").hidden = false;
  pairStatus("");
}
input("email").addEventListener("input", stopPairing); // the approval is for one email, on one server
input("server").addEventListener("input", stopPairing);

$("#pair-btn").addEventListener("click", async () => {
  const email = input("email").value.trim().toLowerCase();
  clearError(input("email"));
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return void fieldError(input("email"), "Enter your email first.").focus();
  clearError(input("server"));
  if (!(await chooseServer(input("server")))) return;
  stopPairing();
  const run = (pairing = new AbortController());
  $("#pair-btn").hidden = true;
  pairStatus("Asking…");
  try {
    const got = await pairFromNewDevice(email, (u) => {
      if (u.step === "waiting") pairStatus("Open the extension on a browser where you're signed in. It will ask for a code.");
      else {
        $("#pair-code").textContent = `${u.code.slice(0, 3)} ${u.code.slice(3)}`;
        $("#pair-code").hidden = false;
        pairStatus("Type this code into your other browser.");
      }
    }, run.signal);
    paired = { ...got, email };
    $("#pair-code").hidden = true;
    pairStatus("Approved. Enter your master password to finish.");
    input("password").focus();
  } catch (e) {
    if (run.signal.aborted) return;
    $("#pair-code").hidden = true;
    $("#pair-btn").hidden = false;
    $("#pair-btn").textContent = "Ask again";
    pairStatus(
      e instanceof ApiError && e.status === 429
        ? `Too many requests. Try again in ${Math.ceil((e.retryAfter || 3600) / 60)} minutes.`
        : (e as Error).message === "cancelled"
          ? "Not approved: the code was wrong, the request was turned down, or it took over 10 minutes."
          : e instanceof TypeError
            ? "Can't reach the server. Check your connection and try again."
            : "Something went wrong. Try again.",
    );
  }
});

/** The account secret from what the user typed, or an error message for the field. */
function secretFrom(): Uint8Array | string {
  if (method() === "pair") return paired ? paired.accountSecret.slice() : "Approve this browser from your other one first.";
  if (method() === "key") {
    try {
      const bytes = fromBase64Url(input("setupkey").value.trim());
      if (bytes.length === 32) return bytes;
    } catch {
      // not base64url
    }
    return "That isn't a setup key. Copy it again from Settings on your other browser.";
  }
  // forgive numbering, commas and capitals from however the words were written down
  const words = $<HTMLTextAreaElement>("#phrase").value.toLowerCase().replace(/[^a-z\s]/g, " ").trim().split(/\s+/).filter(Boolean);
  if (words.length !== 24) return `Enter all 24 words. That's ${words.length}.`;
  try {
    const vk = mnemonicToVaultKey(words.join(" "));
    const secret = deriveAccountSecret(vk);
    vk.fill(0); // only the account secret is kept; the phrase is the whole vault key
    return secret;
  } catch {
    return "Those words aren't a valid recovery phrase. Check the spelling and the order.";
  }
}

$("#device-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const email = input("email").value.trim().toLowerCase();
  const fields = [input("email"), $("#phrase"), input("setupkey"), input("password"), input("server")];
  fields.forEach(clearError);
  $("#device-error").hidden = true;

  const invalid: HTMLElement[] = [];
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) invalid.push(fieldError(input("email"), "Enter an email address, like name@example.com."));
  const secret = secretFrom();
  if (typeof secret === "string") invalid.push(fieldError(method() === "pair" ? $("#pair-btn") : method() === "key" ? input("setupkey") : $("#phrase"), secret));
  if (!input("password").value) invalid.push(fieldError(input("password"), "Enter your master password."));
  if (invalid.length || typeof secret === "string") return invalid[0].focus();
  if (!(await chooseServer(input("server")))) return;

  const button = $<HTMLButtonElement>("#device-btn");
  button.disabled = true;
  button.textContent = "Checking…";
  try {
    const { vk_epoch } = method() === "pair" && paired ? { vk_epoch: paired.vkEpoch } : await post<{ vk_epoch: number }>("/pre-login", { email });
    const key: SetupKey = { email, accountSecret: toBase64Url(secret), vkEpoch: vk_epoch, server: await serverUrl() };
    await unlock(input("password").value, key);
    await saveSetupKey(key, input("sync").checked);
    input("password").value = "";
    $<HTMLTextAreaElement>("#phrase").value = "";
    input("setupkey").value = "";
    transition(() => {
      for (const view of document.querySelectorAll<HTMLElement>(".step-view")) view.hidden = view.id !== "s-done";
      drawCells($("#art-done"), PADLOCK);
      $("#s-done h1").focus();
    });
  } catch (e) {
    button.disabled = false;
    button.textContent = "Set up this browser";
    if (e instanceof WrongPassword) {
      return void fieldError(input("password"), method() === "pair" ? "That isn't the master password for this account." : `Those don't match an account. Check the email, the password and the ${method() === "key" ? "setup key" : "words"}.`).focus();
    }
    console.error("set up failed", e);
    $("#device-error").innerHTML = `<svg aria-hidden="true"><use href="#i-alert"/></svg><span>${
      e instanceof ApiError && e.status === 429
        ? `Too many tries. Wait ${e.retryAfter || "a few"} seconds and try again.`
        : e instanceof TypeError
          ? "Can't reach the server. Check your connection and try again."
          : "Something went wrong. Try again in a moment."
    }</span>`;
    $("#device-error").hidden = false;
  } finally {
    secret.fill(0);
  }
});

document.addEventListener("click", (event) => {
  const el = (event.target as Element).closest<HTMLButtonElement>("button");
  if (el?.dataset.reveal) {
    const field = input(el.dataset.reveal);
    const shown = field.type === "password";
    field.type = shown ? "text" : "password";
    el.setAttribute("aria-pressed", String(shown));
    el.textContent = shown ? "Hide" : "Show";
  } else if (el?.id === "close") window.close();
});

drawCells($("#art-device"), PADLOCK);
input("email").focus();
