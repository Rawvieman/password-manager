// A browser with no setup key yet (spec Section 4.3): the recovery phrase or a pasted setup key,
// plus the master password, then a normal unlock. A wrong secret fails exactly like a wrong password.
import { fromBase64Url, toBase64Url } from "@password-manager/sdk/bytes";
import { deriveAccountSecret, mnemonicToVaultKey } from "@password-manager/sdk/key";
import { ApiError, post } from "./api";
import { WrongPassword, unlock } from "./session";
import { saveSetupKey, type SetupKey } from "./storage";
import { $, PADLOCK, clearError, drawCells, fieldError, transition } from "./ui";

const input = (id: string) => $<HTMLInputElement>(`#${id}`);
const method = () => $<HTMLInputElement>('input[name="method"]:checked').value;

$("#device-form").addEventListener("change", () => {
  $("#phrase-group").hidden = method() !== "phrase";
  $("#setupkey-group").hidden = method() !== "key";
});

/** The account secret from what the user typed, or an error message for the field. */
function secretFrom(): Uint8Array | string {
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
  const fields = [input("email"), $("#phrase"), input("setupkey"), input("password")];
  fields.forEach(clearError);
  $("#device-error").hidden = true;

  const invalid: HTMLElement[] = [];
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) invalid.push(fieldError(input("email"), "Enter an email address, like name@example.com."));
  const secret = secretFrom();
  if (typeof secret === "string") invalid.push(fieldError(method() === "key" ? input("setupkey") : $("#phrase"), secret));
  if (!input("password").value) invalid.push(fieldError(input("password"), "Enter your master password."));
  if (invalid.length || typeof secret === "string") return invalid[0].focus();

  const button = $<HTMLButtonElement>("#device-btn");
  button.disabled = true;
  button.textContent = "Checking…";
  try {
    const { vk_epoch } = await post<{ vk_epoch: number }>("/pre-login", { email });
    const key: SetupKey = { email, accountSecret: toBase64Url(secret), vkEpoch: vk_epoch };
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
      return void fieldError(input("password"), `Those don't match an account. Check the email, the password and the ${method() === "key" ? "setup key" : "words"}.`).focus();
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
