// Forgot the master password (spec 4.9): the 24 words set a new one, in a full tab.
import { mnemonicToVaultKey } from "@password-manager/sdk/key";
import { WrongPhrase, recoverAccount } from "./account";
import { ApiError } from "./api";
import { chooseServer } from "./server";
import { unlock } from "./session";
import { getSetupKey, saveSetupKey } from "./storage";
import { $, PADLOCK, clearError, closeTab, drawCells, fieldError, onReveal, transition } from "./ui";

const input = (id: string) => $<HTMLInputElement>(`#${id}`);
const phrase = $<HTMLTextAreaElement>("#phrase");
const fields = [input("email"), phrase, input("password"), input("confirm"), input("server")];
for (const f of fields) f.addEventListener("input", () => clearError(f));

$("#recover-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  fields.forEach(clearError);
  $("#recover-error").hidden = true;
  const email = input("email").value.trim().toLowerCase();
  // words copied off paper: any case, numbered, on separate lines
  const words = phrase.value.toLowerCase().replace(/[^a-z\s]/g, " ").trim().split(/\s+/).filter(Boolean);
  const invalid: HTMLElement[] = [];
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) invalid.push(fieldError(input("email"), "Enter an email address, like name@example.com."));
  let vk: Uint8Array | undefined;
  if (words.length !== 24) invalid.push(fieldError(phrase, `Enter all 24 words. That's ${words.length}.`));
  else {
    try {
      vk = mnemonicToVaultKey(words.join(" "));
    } catch {
      invalid.push(fieldError(phrase, "Those words aren't a valid recovery phrase. Check the spelling and the order."));
    }
  }
  if (input("password").value.length < 12) invalid.push(fieldError(input("password"), "Use at least 12 characters."));
  else if (input("confirm").value !== input("password").value) invalid.push(fieldError(input("confirm"), "The two don't match."));
  if (invalid.length || !vk) return invalid[0].focus();
  if (!(await chooseServer(input("server")))) return vk.fill(0);

  const button = $<HTMLButtonElement>("#recover-btn");
  button.disabled = true;
  button.textContent = "Resetting…";
  try {
    const key = await recoverAccount(email, vk, input("password").value);
    await saveSetupKey(key, input("sync").checked);
    await unlock(input("password").value, key);
    for (const f of [phrase, input("password"), input("confirm")]) f.value = "";
    transition(() => {
      for (const view of document.querySelectorAll<HTMLElement>(".step-view")) view.hidden = view.id !== "s-done";
      drawCells($("#art-done"), PADLOCK);
      $("#s-done h1").focus();
    });
  } catch (e) {
    button.disabled = false;
    button.textContent = "Reset password";
    if (e instanceof WrongPhrase) return void fieldError(phrase, "Those words don't match this account. Check the email, and that it's the latest phrase.").focus();
    console.error("recovery failed", e);
    $("#recover-error").textContent =
      e instanceof ApiError && e.status === 429
        ? `Too many tries. Wait ${Math.ceil(e.retryAfter / 60)} minutes and try again.`
        : e instanceof TypeError
          ? "Can't reach the server. Nothing was changed."
          : "Something went wrong. Try again in a moment.";
    $("#recover-error").hidden = false;
  } finally {
    vk.fill(0);
  }
});

$("#close").addEventListener("click", () => void closeTab());
onReveal();
drawCells($("#art-recover"), PADLOCK);
// this browser already knows the account: fill in what it can
const known = await getSetupKey();
if (known) {
  input("email").value = known.email;
  if (known.server) input("server").value = known.server;
}
(known ? phrase : input("email")).focus();
