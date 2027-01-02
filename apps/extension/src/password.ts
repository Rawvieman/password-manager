// Master password change, in a full tab (spec 4.8).
import { changePassword } from "./account";
import { ApiError } from "./api";
import { WrongPassword, getUnlocked } from "./session";
import { getSetupKey } from "./storage";
import { $, PADLOCK, clearError, closeTab, drawCells, fieldError, onReveal, whenUnlockChanges } from "./ui";
import { unlockHere } from "./unlock-here";

const body = $("#body");
const input = (id: string) => $<HTMLInputElement>(`#${id}`);
function headline(title: string, lead: string) {
  $("#title").textContent = title;
  $("#lead").textContent = lead;
  $("#announce").textContent = title;
}
const field = (id: string, label: string, autocomplete: string, hint = "") => `
  <div class="field-group">
    <label for="${id}">${label}</label>
    <div class="with-toggle">
      <input id="${id}" type="password" autocomplete="${autocomplete}" aria-describedby="${id}-error${hint ? ` ${id}-hint` : ""}">
      <button class="btn ghost small" type="button" data-reveal="${id}" aria-pressed="false">Show</button>
    </div>
    <p class="error" id="${id}-error" hidden></p>
    ${hint ? `<p class="hint" id="${id}-hint">${hint}</p>` : ""}
  </div>`;

async function start() {
  const u = await getUnlocked();
  if (!u) {
    headline("Locked.", await unlockHere(body));
    return;
  }
  headline("Change master password.", "Your logins and recovery phrase stay the same. Other browsers sign in again with the new password.");
  body.innerHTML = `
    <form class="form" id="change-form" novalidate>
      ${field("current", "Current master password", "current-password")}
      ${field("next", "New master password", "new-password", "At least 12 characters. A few random words is easy to type and hard to guess.")}
      ${field("again", "Type the new password again", "new-password")}
      <p class="error" id="change-error" role="alert" hidden></p>
      <div class="actions"><button class="btn" id="go">Change password</button></div>
    </form>`;
  for (const id of ["current", "next", "again"]) input(id).addEventListener("input", () => clearError(input(id)));
  input("current").focus();

  $("#change-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    $("#change-error").hidden = true;
    const [current, next, again] = ["current", "next", "again"].map(input);
    if (!current.value) return void fieldError(current, "Enter your current master password.").focus();
    if (next.value.length < 12) return void fieldError(next, "Use at least 12 characters.").focus();
    if (next.value === current.value) return void fieldError(next, "That's the password you have now.").focus();
    if (again.value !== next.value) return void fieldError(again, "The two don't match.").focus();
    const button = $<HTMLButtonElement>("#go");
    button.disabled = true;
    button.textContent = "Changing…";
    try {
      const key = await getSetupKey();
      await changePassword(current.value, next.value, key!, u);
      for (const i of [current, next, again]) i.value = "";
      headline("Password changed.", "Use the new password from now on, on every browser. Your recovery phrase hasn't changed.");
      body.innerHTML = `<div class="actions"><button class="btn" type="button" id="close">Close this tab</button><a class="link" href="settings.html">Back to Settings</a></div>`;
      $("#close").addEventListener("click", () => void closeTab());
      $("#title").focus();
    } catch (e) {
      button.disabled = false;
      button.textContent = "Change password";
      if (e instanceof WrongPassword) return void fieldError(current, "That isn't your current master password.").focus();
      console.error("password change failed", e);
      $("#change-error").textContent =
        e instanceof ApiError && e.status === 429
          ? `Too many tries. Wait ${e.retryAfter} seconds.`
          : e instanceof ApiError && e.status === 401
            ? "Your session ended. Unlock again and retry."
            : e instanceof TypeError
              ? "Can't reach the server. Nothing was changed."
              : "Something went wrong. Nothing was changed.";
      $("#change-error").hidden = false;
    }
  });
}

onReveal();
whenUnlockChanges(start);
drawCells($("#art"), PADLOCK);
await start();
