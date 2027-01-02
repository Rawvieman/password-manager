// Unlocking on a full-tab page, so a tab left open past the idle lock carries on where it was.
// The page re-renders itself when the session appears (whenUnlockChanges / onChanged).
import { ApiError } from "./api";
import { getSetupKey } from "./storage";
import { $, clearError, esc, fieldError } from "./ui";

/** Puts an unlock form (or, with no account here, the ways to get one) into `into`. Returns the lead text for the page's panel. */
export async function unlockHere(into: HTMLElement): Promise<string> {
  const key = await getSetupKey();
  if (!key) {
    into.innerHTML = `<p class="links"><a class="btn" href="setup.html">Create an account</a> <a class="link" href="device.html">I already have an account</a></p>`;
    return "No account on this browser yet.";
  }
  into.innerHTML = `
    <form class="form" id="uh-form" novalidate>
      <input type="email" autocomplete="username" value="${esc(key.email)}" hidden readonly>
      <div class="field-group">
        <label for="uh-password">Master password</label>
        <div class="with-toggle">
          <input id="uh-password" type="password" autocomplete="current-password" aria-describedby="uh-password-error">
          <button class="btn ghost small" type="button" id="uh-show" aria-pressed="false">Show</button>
        </div>
        <p class="error" id="uh-password-error" hidden></p>
      </div>
      <div class="actions"><button class="btn" id="uh-btn">Unlock</button></div>
    </form>`;
  const pw = $<HTMLInputElement>("#uh-password"), btn = $<HTMLButtonElement>("#uh-btn");
  $("#uh-show").addEventListener("click", (e) => {
    const shown = pw.type === "password";
    pw.type = shown ? "text" : "password";
    (e.currentTarget as HTMLElement).setAttribute("aria-pressed", String(shown));
    (e.currentTarget as HTMLElement).textContent = shown ? "Hide" : "Show";
  });
  $("#uh-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!pw.value) return void fieldError(pw, "Enter your master password.").focus();
    clearError(pw);
    btn.disabled = true;
    btn.textContent = "Unlocking…";
    try {
      const { unlock } = await import("./session"); // OPAQUE only loads when it's needed
      await unlock(pw.value, key);
      pw.value = "";
    } catch (e) {
      const { WrongPassword, NeedsSetup } = await import("./session");
      btn.disabled = false;
      btn.textContent = "Unlock";
      if (!(e instanceof WrongPassword)) console.error(e);
      fieldError(
        pw,
        e instanceof WrongPassword
          ? "That password didn't unlock the vault. Check Caps Lock and try again."
          : e instanceof NeedsSetup
            ? "Your recovery phrase was replaced on another browser. Set up this browser again, with the new words or from that browser."
            : e instanceof ApiError && e.status === 429
              ? `Too many tries. Wait ${e.retryAfter || "a few"} seconds and try again.`
              : e instanceof TypeError
                ? "Can't reach the server. Check your connection and try again."
                : "Couldn't unlock. Try again in a moment.",
      ).focus();
    }
  });
  pw.focus();
  return `Enter the master password for ${key.email} to carry on.`;
}
