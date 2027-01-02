// Show the recovery phrase, in a full tab (spec 4.11): after the master password, for 60 seconds.
import { fromBase64Url } from "@password-manager/sdk/bytes";
import { vaultKeyToMnemonic } from "@password-manager/sdk/key";
import { ApiError, post } from "./api";
import { WrongPassword, getUnlocked, login } from "./session";
import { getSetupKey } from "./storage";
import { $, PADLOCK, clearError, drawCells, esc, fieldError, onReveal, whenUnlockChanges } from "./ui";
import { unlockHere } from "./unlock-here";

const SHOWN_FOR = 60; // seconds
const body = $("#body");
let hideTimer: ReturnType<typeof setInterval> | undefined;
function headline(title: string, lead: string) {
  $("#title").textContent = title;
  $("#lead").textContent = lead;
  $("#announce").textContent = title;
}

async function start() {
  clearInterval(hideTimer);
  const u = await getUnlocked();
  if (!u) {
    headline("Locked.", await unlockHere(body));
    return;
  }
  headline("Recovery phrase.", "The 24 words that open your vault if you forget the master password. Check them against your paper copy.");
  body.innerHTML = `
    <form class="form" id="phrase-form" novalidate>
      <div class="field-group">
        <label for="master">Master password</label>
        <div class="with-toggle">
          <input id="master" type="password" autocomplete="current-password" aria-describedby="master-error master-hint">
          <button class="btn ghost small" type="button" data-reveal="master" aria-pressed="false">Show</button>
        </div>
        <p class="error" id="master-error" hidden></p>
        <p class="hint" id="master-hint">Asked again because the words open everything. They show for ${SHOWN_FOR} seconds.</p>
      </div>
      <p class="error" id="phrase-error" role="alert" hidden></p>
      <div class="actions"><button class="btn" id="go">Show the words</button></div>
    </form>`;
  const master = $<HTMLInputElement>("#master");
  master.addEventListener("input", () => clearError(master));
  master.focus();

  $("#phrase-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    $("#phrase-error").hidden = true;
    if (!master.value) return void fieldError(master, "Enter your master password.").focus();
    const button = $<HTMLButtonElement>("#go");
    button.disabled = true;
    button.textContent = "Checking…";
    try {
      // a fresh login proves the password and counts toward the throttle; its session isn't kept
      const check = await login(master.value, (await getSetupKey())!);
      await post("/logout", {}, check.token).catch(() => {});
      master.value = "";
      const now = await getUnlocked();
      if (!now) return void start();
      const vk = fromBase64Url(now.vk);
      const words = vaultKeyToMnemonic(vk).split(" ");
      vk.fill(0);
      // no copy button: clipboard managers keep history
      body.innerHTML = `
        <ol class="words" id="words">${words.map((w, n) => `<li style="--n:${n}">${esc(w)}</li>`).join("")}</ol>
        <p class="hint">Keep them on paper or metal, offline. Never in a photo, a file or an email.</p>
        <div class="actions"><button class="btn" type="button" id="hide">Hide now</button><span class="hint" id="left"></span></div>`;
      words.fill("");
      let left = SHOWN_FOR;
      const tick = () => ($("#left").textContent = `Hiding in ${left} s`);
      tick();
      hideTimer = setInterval(() => (--left > 0 ? tick() : start()), 1000);
      $("#hide").addEventListener("click", () => void start());
      headline("Recovery phrase.", "Check each word against your paper copy.");
    } catch (e) {
      button.disabled = false;
      button.textContent = "Show the words";
      if (e instanceof WrongPassword) return void fieldError(master, "That isn't your master password.").focus();
      console.error("show phrase failed", e);
      $("#phrase-error").textContent =
        e instanceof ApiError && e.status === 429
          ? `Too many tries. Wait ${e.retryAfter} seconds.`
          : e instanceof TypeError
            ? "Can't reach the server to check your password."
            : "Something went wrong. Try again.";
      $("#phrase-error").hidden = false;
    }
  });
}

onReveal();
whenUnlockChanges(start);
drawCells($("#art"), PADLOCK);
await start();
