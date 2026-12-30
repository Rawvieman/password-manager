// Export the vault, in a full tab. Decrypted here and written to a file the user downloads.
import { generatePassword } from "@password-manager/sdk/generate";
import { toCsv, toJson } from "@password-manager/sdk/transfer";
import * as openpgp from "openpgp";
import { post } from "./api";
import { WrongPassword, getUnlocked, login } from "./session";
import { getSetupKey } from "./storage";
import { $, PADLOCK, clearError, closeTab, drawCells, esc, fieldError, onReveal, whenUnlockChanges } from "./ui";
import { pull } from "./vault";

const body = $("#body");
const icon = (name: string) => `<svg aria-hidden="true"><use href="#i-${name}"/></svg>`;
const input = (id: string) => $<HTMLInputElement>(`#${id}`);
function headline(title: string, lead: string) {
  $("#title").textContent = title;
  $("#lead").textContent = lead;
  $("#announce").textContent = title;
}
const HINTS: Record<string, string> = {
  pgp: "Locked with a passphrase (OpenPGP). Safe to keep as a backup. Opens here, in Proton Pass and with gpg.",
  csv: "Opens in other password managers and spreadsheets. Not encrypted.",
  json: "Keeps notes and when each login changed. For scripts. Not encrypted.",
};

async function start() {
  const u = await getUnlocked();
  if (!u) {
    headline("Export vault.", "Unlock the extension first: click its icon in the toolbar. This page carries on once it's unlocked.");
    body.innerHTML = "";
    return;
  }
  const items = (await pull(u)).entries.map((e) => e.item).sort((a, b) => a.name.localeCompare(b.name));
  const n = items.length;
  headline("Export vault.", `${n} ${n === 1 ? "login" : "logins"}, decrypted on this device into a file you download.`);
  body.innerHTML = `
    <form class="form" id="export-form" novalidate>
      <div class="field-group">
        <span class="label-text" id="format-label">Format</span>
        <div class="segmented" role="radiogroup" aria-labelledby="format-label">
          <label><input type="radio" name="format" value="pgp" checked><span>Encrypted</span></label>
          <label><input type="radio" name="format" value="csv"><span>CSV</span></label>
          <label><input type="radio" name="format" value="json"><span>JSON</span></label>
        </div>
        <p class="hint" id="format-hint"></p>
      </div>
      <div class="warn" id="plain-warn" hidden>${icon("alert")}<p><b>The file won't be encrypted.</b> Anyone who opens it can read all ${n} passwords. Use it only to move to another app, and delete it afterwards.</p></div>
      <div class="field-group" id="pass-group">
        <label for="pass">Passphrase for the file</label>
        <div class="with-toggle">
          <input id="pass" type="password" autocomplete="new-password" aria-describedby="pass-error pass-hint">
          <button class="btn ghost small" type="button" data-reveal="pass" aria-pressed="false">Show</button>
          <button class="btn ghost small" type="button" id="suggest">Suggest one</button>
        </div>
        <p class="error" id="pass-error" hidden></p>
        <p class="hint" id="pass-hint">At least 16 characters. Write it down: without it the file can't be opened, and nobody can recover it.</p>
      </div>
      <div class="field-group">
        <label for="master">Master password</label>
        <div class="with-toggle">
          <input id="master" type="password" autocomplete="current-password" aria-describedby="master-error master-hint">
          <button class="btn ghost small" type="button" data-reveal="master" aria-pressed="false">Show</button>
        </div>
        <p class="error" id="master-error" hidden></p>
        <p class="hint" id="master-hint">Asked again because the file holds every password.</p>
      </div>
      <p class="error" id="export-error" role="alert" hidden></p>
      <div class="actions"><button class="btn" id="go" ${n ? "" : "disabled"}>Export ${n} ${n === 1 ? "login" : "logins"}</button></div>
    </form>`;
  const form = $<HTMLFormElement>("#export-form");
  const format = () => (form.elements.namedItem("format") as RadioNodeList).value;
  const changed = () => {
    $("#format-hint").textContent = HINTS[format()];
    $("#pass-group").hidden = format() !== "pgp";
    $("#plain-warn").hidden = format() === "pgp";
  };
  form.addEventListener("change", changed);
  changed();
  for (const id of ["pass", "master"]) input(id).addEventListener("input", () => clearError(input(id)));
  $("#suggest").addEventListener("click", () => {
    const { password } = generatePassword({ length: 24, upper: true, digits: true, symbols: false, avoidSimilar: true });
    input("pass").value = password.match(/.{4}/g)!.join("-"); // about 135 bits, in groups to copy onto paper
    input("pass").type = "text";
    const show = $('[data-reveal="pass"]');
    show.textContent = "Hide";
    show.setAttribute("aria-pressed", "true");
    clearError(input("pass"));
  });

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    $("#export-error").hidden = true;
    const pass = input("pass");
    const master = input("master");
    if (format() === "pgp" && pass.value.length < 16)
      return void fieldError(pass, pass.value ? "Use at least 16 characters, or press Suggest one." : "Choose a passphrase for the file.").focus();
    if (!master.value) return void fieldError(master, "Enter your master password.").focus();
    const button = $<HTMLButtonElement>("#go");
    button.disabled = true;
    button.textContent = "Checking…";
    try {
      const key = await getSetupKey();
      const check = await login(master.value, key!); // a fresh login proves the password; its session isn't kept
      await post("/logout", {}, check.token).catch(() => {});
      let text = format() === "csv" ? toCsv(items) : toJson(items);
      if (format() === "pgp") {
        button.textContent = "Encrypting…";
        // ponytail: OpenPGP's default passphrase stretching, because GnuPG can't read Argon2 yet; the 16-character minimum carries the strength
        text = await openpgp.encrypt({ message: await openpgp.createMessage({ text }), passwords: [pass.value] });
      }
      const name = `vault-export-${new Date().toISOString().slice(0, 10)}.${format()}`;
      const a = Object.assign(document.createElement("a"), { href: URL.createObjectURL(new Blob([text], { type: "application/octet-stream" })), download: name });
      a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 1000);
      headline(`Exported ${n}.`, `Saved as ${name} in your downloads.`);
      body.innerHTML =
        format() === "pgp"
          ? `<p class="note">${icon("lock")}Encrypted with your passphrase. Keep the passphrase somewhere other than the file.</p>`
          : `<div class="warn">${icon("alert")}<p><b>Keep ${esc(name)} safe.</b> It holds your passwords in plain text. Delete it, and empty the trash or recycle bin, once you've imported it elsewhere.</p></div>`;
      body.insertAdjacentHTML("beforeend", `<div class="actions"><button class="btn" type="button" id="close">Close this tab</button><a class="link" href="settings.html">Back to Settings</a></div>`);
      $("#close").addEventListener("click", () => void closeTab());
      $("#title").focus();
    } catch (e) {
      button.disabled = false;
      button.textContent = `Export ${n} ${n === 1 ? "login" : "logins"}`;
      if (e instanceof WrongPassword) return void fieldError(master, "That isn't your master password.").focus();
      console.error("export failed", e);
      $("#export-error").textContent = e instanceof TypeError ? "Can't reach the server to check your password." : "Something went wrong. Try again.";
      $("#export-error").hidden = false;
    }
  });
}

onReveal();
whenUnlockChanges(start);
drawCells($("#art"), PADLOCK);
await start();
