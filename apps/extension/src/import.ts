// Import from another password manager's export, in a full tab. The file is read and parsed here;
// each login is encrypted before it's sent, like any other save.
import type { Item } from "@password-manager/sdk/item";
import { parseExport, type Login } from "@password-manager/sdk/transfer";
import * as openpgp from "openpgp";
import { ApiError } from "./api";
import { getUnlocked, type Unlocked } from "./lock";
import { $, PADLOCK, clearError, closeTab, drawCells, esc, fieldError, onReveal, whenUnlockChanges } from "./ui";
import { pull, save } from "./vault";

const body = $("#body");
const icon = (name: string) => `<svg aria-hidden="true"><use href="#i-${name}"/></svg>`;
function headline(title: string, lead: string) {
  $("#title").textContent = title;
  $("#lead").textContent = lead;
  $("#announce").textContent = title;
}
const again = `<button class="link" type="button" id="again">Choose another file</button>`;
// Proton Pass and others export a ZIP; there's no unzipping here
const zipped = (b: Uint8Array) => b[0] === 0x50 && b[1] === 0x4b && b[2] === 3 && b[3] === 4;
const ZIP = "It's a ZIP file. Unzip it, then choose the data.json or data.pgp inside.";
const sameLogin = (l: { url: string; username: string }) => `${l.url}|${l.username.toLowerCase()}`;

let session: Unlocked | undefined;

async function start() {
  session = await getUnlocked();
  if (!session) {
    headline("Import logins.", "Unlock the extension first: click its icon in the toolbar. This page carries on once it's unlocked.");
    body.innerHTML = "";
    return;
  }
  headline("Import logins.", "From Chrome, Bitwarden, 1Password, Proton Pass, LastPass or Firefox.");
  body.innerHTML = `
    <label class="drop" id="drop">
      <input type="file" id="file" accept=".csv,.json,.pgp,.gpg,.asc,text/csv,application/json">
      <span class="drop-icon" aria-hidden="true">${icon("plus")}</span>
      <b>Drop an export file here, or choose one</b>
      <span class="muted">CSV, JSON, or an encrypted .pgp file. Any CSV with name, url, username and password columns works too.</span>
    </label>
    <p class="note">${icon("lock")}The file is read on this device. Each login is encrypted before it leaves the browser.</p>`;
  const drop = $("#drop");
  $<HTMLInputElement>("#file").addEventListener("change", (e) => read((e.target as HTMLInputElement).files?.[0]));
  drop.addEventListener("dragover", (e) => (e.preventDefault(), drop.classList.add("over")));
  drop.addEventListener("dragleave", () => drop.classList.remove("over"));
  drop.addEventListener("drop", (e) => (e.preventDefault(), drop.classList.remove("over"), read(e.dataTransfer?.files[0])));
}

async function read(file?: File) {
  if (!file) return;
  if (file.size > 5 * 1024 * 1024) return failed(file.name, "It's over 5 MB. Export only your logins and try again.");
  const bytes = new Uint8Array(await file.arrayBuffer());
  const text = new TextDecoder().decode(bytes);
  if (zipped(bytes)) return failed(file.name, ZIP);
  if (text.startsWith("-----BEGIN PGP MESSAGE-----")) return askPassphrase(file.name, () => openpgp.readMessage({ armoredMessage: text }));
  if (/\.(pgp|gpg|asc)$/i.test(file.name)) return askPassphrase(file.name, () => openpgp.readMessage({ binaryMessage: bytes }));
  void preview(file.name, text);
}

function failed(name: string, why: string) {
  headline("Couldn't read it.", `${name}: ${why}`);
  body.innerHTML = `<div class="actions">${again}</div>`;
}

/** Whatever openpgp.decrypt takes: an armored or a binary message. */
type PgpMessage = Parameters<typeof openpgp.decrypt>[0]["message"];

function askPassphrase(name: string, message: () => Promise<PgpMessage>) {
  headline("Encrypted file.", `${name} is locked with OpenPGP. Enter the passphrase it was exported with.`);
  body.innerHTML = `
    <form class="form" id="pass-form" novalidate>
      <div class="field-group">
        <label for="pass">Passphrase</label>
        <div class="with-toggle">
          <input id="pass" type="password" autocomplete="off" aria-describedby="pass-error">
          <button class="btn ghost small" type="button" data-reveal="pass" aria-pressed="false">Show</button>
        </div>
        <p class="error" id="pass-error" hidden></p>
      </div>
      <div class="actions"><button class="btn" id="decrypt">Decrypt</button>${again}</div>
    </form>`;
  const pass = $<HTMLInputElement>("#pass");
  pass.addEventListener("input", () => clearError(pass));
  pass.focus();
  $("#pass-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!pass.value) return void fieldError(pass, "Enter the passphrase.");
    const button = $<HTMLButtonElement>("#decrypt");
    button.disabled = true;
    button.textContent = "Decrypting…";
    try {
      const { data } = await openpgp.decrypt({ message: await message(), passwords: [pass.value], format: "utf8" });
      if (zipped(new TextEncoder().encode(String(data).slice(0, 4)))) return failed(name, ZIP);
      void preview(name, String(data));
    } catch {
      button.disabled = false;
      button.textContent = "Decrypt";
      fieldError(pass, "That passphrase doesn't open this file.").focus();
    }
  });
}

async function preview(name: string, text: string) {
  let found: Login[];
  try {
    found = parseExport(name, text);
  } catch {
    return failed(name, "It isn't valid CSV or JSON.");
  }
  if (!found.length) return failed(name, "No logins in it. Check it has a header row with a password column.");
  const pulled = await pull(session!);
  const have = new Set(pulled.entries.map((e) => sameLogin({ url: e.item.urls[0] ?? "", username: e.item.username })));
  const ready = found.filter((l) => l.password && !have.has(sameLogin(l)));
  const why = (l: Login) => (!l.password ? "No password" : ready.includes(l) ? "" : "Already saved");
  headline(
    `${ready.length} new ${ready.length === 1 ? "login" : "logins"}.`,
    `Found ${found.length} in ${name}.` +
      (found.length - ready.length ? ` ${found.length - ready.length} will be skipped.` : ""),
  );
  body.innerHTML = `
    <ul class="import-rows">${[...found]
      .sort((a, b) => Number(!!why(a)) - Number(!!why(b)))
      .map((l) => `<li class="${why(l) ? "skip" : ""}"><span class="text"><b>${esc(l.name || "Untitled")}</b><span class="muted">${esc(l.username || l.url)}</span></span>${why(l) ? `<span class="why">${why(l)}</span>` : icon("check")}</li>`)
      .join("")}</ul>
    <div class="actions">
      <button class="btn" type="button" id="go" ${ready.length ? "" : "disabled"}>Import ${ready.length || ""} ${ready.length === 1 ? "login" : "logins"}</button>${again}
    </div>`;
  $("#go").addEventListener("click", () => run(name, ready));
}

async function run(name: string, ready: Login[]) {
  const button = $<HTMLButtonElement>("#go");
  button.disabled = true;
  let done = 0;
  let stopped = "";
  for (const l of ready) {
    button.textContent = `Importing ${done + 1} of ${ready.length}…`;
    const item: Item = { name: l.name, username: l.username, password: l.password, urls: l.url ? [l.url] : [], notes: l.notes, updated_at: Date.now() };
    try {
      await save(session!, null, item);
      done += 1;
    } catch (e) {
      stopped =
        e instanceof ApiError && e.status === 403 ? "Your vault is full: it holds up to 5,000 items, trash included."
        : e instanceof ApiError && e.status === 401 ? "The vault locked. Unlock it and import the rest."
        : e instanceof TypeError ? "The server couldn't be reached."
        : "Something went wrong.";
      break;
    }
  }
  headline(`Imported ${done}.`, stopped ? `${stopped} ${ready.length - done} weren't imported.` : "They're encrypted and syncing to your other browsers.");
  body.innerHTML = `
    <div class="warn">${icon("alert")}<p><b>Now delete ${esc(name)}.</b> ${/\.(pgp|gpg|asc)$/i.test(name) ? "It's encrypted, but you no longer need it." : "It holds your passwords in plain text. Empty your computer's trash or recycle bin too."}</p></div>
    <div class="actions"><button class="btn" type="button" id="close">Close this tab</button><a class="link" href="settings.html">Back to Settings</a><button class="link" type="button" id="again">Import another file</button></div>`;
  $("#title").focus();
}

document.addEventListener("click", (event) => {
  if ((event.target as Element).closest("#again")) void start();
  if ((event.target as Element).closest("#close")) void closeTab();
});
onReveal();
whenUnlockChanges(start);
drawCells($("#art"), PADLOCK);
await start();
