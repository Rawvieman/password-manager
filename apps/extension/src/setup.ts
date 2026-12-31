// Registration, spec Section 4.1. Runs in a full tab: a popup would close and lose vk.
import { toBase64Url } from "@password-manager/sdk/bytes";
import { newVault, register, type NewVault } from "./account";
import { ApiError, serverUrl } from "./api";
import { chooseServer } from "./server";
import { saveSetupKey } from "./storage";
import { $, PADLOCK, clearError, drawCells, esc, fieldError, transition } from "./ui";

let vault: NewVault | null = newVault();
let words = vault.mnemonic.split(" ");
let positions: number[] = []; // the three words to type back
let confirmed = false; // the paper has been checked; going back to fix the email skips it

const STEPS: Record<string, number> = { account: 1, phrase: 2, confirm: 3 };
const WORD_GRID = ["######", "######", "######", "######"];

function drawArt(name: string) {
  if (name === "account") drawCells($("#art-account"), PADLOCK);
  if (name === "phrase") drawCells($("#art-phrase"), WORD_GRID, { numbers: true });
  if (name === "confirm") {
    const asked = WORD_GRID.map((row, r) => [...row].map((_, c) => (positions.includes(r * 6 + c) ? "#" : ".")).join(""));
    drawCells($("#art-confirm"), asked, { numbers: true });
  }
  if (name === "done") drawCells($("#art-done"), PADLOCK);
}

function show(name: string) {
  for (const view of document.querySelectorAll<HTMLElement>(".step-view")) view.hidden = view.id !== `s-${name}`;
  drawArt(name);
  $("#step").textContent = STEPS[name] ? `Step ${STEPS[name]} of 3` : "Done";
  window.scrollTo(0, 0);
  $(`#s-${name} h1`).focus();
}

const email = () => $<HTMLInputElement>("#email").value.trim().toLowerCase();
const password = () => $<HTMLInputElement>("#password").value;

// 1. account
$("#account-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const fields = ["#email", "#password", "#confirm", "#server"].map((s) => $<HTMLInputElement>(s));
  const [emailInput, passwordInput, confirmInput] = fields;
  fields.forEach(clearError);

  const invalid: HTMLElement[] = [];
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email())) invalid.push(fieldError(emailInput, "Enter an email address, like name@example.com."));
  if (passwordInput.value.length < 12) invalid.push(fieldError(passwordInput, "Use at least 12 characters."));
  else if (confirmInput.value !== passwordInput.value) invalid.push(fieldError(confirmInput, "This doesn't match the password above."));
  if (invalid.length) return invalid[0].focus();
  if (!(await chooseServer(fields[3]))) return;

  if (confirmed) return create(); // back here only to change the email after a 409
  $("#words").innerHTML = words.map((w, n) => `<li style="--n:${n}">${esc(w)}</li>`).join("");
  transition(() => show("phrase"));
});

// 3. confirm: three random positions, in order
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

$("#confirm-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const invalid: HTMLElement[] = [];
  for (const p of positions) {
    const input = $<HTMLInputElement>(`#w${p}`);
    clearError(input);
    if (input.value.trim().toLowerCase() !== words[p]) invalid.push(fieldError(input, `That isn't word ${p + 1}. Check your paper.`));
  }
  if (invalid.length) return invalid[0].focus();
  confirmed = true;
  create();
});

// 4. register with the server, then keep the setup key
async function create() {
  const button = $<HTMLButtonElement>("#create-btn");
  const error = $("#create-error");
  error.hidden = true;
  button.disabled = true;
  button.textContent = "Creating your vault…";
  try {
    const accountSecret = await register(email(), password(), vault!);
    await saveSetupKey({ email: email(), accountSecret: toBase64Url(accountSecret), vkEpoch: 0, server: await serverUrl() }, $<HTMLInputElement>("#sync").checked);
    // the words and vk are no longer needed on this page (spec 4.1 step 1)
    accountSecret.fill(0);
    vault!.vk.fill(0);
    vault = null;
    words = [];
    $("#words").innerHTML = "";
    $("#confirm-fields").innerHTML = "";
    transition(() => show("done"));
  } catch (e) {
    button.disabled = false;
    button.textContent = "Create my vault";
    if (e instanceof ApiError && e.status === 409) {
      // vk doesn't depend on the email, so the words already written down stay valid
      transition(() => show("account"));
      fieldError($("#email"), "There's already an account with this email. Use another one; your recovery phrase stays the same.").focus();
      return;
    }
    console.error("create vault failed", e);
    const message =
      e instanceof ApiError
        ? `The server couldn't create your vault (error ${e.status}). Try again in a moment.`
        : e instanceof TypeError && /fetch/i.test(e.message)
          ? "Can't reach the server. Check your connection and try again."
          : `Something went wrong: ${e instanceof Error ? e.message : String(e)}`;
    error.innerHTML = `<svg aria-hidden="true"><use href="#i-alert"/></svg><span>${esc(message)}</span>`;
    error.hidden = false;
  }
}

document.addEventListener("click", (event) => {
  const el = (event.target as Element).closest<HTMLButtonElement>("button");
  if (!el) return;
  if (el.dataset.go === "confirm") {
    transition(() => {
      renderConfirm();
      show("confirm");
    });
  } else if (el.dataset.go) {
    transition(() => show(el.dataset.go!));
  } else if (el.dataset.reveal) {
    const input = $<HTMLInputElement>(`#${el.dataset.reveal}`);
    const shown = input.type === "password";
    input.type = shown ? "text" : "password";
    el.setAttribute("aria-pressed", String(shown));
    el.textContent = shown ? "Hide" : "Show";
  } else if (el.id === "close") {
    window.close();
  }
});

// a word you've got right turns its cell white
$("#confirm-fields").addEventListener("input", (event) => {
  const input = event.target as HTMLInputElement;
  const p = Number(input.id.slice(1));
  $("#art-confirm").querySelector(`[data-n="${p + 1}"]`)?.classList.toggle("ok", input.value.trim().toLowerCase() === words[p]);
});

drawArt("account");
$("#email").focus();
