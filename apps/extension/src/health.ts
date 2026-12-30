// Password health in a full tab: reused, easy-to-guess and old passwords, worked out on this device.
import { checkHealth } from "@password-manager/sdk/health";
import type { Item } from "@password-manager/sdk/item";
import { getUnlocked } from "./lock";
import { $, PADLOCK, drawCells, esc, whenUnlockChanges } from "./ui";
import { pull } from "./vault";

const body = $("#body");
const art = $("#art");
function headline(title: string, lead: string) {
  $("#title").textContent = title;
  $("#lead").textContent = lead;
  $("#announce").textContent = title;
}

async function start() {
  const u = await getUnlocked();
  if (!u) {
    headline("Password health.", "Unlock the extension first: click its icon in the toolbar. This page carries on once it's unlocked.");
    body.innerHTML = "";
    return drawCells(art, PADLOCK);
  }
  headline("Password health.", "Checking your passwords on this device…");
  const items = (await pull(u)).entries.map((e) => e.item).sort((a, b) => a.name.localeCompare(b.name));
  if (!items.length) {
    headline("Nothing to check yet.", "Add or import some logins, then come back.");
    return drawCells(art, PADLOCK);
  }
  const h = checkHealth(items);
  const bad = new Set([...h.reused.flat(), ...h.weak, ...h.old]);
  headline(
    bad.size ? `${bad.size} to fix.` : "All good.",
    `${items.length - bad.size} of ${items.length} logins look fine. Checked on this device; nothing is sent anywhere.`,
  );
  // one cell per login, lit when it's fine; a big vault gets the padlock instead
  const cols = Math.ceil(Math.sqrt(items.length));
  const cells = items.map((i) => (bad.has(i) ? "." : "#")).join("");
  drawCells(art, items.length > 64 ? PADLOCK : (cells.match(new RegExp(`.{1,${cols}}`, "g")) ?? []));
  // about as wide as the padlock's 7 columns, however many logins there are
  art.style.setProperty("--cell", `clamp(18px, min(${(2.4 * 7) / Math.min(cols, 7)}vw, ${(3.4 * 7) / Math.min(cols, 7)}vh), ${Math.min(96, (38 * 7) / cols)}px)`);

  const host = (i: Item) => {
    try {
      return new URL(i.urls[0]).host;
    } catch {
      return i.urls[0] ?? "";
    }
  };
  const rows = (list: Item[]) =>
    `<ul class="health-rows">${list
      .map((i) => {
        const open = /^https?:/.test(i.urls[0] ?? "") ? `<a class="link" href="${esc(i.urls[0])}" target="_blank" rel="noopener">Open site</a>` : "";
        return `<li><span class="text"><b>${esc(i.name)}</b><span class="muted">${esc(host(i) && host(i) !== i.name ? host(i) : i.username)}</span></span>${open}</li>`;
      })
      .join("")}</ul>`;
  // each problem is one line with a count; it opens to show the logins
  const issue = (title: string, why: string, count: number, inner: string) =>
    count
      ? `<details class="issue"><summary><span class="text"><b>${title}</b><span class="muted">${why}</span></span><span class="count">${count}</span></summary><div class="issue-body">${inner}</div></details>`
      : "";
  const names = (g: Item[]) => esc(g.slice(0, 3).map((i) => i.name).join(", ") + (g.length > 3 ? ` and ${g.length - 3} more` : ""));
  const reusedCount = h.reused.reduce((n, g) => n + g.length, 0);
  body.innerHTML = bad.size
    ? `<p class="note">Change a password on its site. When you sign in with the new one, the extension offers to update it here.</p>
      <div class="issues">
      ${issue("Reused", `${reusedCount} logins share ${h.reused.length} password${h.reused.length > 1 ? "s" : ""}`, reusedCount,
        h.reused
          .sort((a, b) => b.length - a.length)
          .map((g) => `<details class="issue sub"><summary><span class="text"><b>${g.length} logins, one password</b><span class="muted">${names(g)}</span></span></summary>${rows(g)}</details>`)
          .join(""))}
      ${issue("Easy to guess", "A common password, a pattern, or too short", h.weak.length, rows(h.weak))}
      ${issue("Old", "Not changed in over a year", h.old.length, rows(h.old))}
      </div>`
    : "";
}

whenUnlockChanges(start);
void start();
