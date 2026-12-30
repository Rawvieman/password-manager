// ponytail: placeholder popup until step 4c brings in the two-column design
import { API } from "./api";
import { getSetupKey } from "./storage";
import { $ } from "./ui";

const key = await getSetupKey();
if (key) {
  $("#account").textContent = `Account: ${key.email}. Unlock comes in step 4c.`;
  $("#account").hidden = false;
} else {
  $("#setup").hidden = false;
  $("#setup").addEventListener("click", () => chrome.tabs.create({ url: chrome.runtime.getURL("setup.html") }));
}

try {
  const res = await fetch(`${API}/health`);
  $("#status").textContent = res.ok ? `Server: ${await res.text()}` : `Server error ${res.status}`;
} catch {
  $("#status").textContent = "Can't reach the server. Is `just dev` running?";
}
