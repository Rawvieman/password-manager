// Which device this is, for the server's list of signed-in devices (spec Section 4.4.2).

/** An id picked once per install, and a name like "Google Chrome on Windows". */
export async function thisDevice() {
  let { deviceId } = await chrome.storage.local.get("deviceId");
  if (typeof deviceId !== "string") {
    deviceId = crypto.randomUUID();
    await chrome.storage.local.set({ deviceId });
  }
  type Hints = { brands?: { brand: string }[]; platform?: string };
  const ua = (navigator as Navigator & { userAgentData?: Hints }).userAgentData;
  const brand = ua?.brands?.map((b) => b.brand).find((b) => !/Not.?A.?Brand|^Chromium$/i.test(b)) ?? "Chromium";
  return { device_id: deviceId as string, device_name: `${brand} on ${ua?.platform || "an unknown system"}`.slice(0, 64) };
}
