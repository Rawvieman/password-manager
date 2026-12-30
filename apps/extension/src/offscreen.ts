// Opened by the service worker only to empty the clipboard; offscreen pages can't use navigator.clipboard.
document.addEventListener("copy", (e) => {
  e.clipboardData?.setData("text/plain", "");
  e.preventDefault();
});
document.execCommand("copy");
