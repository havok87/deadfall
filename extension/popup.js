const serverInput = document.getElementById("server");
const taskIdInput = document.getElementById("taskId");
const connectBtn = document.getElementById("connect");
const captureBtn = document.getElementById("capture");
const statusEl = document.getElementById("status");

chrome.storage.local.get(["deadfallServer", "deadfallTaskId"], (data) => {
  if (data.deadfallServer) serverInput.value = data.deadfallServer;
  if (data.deadfallTaskId) taskIdInput.value = data.deadfallTaskId;
});

function setStatus(msg, cls) {
  statusEl.textContent = msg;
  statusEl.className = cls || "";
}

connectBtn.addEventListener("click", async () => {
  const server = serverInput.value.replace(/\/+$/, "");
  if (!server) return setStatus("Enter a server URL.", "error");

  setStatus("Connecting...");
  try {
    const res = await fetch(`${server}/api/health`);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    chrome.storage.local.set({ deadfallServer: server, deadfallTaskId: taskIdInput.value });
    captureBtn.disabled = false;
    setStatus("Connected.", "connected");
  } catch (e) {
    setStatus(`Connection failed: ${e.message}`, "error");
  }
});

captureBtn.addEventListener("click", async () => {
  const server = serverInput.value.replace(/\/+$/, "");
  const taskId = taskIdInput.value;
  if (!server || !taskId) return setStatus("Server and Task ID required.", "error");

  setStatus("Capturing...");
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!tab?.url) throw new Error("No active tab");
    chrome.runtime.sendMessage(
      { action: "capture", url: tab.url, server, taskId },
      (resp) => {
        if (resp?.ok) setStatus("Session captured.", "connected");
        else setStatus(`Capture failed: ${resp?.error || "unknown"}`, "error");
      }
    );
  } catch (e) {
    setStatus(`Error: ${e.message}`, "error");
  }
});
