const serverInput = document.getElementById("server");
const taskIdInput = document.getElementById("taskId");
const connectBtn = document.getElementById("connect");
const captureBtn = document.getElementById("capture");
const statusEl = document.getElementById("status");
const tokenInput = document.getElementById("token");
const startBtn = document.getElementById("start");

chrome.storage.local.get(["deadfallServer", "deadfallTaskId", "serverUrl", "token"], (data) => {
  serverInput.value = data.serverUrl || data.deadfallServer || "";
  if (data.deadfallTaskId) taskIdInput.value = data.deadfallTaskId;
  tokenInput.value = data.token || "";
  if (serverInput.value && tokenInput.value) captureBtn.disabled = startBtn.disabled = false;
});

function setStatus(msg, cls) {
  statusEl.textContent = msg;
  statusEl.className = cls || "";
}

connectBtn.addEventListener("click", async () => {
  const server = serverInput.value.replace(/\/+$/, "");
  const token = tokenInput.value.trim();
  if (!server || !token) return setStatus("Enter a server URL and API token.", "error");

  setStatus("Connecting...");
  try {
    const res = await fetch(`${server}/api/tasks`, { headers: { Authorization: `Bearer ${token}` } });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    await chrome.storage.local.set({ deadfallServer: server, serverUrl: server, token, deadfallTaskId: taskIdInput.value });
    captureBtn.disabled = startBtn.disabled = false;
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
      { action: "capture", url: tab.url, server, taskId, token: tokenInput.value.trim() },
      (resp) => {
        if (resp?.ok) setStatus("Session captured.", "connected");
        else setStatus(`Capture failed: ${resp?.error || "unknown"}`, "error");
      }
    );
  } catch (e) {
    setStatus(`Error: ${e.message}`, "error");
  }
});

async function trafficAction(type) {
  if (type === "start") {
    await chrome.storage.local.set({
      serverUrl: serverInput.value.replace(/\/+$/, ""), token: tokenInput.value.trim(),
      deadfallTaskId: taskIdInput.value,
    });
  }
  const response = await chrome.runtime.sendMessage({ type });
  if (response?.error) setStatus(response.error, "error");
  await refreshTraffic();
}
async function refreshTraffic() {
  const state = await chrome.runtime.sendMessage({ type: "getState" });
  document.getElementById("trafficState").textContent =
    `${state.capturing ? "Recording" : "Stopped"} · ${state.ingested || 0} saved · ${state.queued || 0} queued · ${state.failed || 0} failed`;
  if (state.lastError) setStatus(state.lastError, "error");
}
startBtn.addEventListener("click", () => trafficAction("start").catch(e => setStatus(e.message, "error")));
document.getElementById("stop").addEventListener("click", () => trafficAction("stop").catch(e => setStatus(e.message, "error")));
document.getElementById("flush").addEventListener("click", () => trafficAction("flushNow").catch(e => setStatus(e.message, "error")));
refreshTraffic().catch(e => setStatus(e.message, "error"));
setInterval(() => refreshTraffic().catch(() => {}), 1000);
