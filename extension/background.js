// Manual tab traffic capture, alongside DEADFALL's cookie/session capture.
// Only the tab selected by Start is observed. Unsent data is held in memory.
const FLUSH_AT = 10, MAX_BODY = 256 * 1024, MAX_QUEUE = 200, MAX_PENDING = 2000;
const SKIP_MIME = ["image/", "font/", "audio/", "video/", "application/octet-stream"];
let session = {
  capturing: false, tabId: null, queue: [], requests: new Map(),
  ingested: 0, failed: 0, lastError: "", config: null,
};
let flushing = null;
const pendingBodies = new Set();

async function getConfig() {
  const data = await chrome.storage.local.get(["serverUrl", "token", "deadfallServer", "deadfallTaskId"]);
  return { serverUrl: (data.serverUrl || data.deadfallServer || "").replace(/\/+$/, ""),
    token: data.token || "", taskId: data.deadfallTaskId || "" };
}
function stateSnapshot() {
  return { capturing: session.capturing, tabId: session.tabId, ingested: session.ingested,
    failed: session.failed, queued: session.queue.length, lastError: session.lastError,
    taskId: session.config?.taskId || "" };
}
async function saveState() { await chrome.storage.session.set(stateSnapshot()); }
function headers(value) {
  const pairs = Array.isArray(value) ? value.map(h => [h.name, h.value]) : Object.entries(value || {});
  return Object.fromEntries(pairs.map(([key, val]) => [key.toLowerCase(), String(val)]));
}
function truncate(text) {
  let bytes = 0, end = 0;
  for (const char of text) {
    const point = char.codePointAt(0);
    const size = point < 128 ? 1 : point < 2048 ? 2 : point < 65536 ? 3 : 4;
    if (bytes + size > MAX_BODY) break;
    bytes += size;
    end += char.length;
  }
  return text.slice(0, end);
}
async function start() {
  if (session.capturing) return { ok: true };
  if (session.queue.length) {
    await flush();
    if (session.queue.length) return { ok: false, error: "Unsent traffic remains. Flush before starting another capture." };
  }
  const config = await getConfig();
  if (!config.serverUrl || !config.token) return { ok: false, error: "Set the DEADFALL URL and API token first." };
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (tab?.id == null) return { ok: false, error: "No active tab." };
  try {
    await chrome.debugger.attach({ tabId: tab.id }, "1.3");
    await chrome.debugger.sendCommand({ tabId: tab.id }, "Network.enable", {});
  } catch (e) {
    try { await chrome.debugger.detach({ tabId: tab.id }); } catch (_) {}
    return { ok: false, error: `Cannot start capture: ${e.message}` };
  }
  session = { capturing: true, tabId: tab.id, queue: [], requests: new Map(),
    ingested: 0, failed: 0, lastError: "", config };
  chrome.action.setBadgeText({ text: "REC" });
  chrome.action.setBadgeBackgroundColor({ color: "#c2410c" });
  await saveState();
  return { ok: true };
}
async function flush() {
  if (flushing) return flushing;
  flushing = (async () => {
    const config = session.config || await getConfig();
    if (!config.serverUrl || !config.token) {
      session.lastError = "Missing server URL or API token";
      await saveState();
      return;
    }
    while (session.queue.length) {
      const batch = session.queue.splice(0, FLUSH_AT);
      try {
        const response = await fetch(`${config.serverUrl}/api/traffic/ingest`, {
          method: "POST", headers: { Authorization: `Bearer ${config.token}`, "Content-Type": "application/json" },
          body: JSON.stringify({ exchanges: batch, task_id: config.taskId || null }),
        });
        if (!response.ok) throw new Error(`HTTP ${response.status}: ${(await response.text()).slice(0, 200)}`);
        const result = await response.json();
        session.ingested += result.ingested || 0;
        session.failed += result.failed || 0;
        session.lastError = result.failed ? `${result.failed} entries rejected by the server` : "";
      } catch (e) {
        const queued = batch.concat(session.queue);
        session.failed += Math.max(0, queued.length - MAX_QUEUE);
        session.queue = queued.slice(0, MAX_QUEUE);
        session.lastError = e.message;
        break;
      }
    }
    await saveState();
  })();
  try { await flushing; } finally { flushing = null; }
}
async function queueExchange(info, response, tabId) {
  const responseHeaders = headers(response.headers);
  let responseBody = "";
  const mime = (responseHeaders["content-type"] || response.mimeType || "").toLowerCase();
  if (!SKIP_MIME.some(prefix => mime.startsWith(prefix))) {
    try {
      const body = await chrome.debugger.sendCommand({ tabId }, "Network.getResponseBody", { requestId: info.requestId });
      if (body && !body.base64Encoded) {
        responseBody = truncate(body.body || "");
        // CDP returns decoded text, not the original compressed bytes.
        delete responseHeaders["content-encoding"];
        delete responseHeaders["content-length"];
      }
    } catch (_) { /* Chrome may have discarded the body; keep the headers. */ }
  }
  if (session.queue.length >= MAX_QUEUE) {
    session.failed++;
    session.lastError = "Capture queue full; one exchange dropped";
  } else {
    session.queue.push({ method: info.method, url: info.url, status: response.status || 0,
      requestHeaders: headers(info.headers), requestBody: truncate(info.postData || ""),
      responseHeaders, responseBody });
  }
  if (session.queue.length >= FLUSH_AT) await flush();
  await saveState();
}
async function stop() {
  const tabId = session.tabId;
  session.capturing = false;
  await Promise.allSettled([...pendingBodies]);
  if (tabId != null) {
    try {
      await chrome.debugger.sendCommand({ tabId }, "Network.disable", {});
      await chrome.debugger.detach({ tabId });
    } catch (_) {}
  }
  session.tabId = null;
  session.requests.clear();
  chrome.action.setBadgeText({ text: "" });
  await flush();
  await saveState();
  return { ok: !session.queue.length, ...stateSnapshot() };
}
chrome.debugger.onEvent.addListener((source, method, params) => {
  if (!session.capturing || source.tabId !== session.tabId) return;
  if (method === "Network.requestWillBeSent") {
    if (!/^https?:\/\//i.test(params.request.url)) return;
    if (session.requests.size >= MAX_PENDING) {
      session.requests.delete(session.requests.keys().next().value);
      session.failed++;
    }
    session.requests.set(params.requestId, { requestId: params.requestId, ...params.request });
  } else if (method === "Network.responseReceived") {
    const info = session.requests.get(params.requestId);
    if (info) info.response = params.response;
  } else if (method === "Network.loadingFailed") {
    session.requests.delete(params.requestId);
  } else if (method === "Network.loadingFinished") {
    const info = session.requests.get(params.requestId);
    session.requests.delete(params.requestId);
    if (!info?.response) return;
    const job = queueExchange(info, info.response, source.tabId).catch(async e => {
      session.lastError = e.message;
      await saveState();
    });
    pendingBodies.add(job);
    job.finally(() => pendingBodies.delete(job));
  }
});
chrome.debugger.onDetach.addListener(source => {
  if (session.capturing && source.tabId === session.tabId) {
    session.capturing = false;
    session.tabId = null;
    session.requests.clear();
    session.lastError = "Capture stopped: debugger detached (DevTools opened or tab closed).";
    chrome.action.setBadgeText({ text: "" });
    saveState();
  }
});
async function handleCapture({ url, server, taskId, token }) {
  const config = await getConfig();
  server = (server || config.serverUrl).replace(/\/+$/, "");
  token = token || config.token;
  taskId = taskId || config.taskId;
  if (!server || !token || !taskId) throw new Error("Server, API token and Task ID are required.");
  const parsed = new URL(url);
  if (!["http:", "https:"].includes(parsed.protocol)) throw new Error("Select an HTTP(S) tab.");
  const cookies = await chrome.cookies.getAll({ domain: parsed.hostname });
  const cookieEntries = cookies.map(({ name, value, domain, path, secure, httpOnly }) =>
    ({ name, value, domain, path, secure, httpOnly }));
  const response = await fetch(`${server}/api/tasks/${taskId}/credentials`, {
    method: "POST", headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({
      domain: parsed.hostname, username: "Cookie", password: cookies.map(c => `${c.name}=${c.value}`).join("; "),
      note: `Browser Cookie header captured from ${url} at ${new Date().toISOString()}`,
      url, cookies: cookieEntries, captured_at: new Date().toISOString(),
    }),
  });
  if (!response.ok) throw new Error(`HTTP ${response.status}: ${(await response.text()).slice(0, 200)}`);
  return { ok: true };
}
chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  (async () => {
    if (msg?.action === "capture") return handleCapture(msg);
    switch (msg?.type) {
      case "start": return start();
      case "stop": return stop();
      case "getState": return { ...stateSnapshot(), configured: !!(await getConfig()).token };
      case "flushNow":
        await Promise.allSettled([...pendingBodies]);
        await flush();
        return stateSnapshot();
      default: return { ok: false, error: "Unknown action" };
    }
  })().then(sendResponse).catch(e => sendResponse({ ok: false, error: e.message }));
  return true;
});
