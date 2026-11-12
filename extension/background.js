chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg.action !== "capture") return;
  handleCapture(msg).then(sendResponse).catch((e) =>
    sendResponse({ ok: false, error: e.message })
  );
  return true;
});

async function handleCapture({ url, server, taskId }) {
  const parsed = new URL(url);
  const domain = parsed.hostname;

  const cookies = await chrome.cookies.getAll({ domain });
  const cookieEntries = cookies.map((c) => ({
    name: c.name,
    value: c.value,
    domain: c.domain,
    path: c.path,
    secure: c.secure,
    httpOnly: c.httpOnly,
  }));

  const payload = {
    url: url,
    domain: domain,
    cookies: cookieEntries,
    captured_at: new Date().toISOString(),
  };

  const res = await fetch(`${server}/api/tasks/${taskId}/credentials`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });

  if (!res.ok) {
    const text = await res.text();
    return { ok: false, error: `HTTP ${res.status}: ${text}` };
  }
  return { ok: true };
}
