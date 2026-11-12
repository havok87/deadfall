// sessionStorage (not a query string) keeps headers and bodies of any size intact and avoids
// the Suspense boundary that useSearchParams needs under static export.

export interface RepeaterPrefill {
  method: string;
  url: string;
  headers: [string, string][];
  body: string;
}

const PREFILL_KEY = "deadfall_repeater_prefill";

export function stashRepeaterPrefill(prefill: RepeaterPrefill): void {
  if (typeof window === "undefined") return;
  sessionStorage.setItem(PREFILL_KEY, JSON.stringify(prefill));
}

export function takeRepeaterPrefill(): RepeaterPrefill | null {
  if (typeof window === "undefined") return null;
  const raw = sessionStorage.getItem(PREFILL_KEY);
  if (!raw) return null;
  sessionStorage.removeItem(PREFILL_KEY);
  try {
    return JSON.parse(raw) as RepeaterPrefill;
  } catch {
    return null;
  }
}

export function parseRequestHeadersAndBody(raw: string): { headers: [string, string][]; body: string } {
  const sep = raw.includes("\r\n\r\n") ? "\r\n\r\n" : "\n\n";
  const splitAt = raw.indexOf(sep);
  const head = splitAt < 0 ? raw : raw.slice(0, splitAt);
  const body = splitAt < 0 ? "" : raw.slice(splitAt + sep.length);
  const lines = head.split(/\r\n|\n/);
  const headers: [string, string][] = [];
  for (const line of lines.slice(1)) {
    const colon = line.indexOf(":");
    if (colon <= 0) continue;
    headers.push([line.slice(0, colon).trim(), line.slice(colon + 1).trim()]);
  }
  return { headers, body };
}
