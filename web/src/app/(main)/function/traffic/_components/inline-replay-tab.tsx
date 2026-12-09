"use client";

import * as React from "react";

import { DownloadIcon, Loader2Icon, PlusIcon, SendIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import { parseRequestHeadersAndBody } from "@/lib/repeater";
import type { ReplayResponse, TrafficDetail, TrafficExchange } from "@/lib/types";
import { cn } from "@/lib/utils";

const METHODS = ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"];

interface HeaderRow {
  id: string;
  name: string;
  value: string;
}

let rowSeq = 0;
const newRow = (name = "", value = ""): HeaderRow => ({ id: `ir-${rowSeq++}`, name, value });

function statusTone(status: number) {
  if (status === 0) return "text-muted-foreground";
  if (status >= 500) return "text-red-500";
  if (status >= 400) return "text-amber-500";
  if (status >= 300) return "text-blue-500";
  if (status >= 200) return "text-emerald-500";
  return "text-muted-foreground";
}

function requestWithHost(raw: string, exchange: TrafficExchange): string {
  if (!raw.trim() || /^host\s*:/im.test(raw)) return raw;
  let host = exchange.host;
  try {
    host = new URL(exchange.url).host || host;
  } catch {
    // Fall back to the indexed host.
  }
  const newline = raw.includes("\r\n") ? "\r\n" : "\n";
  const firstLineEnd = raw.indexOf(newline);
  if (firstLineEnd < 0) return `${raw}${newline}Host: ${host}`;
  return `${raw.slice(0, firstLineEnd + newline.length)}Host: ${host}${newline}${raw.slice(firstLineEnd + newline.length)}`;
}

function downloadBase64(b64: string) {
  const bytes = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  const url = URL.createObjectURL(new Blob([bytes], { type: "application/octet-stream" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = "replay-response.bin";
  a.click();
  URL.revokeObjectURL(url);
}

export function InlineReplayTab({
  exchange,
  detail,
  detailLoading,
  onReplayed,
}: {
  exchange: TrafficExchange;
  detail: TrafficDetail | null;
  detailLoading: boolean;
  onReplayed?: () => void;
}) {
  const [method, setMethod] = React.useState(exchange.method || "GET");
  const [url, setUrl] = React.useState(exchange.url);
  const [headers, setHeaders] = React.useState<HeaderRow[]>([newRow()]);
  const [body, setBody] = React.useState("");
  const [applyRules, setApplyRules] = React.useState(true);
  const [sending, setSending] = React.useState(false);
  const [response, setResponse] = React.useState<ReplayResponse | null>(null);
  const hydratedFor = React.useRef<string>("");

  React.useEffect(() => {
    setMethod(exchange.method || "GET");
    setUrl(exchange.url);
    setResponse(null);
    hydratedFor.current = "";
  }, [exchange.id, exchange.method, exchange.url]);

  React.useEffect(() => {
    if (!detail || hydratedFor.current === exchange.id) return;
    hydratedFor.current = exchange.id;
    const parsed = parseRequestHeadersAndBody(requestWithHost(detail.req ?? "", exchange));
    setHeaders(parsed.headers.length ? parsed.headers.map(([name, value]) => newRow(name, value)) : [newRow()]);
    setBody(parsed.body);
  }, [detail, exchange]);

  const updateHeader = (i: number, patch: Partial<HeaderRow>) =>
    setHeaders((rows) => rows.map((r, idx) => (idx === i ? { ...r, ...patch } : r)));
  const removeHeader = (i: number) => setHeaders((rows) => rows.filter((_, idx) => idx !== i));
  const addHeader = () => setHeaders((rows) => [...rows, newRow()]);

  const send = () => {
    if (!url.trim()) {
      toast.error("Enter a URL first");
      return;
    }
    setSending(true);
    setResponse(null);
    api
      .replayRequest({
        method,
        url: url.trim(),
        headers: headers.filter((h) => h.name.trim()).map((h) => [h.name.trim(), h.value] as [string, string]),
        body: body === "" ? undefined : body,
        apply_rules: applyRules,
      })
      .then((res) => {
        setResponse(res);
        onReplayed?.();
      })
      .catch((e) => toast.error(`Replay failed: ${(e as Error).message}`))
      .finally(() => setSending(false));
  };

  if (detailLoading) {
    return (
      <div className="flex items-center gap-2 p-5 text-xs text-muted-foreground">
        <Loader2Icon className="size-3.5 animate-spin" />
        Loading request details…
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-4 p-5">
      <div className="flex flex-wrap items-center gap-2">
        <Select value={method} onValueChange={setMethod}>
          <SelectTrigger size="sm" className="w-28 shrink-0">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {METHODS.map((m) => (
              <SelectItem key={m} value={m}>
                {m}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Input
          className="h-8 min-w-48 flex-1 font-mono text-xs"
          placeholder="https://target.example/path"
          value={url}
          onChange={(e) => setUrl(e.target.value)}
        />
        <Button type="button" size="sm" onClick={send} disabled={sending} className="shrink-0">
          {sending ? <Loader2Icon className="size-3.5 animate-spin" /> : <SendIcon className="size-3.5" />}
          {sending ? "Sending…" : "Send"}
        </Button>
      </div>

      <label className="flex w-fit cursor-pointer items-center gap-2 text-xs">
        <Checkbox checked={applyRules} onCheckedChange={(v) => setApplyRules(v === true)} />
        <span>Apply active rewrite rules &amp; hooks</span>
      </label>

      <div className="flex flex-col gap-2">
        <div className="flex items-center justify-between">
          <Label className="text-xs font-medium text-muted-foreground">Headers</Label>
          <Button type="button" size="xs" variant="outline" onClick={addHeader}>
            <PlusIcon className="size-3" /> Add header
          </Button>
        </div>
        <div className="flex flex-col gap-1.5">
          {headers.map((h, i) => (
            <div key={h.id} className="flex items-center gap-2">
              <Input
                className="h-7 w-[38%] font-mono text-xs"
                placeholder="Header"
                value={h.name}
                onChange={(e) => updateHeader(i, { name: e.target.value })}
              />
              <Input
                className="h-7 flex-1 font-mono text-xs"
                placeholder="Value"
                value={h.value}
                onChange={(e) => updateHeader(i, { value: e.target.value })}
              />
              <Button
                type="button"
                size="icon-xs"
                variant="ghost"
                className="text-destructive hover:text-destructive shrink-0"
                onClick={() => removeHeader(i)}
                aria-label="Remove header"
              >
                <Trash2Icon className="size-3.5" />
              </Button>
            </div>
          ))}
        </div>
      </div>

      <div className="flex flex-col gap-1.5">
        <Label htmlFor="inline-replay-body" className="text-xs font-medium text-muted-foreground">
          Body
        </Label>
        <Textarea
          id="inline-replay-body"
          rows={5}
          className="font-mono text-xs"
          placeholder="Request body (sent as UTF-8)"
          value={body}
          onChange={(e) => setBody(e.target.value)}
        />
      </div>

      {response && (
        <div className="flex flex-col gap-3 rounded-lg border bg-muted/20 p-3">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-xs font-medium">Response</span>
            <Badge variant="secondary" className={cn("font-mono tabular-nums", statusTone(response.status))}>
              {response.status === 0 ? "transport error" : response.status}
            </Badge>
            <span className="text-xs text-muted-foreground tabular-nums">{response.duration_ms} ms</span>
            {response.truncated && (
              <Badge variant="secondary" className="text-amber-600 dark:text-amber-400">
                truncated
              </Badge>
            )}
          </div>

          {response.applied_rules && response.applied_rules.length > 0 && (
            <div className="flex flex-col gap-1 rounded-md border bg-background p-2">
              <span className="text-[11px] font-medium text-muted-foreground">
                Applied rules ({response.applied_rules.length})
              </span>
              <div className="flex flex-wrap gap-1.5">
                {response.applied_rules.map((r, i) => (
                  // biome-ignore lint/suspicious/noArrayIndexKey: applied rule entries do not carry stable ids
                  <Badge key={i} variant="outline" className="font-mono text-[10px]">
                    {[r.source, r.name, r.phase, r.action].filter(Boolean).join(" · ") || r.detail || "rewrite"}
                  </Badge>
                ))}
              </div>
            </div>
          )}

          {response.status === 0 ? (
            <div className="rounded-md border border-red-500/30 bg-red-500/10 p-2.5 text-xs text-red-600 dark:text-red-400">
              Transport failure: {response.error || "unknown error"}
            </div>
          ) : (
            <>
              {response.headers.length > 0 && (
                <div className="max-h-40 overflow-auto rounded-md border bg-background p-2.5 font-mono text-xs">
                  {response.headers.map(([name, value], i) => (
                    // biome-ignore lint/suspicious/noArrayIndexKey: response headers are display-only and may repeat
                    <div key={i} className="break-all">
                      <span className="text-muted-foreground">{name}:</span> {value}
                    </div>
                  ))}
                </div>
              )}
              {response.body_base64 ? (
                <div className="flex flex-col gap-2">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs text-muted-foreground">Binary response · base64</span>
                    <Button
                      type="button"
                      size="xs"
                      variant="outline"
                      onClick={() => downloadBase64(response.body_base64 as string)}
                    >
                      <DownloadIcon className="size-3" /> Download
                    </Button>
                  </div>
                  <pre className="max-h-64 overflow-auto rounded-md border bg-background p-2.5 font-mono text-xs break-all whitespace-pre-wrap">
                    {response.body_base64}
                  </pre>
                </div>
              ) : (
                <pre className="max-h-72 overflow-auto rounded-md border bg-background p-2.5 font-mono text-xs whitespace-pre-wrap">
                  {response.body || "(empty body)"}
                </pre>
              )}
            </>
          )}
        </div>
      )}
    </div>
  );
}
