"use client";

import * as React from "react";

import { DownloadIcon, PlusIcon, SendIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import { takeRepeaterPrefill } from "@/lib/repeater";
import type { ReplayResponse } from "@/lib/types";
import { cn } from "@/lib/utils";

const METHODS = ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"];

interface HeaderRow {
  id: string;
  name: string;
  value: string;
}

let rowSeq = 0;
const newRow = (name = "", value = ""): HeaderRow => ({ id: String(rowSeq++), name, value });

function statusTone(status: number) {
  if (status === 0) return "text-muted-foreground";
  if (status >= 500) return "text-red-500";
  if (status >= 400) return "text-amber-500";
  if (status >= 300) return "text-blue-500";
  if (status >= 200) return "text-emerald-500";
  return "text-muted-foreground";
}

function downloadBase64(b64: string) {
  const bytes = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  const url = URL.createObjectURL(new Blob([bytes], { type: "application/octet-stream" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = "repeater-response.bin";
  a.click();
  URL.revokeObjectURL(url);
}

export default function RepeaterPage() {
  const [method, setMethod] = React.useState("GET");
  const [url, setUrl] = React.useState("");
  const [headers, setHeaders] = React.useState<HeaderRow[]>([newRow()]);
  const [body, setBody] = React.useState("");
  const [sending, setSending] = React.useState(false);
  const [response, setResponse] = React.useState<ReplayResponse | null>(null);

  React.useEffect(() => {
    const prefill = takeRepeaterPrefill();
    if (!prefill) return;
    setMethod(prefill.method || "GET");
    setUrl(prefill.url);
    setHeaders(prefill.headers.length ? prefill.headers.map(([name, value]) => newRow(name, value)) : [newRow()]);
    setBody(prefill.body);
  }, []);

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
      })
      .then(setResponse)
      .catch((e) => toast.error("Replay failed: " + (e as Error).message))
      .finally(() => setSending(false));
  };

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">Repeater</h1>
        <p className="text-muted-foreground text-sm">
          Manually replay and tweak a single request against the target, like Burp Repeater. Every send is recorded in Traffic automatically.
        </p>
      </div>

      <div className="grid min-h-0 flex-1 gap-4 md:gap-6 lg:grid-cols-2">
        <Card className="flex min-h-0 flex-col">
          <CardHeader>
            <CardTitle className="text-base">Request</CardTitle>
          </CardHeader>
          <CardContent className="flex min-h-0 flex-1 flex-col gap-3">
            <div className="flex items-center gap-2">
              <Select value={method} onValueChange={setMethod}>
                <SelectTrigger className="w-32 shrink-0">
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
                className="flex-1 font-mono text-sm"
                placeholder="https://target.example/path"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter") send();
                }}
              />
              <Button type="button" onClick={send} disabled={sending} className="shrink-0">
                <SendIcon className="size-4" />
                {sending ? "Sending…" : "Send"}
              </Button>
            </div>

            <div className="flex flex-col gap-2">
              <Label className="text-sm font-normal text-muted-foreground">Headers</Label>
              {headers.map((h, i) => (
                <div key={h.id} className="flex items-center gap-2">
                  <Input
                    className="w-[38%] font-mono text-sm"
                    placeholder="Header"
                    value={h.name}
                    onChange={(e) => updateHeader(i, { name: e.target.value })}
                  />
                  <Input
                    className="flex-1 font-mono text-sm"
                    placeholder="Value"
                    value={h.value}
                    onChange={(e) => updateHeader(i, { value: e.target.value })}
                  />
                  <Button
                    type="button"
                    size="icon"
                    variant="ghost"
                    className="text-destructive hover:text-destructive size-8 shrink-0"
                    onClick={() => removeHeader(i)}
                  >
                    <Trash2Icon className="size-4" />
                  </Button>
                </div>
              ))}
              <Button type="button" size="sm" variant="outline" className="w-fit" onClick={addHeader}>
                <PlusIcon className="size-4" /> Add header
              </Button>
            </div>

            <div className="flex min-h-0 flex-1 flex-col gap-2">
              <Label htmlFor="repeater-body" className="text-sm font-normal text-muted-foreground">
                Body
              </Label>
              <Textarea
                id="repeater-body"
                className="min-h-40 flex-1 font-mono text-sm"
                placeholder="Request body (sent as UTF-8)"
                value={body}
                onChange={(e) => setBody(e.target.value)}
              />
            </div>
          </CardContent>
        </Card>

        <Card className="flex min-h-0 flex-col">
          <CardHeader>
            <CardTitle className="flex items-center gap-3 text-base">
              Response
              {response && (
                <>
                  <span className={cn("font-mono text-sm font-semibold tabular-nums", statusTone(response.status))}>
                    {response.status === 0 ? "transport error" : response.status}
                  </span>
                  <span className="text-xs font-normal text-muted-foreground tabular-nums">{response.duration_ms} ms</span>
                  {response.truncated && (
                    <Badge variant="secondary" className="text-amber-600 dark:text-amber-400">
                      truncated
                    </Badge>
                  )}
                </>
              )}
            </CardTitle>
          </CardHeader>
          <CardContent className="flex min-h-0 flex-1 flex-col gap-3">
            {!response && (
              <p className="text-muted-foreground text-sm">Send a request to see the response here.</p>
            )}
            {response && response.status === 0 && (
              <div className="rounded-md border border-red-500/30 bg-red-500/10 p-3 text-sm text-red-600 dark:text-red-400">
                Transport failure (no HTTP response): {response.error || "unknown error"}
              </div>
            )}
            {response && response.status !== 0 && (
              <>
                {response.headers.length > 0 && (
                  <div className="flex flex-col gap-1 rounded-md border bg-muted/30 p-3 font-mono text-xs">
                    {response.headers.map(([name, value], i) => (
                      // biome-ignore lint/suspicious/noArrayIndexKey: response headers are display-only and may repeat
                      <div key={i} className="break-all">
                        <span className="text-muted-foreground">{name}:</span> {value}
                      </div>
                    ))}
                  </div>
                )}
                {response.body_base64 ? (
                  <div className="flex min-h-0 flex-1 flex-col gap-2">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs text-muted-foreground">Binary response · shown as base64</span>
                      <Button type="button" size="sm" variant="outline" onClick={() => downloadBase64(response.body_base64 as string)}>
                        <DownloadIcon className="size-4" /> Download
                      </Button>
                    </div>
                    <pre className="min-h-0 flex-1 overflow-auto rounded-md border bg-muted/30 p-3 font-mono text-xs break-all whitespace-pre-wrap">
                      {response.body_base64}
                    </pre>
                  </div>
                ) : (
                  <pre className="min-h-0 flex-1 overflow-auto rounded-md border bg-muted/30 p-3 font-mono text-xs whitespace-pre-wrap">
                    {response.body}
                  </pre>
                )}
              </>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
