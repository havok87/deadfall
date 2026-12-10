"use client";

import * as React from "react";

import {
  ArrowLeftIcon,
  ArrowRightIcon,
  ExternalLinkIcon,
  GlobeIcon,
  PlayIcon,
  RefreshCwIcon,
  SendIcon,
  Settings2Icon,
  SquareIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Spinner } from "@/components/ui/spinner";
import { api } from "@/lib/api";
import { setVisibleInterval } from "@/lib/polling";
import type { SharedBrowserStatus } from "@/lib/types";

export default function SharedBrowserPage() {
  const [status, setStatus] = React.useState<SharedBrowserStatus | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [busy, setBusy] = React.useState(false);
  const [urlInput, setUrlInput] = React.useState("https://example.com");
  const [typeInput, setTypeInput] = React.useState("");
  const [shotUrl, setShotUrl] = React.useState<string>("");
  const [cfgOpen, setCfgOpen] = React.useState(false);
  const [novncDraft, setNovncDraft] = React.useState("");
  const [savingCfg, setSavingCfg] = React.useState(false);
  const imgRef = React.useRef<HTMLImageElement | null>(null);
  const shotUrlRef = React.useRef<string>("");

  const loadStatus = React.useCallback(async () => {
    try {
      const next = await api.browserStatus();
      setStatus(next);
      setNovncDraft((prev) => (prev ? prev : next.novnc_url || ""));
      if (next.current_url) {
        setUrlInput((prev) => (prev === "https://example.com" ? next.current_url || prev : prev));
      }
    } catch (e) {
      toast.error("Failed to load browser status: " + (e as Error).message);
    } finally {
      setLoading(false);
    }
  }, []);

  const refreshScreenshot = React.useCallback(async () => {
    try {
      const blob = await api.browserScreenshotBlob();
      if (!blob || blob.size === 0) return;
      const objUrl = URL.createObjectURL(blob);
      if (shotUrlRef.current) URL.revokeObjectURL(shotUrlRef.current);
      shotUrlRef.current = objUrl;
      setShotUrl(objUrl);
    } catch {
      // Transient screenshot polling errors are ignored while session transitions.
    }
  }, []);

  React.useEffect(() => {
    void loadStatus();
    return () => {
      if (shotUrlRef.current) URL.revokeObjectURL(shotUrlRef.current);
    };
  }, [loadStatus]);

  React.useEffect(() => {
    if (status?.mode !== "playwright" || !status.active) return;
    void refreshScreenshot();
    const stop = setVisibleInterval(() => {
      void refreshScreenshot();
    }, 1500, false);
    return () => stop?.();
  }, [status?.mode, status?.active, refreshScreenshot]);

  async function startSession() {
    setBusy(true);
    try {
      const next = await api.startBrowserSession({ url: urlInput.trim() || "https://example.com" });
      setStatus(next);
      toast.success("Shared browser session started");
      void refreshScreenshot();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function stopSession() {
    setBusy(true);
    try {
      const next = await api.stopBrowserSession();
      setStatus(next);
      if (shotUrlRef.current) {
        URL.revokeObjectURL(shotUrlRef.current);
        shotUrlRef.current = "";
      }
      setShotUrl("");
      toast.success("Shared browser session stopped");
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function navigate(e?: React.FormEvent) {
    e?.preventDefault();
    const target = urlInput.trim();
    if (!target) return;
    setBusy(true);
    try {
      const next = await api.browserNavigate(target);
      setStatus(next);
      if (next.current_url) setUrlInput(next.current_url);
      await refreshScreenshot();
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function runAction(action: Parameters<typeof api.browserAction>[0]) {
    try {
      const next = await api.browserAction(action);
      setStatus(next);
      if (next.current_url) setUrlInput(next.current_url);
      await refreshScreenshot();
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  function handleCanvasClick(e: React.MouseEvent<HTMLImageElement>) {
    const img = imgRef.current;
    if (!img || !status) return;
    const rect = img.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return;
    const vw = status.viewport?.width ?? 1280;
    const vh = status.viewport?.height ?? 800;
    const x = Math.round(((e.clientX - rect.left) / rect.width) * vw);
    const y = Math.round(((e.clientY - rect.top) / rect.height) * vh);
    void runAction({ kind: "click", x, y });
  }

  async function saveNoVncConfig() {
    setSavingCfg(true);
    try {
      const next = await api.saveBrowserConfig({ novnc_url: novncDraft.trim() });
      setStatus(next);
      setCfgOpen(false);
      toast.success("Shared browser configuration saved");
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setSavingCfg(false);
    }
  }

  const isPlaywrightRunning = status?.mode === "playwright" && status.active;
  const isNoVnc = status?.mode === "novnc" && !!status.novnc_url;

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <GlobeIcon className="text-muted-foreground size-5" />
          <h1 className="text-lg font-semibold">Shared Browser</h1>
          <Badge variant={status?.active ? "default" : "secondary"}>
            {status?.mode === "playwright"
              ? "Playwright Live"
              : status?.mode === "novnc"
                ? "noVNC"
                : "Unconfigured"}
          </Badge>
          {status?.title && (
            <span className="text-muted-foreground hidden max-w-md truncate text-xs md:inline">{status.title}</span>
          )}
        </div>

        <div className="flex items-center gap-2">
          {isPlaywrightRunning ? (
            <Button size="sm" variant="destructive" onClick={stopSession} disabled={busy}>
              <SquareIcon data-icon="inline-start" />
              Stop Session
            </Button>
          ) : (
            <Button
              size="sm"
              onClick={startSession}
              disabled={busy || !status?.playwright_available}
              title={
                status?.playwright_available
                  ? "Start headless Playwright shared session"
                  : "Playwright is not installed on the server"
              }
            >
              <PlayIcon data-icon="inline-start" />
              Start Playwright
            </Button>
          )}
          <Dialog open={cfgOpen} onOpenChange={setCfgOpen}>
            <DialogTrigger asChild>
              <Button size="sm" variant="outline">
                <Settings2Icon data-icon="inline-start" />
                noVNC URL
              </Button>
            </DialogTrigger>
            <DialogContent>
              <DialogHeader>
                <DialogTitle>Configure Shared Browser (noVNC)</DialogTitle>
                <DialogDescription>
                  Point DEADFALL at an external noVNC / Chromium sidecar URL to embed a live interactive desktop browser
                  directly in the console. Leave blank to use built-in Playwright when installed.
                </DialogDescription>
              </DialogHeader>
              <div className="grid gap-2 py-2">
                <Label htmlFor="novnc-url">noVNC Embed URL</Label>
                <Input
                  id="novnc-url"
                  placeholder="http://localhost:6080/vnc.html?autoconnect=1"
                  value={novncDraft}
                  onChange={(e) => setNovncDraft(e.target.value)}
                />
              </div>
              <DialogFooter>
                <Button variant="outline" onClick={() => setCfgOpen(false)}>
                  Cancel
                </Button>
                <Button onClick={saveNoVncConfig} disabled={savingCfg}>
                  {savingCfg ? "Saving…" : "Save"}
                </Button>
              </DialogFooter>
            </DialogContent>
          </Dialog>
        </div>
      </div>

      {isPlaywrightRunning && (
        <form onSubmit={navigate} className="flex flex-wrap items-center gap-2">
          <Button type="button" size="icon" variant="outline" onClick={() => void runAction({ kind: "back" })}>
            <ArrowLeftIcon className="size-4" />
          </Button>
          <Button type="button" size="icon" variant="outline" onClick={() => void runAction({ kind: "forward" })}>
            <ArrowRightIcon className="size-4" />
          </Button>
          <Button type="button" size="icon" variant="outline" onClick={() => void runAction({ kind: "reload" })}>
            <RefreshCwIcon className="size-4" />
          </Button>
          <Input
            className="min-w-64 flex-1 font-mono text-xs"
            placeholder="https://target.example/"
            value={urlInput}
            onChange={(e) => setUrlInput(e.target.value)}
          />
          <Button type="submit" size="sm" disabled={busy}>
            Go
          </Button>
        </form>
      )}

      {loading ? (
        <div className="flex justify-center py-20">
          <Spinner />
        </div>
      ) : isNoVnc ? (
        <Card className="overflow-hidden">
          <CardHeader className="flex-row items-center justify-between py-3">
            <CardDescription className="truncate font-mono text-xs">{status.novnc_url}</CardDescription>
            <Button size="sm" variant="outline" asChild>
              <a href={status.novnc_url} target="_blank" rel="noreferrer">
                <ExternalLinkIcon data-icon="inline-start" />
                Open in tab
              </a>
            </Button>
          </CardHeader>
          <CardContent className="p-0">
            <iframe
              src={status.novnc_url}
              title="Shared Browser (noVNC)"
              className="h-[72vh] w-full border-0 bg-black"
              sandbox="allow-scripts allow-same-origin allow-forms allow-pointer-lock"
            />
          </CardContent>
        </Card>
      ) : isPlaywrightRunning ? (
        <Card className="overflow-hidden">
          <CardContent className="flex flex-col gap-3 p-3">
            <div className="relative flex min-h-[60vh] items-center justify-center overflow-auto rounded-md border bg-black">
              {shotUrl ? (
                <img
                  ref={imgRef}
                  src={shotUrl}
                  alt="Shared browser viewport"
                  onClick={handleCanvasClick}
                  className="max-h-[70vh] w-auto cursor-crosshair select-none"
                />
              ) : (
                <Spinner />
              )}
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Input
                className="min-w-56 flex-1 text-xs"
                placeholder="Type text into focused element…"
                value={typeInput}
                onChange={(e) => setTypeInput(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && typeInput) {
                    e.preventDefault();
                    const text = typeInput;
                    setTypeInput("");
                    void runAction({ kind: "type", text });
                  }
                }}
              />
              <Button
                size="sm"
                variant="outline"
                disabled={!typeInput}
                onClick={() => {
                  const text = typeInput;
                  setTypeInput("");
                  void runAction({ kind: "type", text });
                }}
              >
                <SendIcon data-icon="inline-start" />
                Type
              </Button>
              <Button size="sm" variant="outline" onClick={() => void runAction({ kind: "press", key: "Enter" })}>
                Enter
              </Button>
              <Button size="sm" variant="outline" onClick={() => void runAction({ kind: "scroll", delta_y: -450 })}>
                Scroll Up
              </Button>
              <Button size="sm" variant="outline" onClick={() => void runAction({ kind: "scroll", delta_y: 450 })}>
                Scroll Down
              </Button>
            </div>
          </CardContent>
        </Card>
      ) : (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Shared Live Browser</CardTitle>
            <CardDescription>
              Run an interactive browser routed through DEADFALL&apos;s recording proxy so authenticated operator
              sessions and traffic captures stay synchronized with autonomous tasks.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3 text-sm">
            <p className="text-muted-foreground">
              {status?.playwright_available
                ? 'Click "Start Playwright" above to launch an interactive headless Chromium session, or configure an external noVNC URL.'
                : 'Playwright is not installed in the server Python environment. Configure an external noVNC URL via the "noVNC URL" button above (or set DEADFALL_BROWSER_NOVNC_URL).'}
            </p>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
