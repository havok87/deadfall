"use client";

import * as React from "react";

import {
  Code2Icon,
  HistoryIcon,
  Loader2Icon,
  PencilIcon,
  PlayIcon,
  PlusIcon,
  RefreshCwIcon,
  RotateCcwIcon,
  Trash2Icon,
} from "lucide-react";
import { toast } from "sonner";

import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { HookDryRunResult, TrafficHook, TrafficHookVersion, TrafficPhase } from "@/lib/types";
import { cn } from "@/lib/utils";

const DEFAULT_HOOK_CODE = `# Restricted hook DSL (Python-like syntax)
# Request phase: mutate req.headers, req.url, req.body
# Response phase: mutate resp.status, resp.headers, resp.body
# Use log("message") to emit dry-run diagnostics.

req.headers["X-Deadfall-Hook"] = "1"
`;

type HookForm = {
  name: string;
  description: string;
  enabled: boolean;
  phase: TrafficPhase;
  match_host: string;
  match_path: string;
  priority: string;
  code: string;
  note: string;
};

const defaultForm = (): HookForm => ({
  name: "",
  description: "",
  enabled: false,
  phase: "request",
  match_host: "",
  match_path: "",
  priority: "100",
  code: DEFAULT_HOOK_CODE,
  note: "",
});

function parseHeadersLines(raw: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of raw.split(/\r?\n/)) {
    const idx = line.indexOf(":");
    if (idx <= 0) continue;
    const key = line.slice(0, idx).trim();
    const val = line.slice(idx + 1).trim();
    if (key) out[key] = val;
  }
  return out;
}

function formatSnapshot(value: unknown): string {
  if (typeof value === "string") return value;
  if (value == null) return "";
  try {
    return JSON.stringify(value, null, 2);
  } catch {
    return String(value);
  }
}

export function TrafficHooksPanel() {
  const [hooks, setHooks] = React.useState<TrafficHook[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [open, setOpen] = React.useState(false);
  const [sheetTab, setSheetTab] = React.useState("code");
  const [editing, setEditing] = React.useState<TrafficHook | null>(null);
  const [form, setForm] = React.useState<HookForm>(defaultForm());
  const [saving, setSaving] = React.useState(false);
  const [loadingHookDetail, setLoadingHookDetail] = React.useState(false);

  // Versions & Rollback state
  const [versions, setVersions] = React.useState<TrafficHookVersion[]>([]);
  const [loadingVersions, setLoadingVersions] = React.useState(false);
  const [rollingBackVersion, setRollingBackVersion] = React.useState<number | null>(null);

  // Dry-Run & Diff state
  const [dryPhase, setDryPhase] = React.useState<"request" | "response">("request");
  const [sampleMethod, setSampleMethod] = React.useState("GET");
  const [sampleUrl, setSampleUrl] = React.useState("https://example.com/api/v1/items");
  const [sampleStatus, setSampleStatus] = React.useState("200");
  const [sampleHeaders, setSampleHeaders] = React.useState("Host: example.com\nContent-Type: application/json");
  const [sampleBody, setSampleBody] = React.useState('{"hello": "world"}');
  const [runningDryRun, setRunningDryRun] = React.useState(false);
  const [dryResult, setDryResult] = React.useState<HookDryRunResult | null>(null);

  // Delete confirmation state
  const [deleteTarget, setDeleteTarget] = React.useState<TrafficHook | null>(null);
  const [deleting, setDeleting] = React.useState(false);

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      setHooks(await api.trafficHooks());
    } catch (e) {
      toast.error(`Failed to load hooks: ${(e as Error).message}`);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  const setField = (patch: Partial<HookForm>) => setForm((cur) => ({ ...cur, ...patch }));

  const loadVersions = React.useCallback(async (hookId: number) => {
    setLoadingVersions(true);
    try {
      setVersions(await api.trafficHookVersions(hookId));
    } catch (e) {
      toast.error(`Failed to load versions: ${(e as Error).message}`);
    } finally {
      setLoadingVersions(false);
    }
  }, []);

  const openNew = () => {
    setEditing(null);
    setForm(defaultForm());
    setVersions([]);
    setDryResult(null);
    setDryPhase("request");
    setSheetTab("code");
    setOpen(true);
  };

  const openEdit = async (hook: TrafficHook, initialTab = "code") => {
    setEditing(hook);
    setForm({
      name: hook.name,
      description: hook.description,
      enabled: hook.enabled,
      phase: hook.phase,
      match_host: hook.match_host,
      match_path: hook.match_path,
      priority: String(hook.priority),
      code: hook.code ?? "",
      note: "",
    });
    setDryPhase(hook.phase === "response" ? "response" : "request");
    setDryResult(null);
    setVersions([]);
    setSheetTab(initialTab);
    setOpen(true);

    setLoadingHookDetail(true);
    try {
      const full = await api.getTrafficHook(hook.id);
      setEditing(full);
      setForm((cur) => ({
        ...cur,
        name: full.name,
        description: full.description,
        enabled: full.enabled,
        phase: full.phase,
        match_host: full.match_host,
        match_path: full.match_path,
        priority: String(full.priority),
        code: full.code ?? cur.code,
      }));
      if (full.versions) {
        setVersions(full.versions);
      } else {
        void loadVersions(hook.id);
      }
    } catch {
      void loadVersions(hook.id);
    } finally {
      setLoadingHookDetail(false);
    }
  };

  async function save() {
    const name = form.name.trim();
    if (!name || !form.code.trim()) {
      toast.error("Hook name and code are required");
      return;
    }
    const priority = Number(form.priority);
    if (!Number.isInteger(priority)) {
      toast.error("Priority must be an integer");
      return;
    }
    setSaving(true);
    const payload = {
      name,
      description: form.description.trim(),
      enabled: form.enabled,
      phase: form.phase,
      match_host: form.match_host.trim(),
      match_path: form.match_path.trim(),
      priority,
      code: form.code,
      note: form.note.trim(),
    };
    try {
      if (editing) {
        const updated = await api.updateTrafficHook(editing.id, payload);
        setEditing(updated);
        toast.success(`Hook updated (v${updated.active_version})`);
        void loadVersions(updated.id);
      } else {
        const created = await api.createTrafficHook(payload);
        toast.success("Hook created");
        setOpen(false);
        setEditing(created);
      }
      await load();
    } catch (e) {
      toast.error(`Save failed: ${(e as Error).message}`);
    } finally {
      setSaving(false);
    }
  }

  async function toggleHook(hook: TrafficHook) {
    setHooks((prev) => prev.map((x) => (x.id === hook.id ? { ...x, enabled: !x.enabled } : x)));
    try {
      await api.toggleTrafficHook(hook.id, !hook.enabled);
      await load();
    } catch (e) {
      setHooks((prev) => prev.map((x) => (x.id === hook.id ? { ...x, enabled: hook.enabled } : x)));
      toast.error(`Toggle failed: ${(e as Error).message}`);
    }
  }

  async function runDryRun() {
    if (!form.code.trim()) {
      toast.error("Enter hook code first");
      return;
    }
    setRunningDryRun(true);
    setDryResult(null);
    let parsedHost = "";
    let parsedPath = "/";
    try {
      const u = new URL(sampleUrl);
      parsedHost = u.host;
      parsedPath = u.pathname + u.search;
    } catch {
      // Keep empty host/default path for partial URLs.
    }
    try {
      const result = await api.dryRunTrafficHook({
        code: form.code,
        phase: dryPhase,
        sample: {
          method: sampleMethod.trim().toUpperCase() || "GET",
          url: sampleUrl.trim(),
          host: parsedHost,
          path: parsedPath,
          ...(dryPhase === "response" ? { status: Number(sampleStatus) || 200 } : {}),
          headers: parseHeadersLines(sampleHeaders),
          body: sampleBody,
        },
      });
      setDryResult(result);
    } catch (e) {
      toast.error(`Dry-run failed: ${(e as Error).message}`);
    } finally {
      setRunningDryRun(false);
    }
  }

  async function rollback(version: number) {
    if (!editing) return;
    setRollingBackVersion(version);
    try {
      const updated = await api.rollbackTrafficHook(editing.id, version);
      setEditing(updated);
      setForm((cur) => ({
        ...cur,
        code: updated.code ?? cur.code,
        note: `Rollback to v${version}`,
      }));
      toast.success(`Rolled back to version v${version}`);
      await Promise.all([load(), loadVersions(editing.id)]);
    } catch (e) {
      toast.error(`Rollback failed: ${(e as Error).message}`);
    } finally {
      setRollingBackVersion(null);
    }
  }

  async function confirmDelete() {
    if (!deleteTarget) return;
    setDeleting(true);
    try {
      await api.deleteTrafficHook(deleteTarget.id);
      toast.success("Hook deleted");
      if (editing?.id === deleteTarget.id) setOpen(false);
      setDeleteTarget(null);
      await load();
    } catch (e) {
      toast.error(`Delete failed: ${(e as Error).message}`);
    } finally {
      setDeleting(false);
    }
  }

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="text-xs text-muted-foreground">
          Restricted Python-like tampering hooks with dry-run diff testing and version rollback.
        </p>
        <div className="flex items-center gap-2">
          <Button variant="outline" size="sm" onClick={() => void load()} disabled={loading}>
            <RefreshCwIcon className={cn("size-3.5", loading && "animate-spin")} />
            Refresh
          </Button>
          <Button size="sm" onClick={openNew}>
            <PlusIcon className="size-3.5" />
            Create hook
          </Button>
        </div>
      </div>

      <Card className="py-0">
        <CardContent className="p-0">
          {loading && hooks.length === 0 ? (
            <p className="p-6 text-sm text-muted-foreground">Loading hooks…</p>
          ) : hooks.length === 0 ? (
            <div className="flex flex-col items-center justify-center gap-2 py-14 text-center">
              <Code2Icon className="size-8 text-muted-foreground/40" />
              <p className="text-sm text-muted-foreground">No traffic hooks created yet</p>
              <Button size="sm" variant="outline" onClick={openNew}>
                <PlusIcon className="size-3.5" />
                Create the first hook
              </Button>
            </div>
          ) : (
            <Table>
              <TableHeader>
                <TableRow className="hover:bg-transparent">
                  <TableHead className="w-20">Priority</TableHead>
                  <TableHead>Name</TableHead>
                  <TableHead className="w-24">Phase</TableHead>
                  <TableHead>Match</TableHead>
                  <TableHead className="w-24">Version</TableHead>
                  <TableHead className="w-20 text-center">Enabled</TableHead>
                  <TableHead className="w-28 text-right" />
                </TableRow>
              </TableHeader>
              <TableBody>
                {hooks.map((h) => (
                  <TableRow key={h.id} className={!h.enabled ? "opacity-55" : undefined}>
                    <TableCell className="font-mono text-xs tabular-nums">{h.priority}</TableCell>
                    <TableCell>
                      <div className="flex flex-col gap-0.5">
                        <span className="text-sm font-medium">{h.name}</span>
                        {h.description && <span className="text-xs text-muted-foreground">{h.description}</span>}
                      </div>
                    </TableCell>
                    <TableCell>
                      <Badge variant="outline" className="text-[11px] capitalize">
                        {h.phase}
                      </Badge>
                    </TableCell>
                    <TableCell className="font-mono text-xs">
                      {[h.match_host && `host=${h.match_host}`, h.match_path && `path=${h.match_path}`]
                        .filter(Boolean)
                        .join(" · ") || <span className="text-muted-foreground">Any</span>}
                    </TableCell>
                    <TableCell>
                      <Badge variant="secondary" className="font-mono text-[11px]">
                        v{h.active_version}
                      </Badge>
                    </TableCell>
                    <TableCell className="text-center">
                      <Switch checked={h.enabled} onCheckedChange={() => void toggleHook(h)} />
                    </TableCell>
                    <TableCell className="text-right">
                      <div className="flex items-center justify-end gap-0.5">
                        <Button
                          size="icon-xs"
                          variant="ghost"
                          onClick={() => void openEdit(h, "versions")}
                          title="Versions & Rollback"
                          aria-label="Versions and rollback"
                        >
                          <HistoryIcon className="size-3.5" />
                        </Button>
                        <Button
                          size="icon-xs"
                          variant="ghost"
                          onClick={() => void openEdit(h, "code")}
                          title="Edit hook"
                          aria-label="Edit hook"
                        >
                          <PencilIcon className="size-3.5" />
                        </Button>
                        <Button
                          size="icon-xs"
                          variant="ghost"
                          className="text-destructive hover:text-destructive"
                          onClick={() => setDeleteTarget(h)}
                          aria-label="Delete hook"
                        >
                          <Trash2Icon className="size-3.5" />
                        </Button>
                      </div>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      <Sheet open={open} onOpenChange={setOpen}>
        <SheetContent side="right" className="flex w-full! max-w-none! flex-col gap-0 p-0 sm:w-[48rem]! sm:max-w-[48rem]!">
          <SheetHeader className="border-b px-6 py-4">
            <SheetTitle className="flex items-center gap-2">
              <Code2Icon className="size-4" />
              {editing ? `Hook: ${editing.name}` : "Create traffic hook"}
              {editing && (
                <Badge variant="secondary" className="font-mono text-xs">
                  v{editing.active_version}
                </Badge>
              )}
            </SheetTitle>
            <SheetDescription className="text-xs">
              Write restricted Python-like hook code, test against a sample packet, and manage revisions.
            </SheetDescription>
          </SheetHeader>

          <Tabs value={sheetTab} onValueChange={setSheetTab} className="flex min-h-0 flex-1 flex-col gap-0">
            <TabsList className="mx-6 mt-4 w-fit">
              <TabsTrigger value="code">Editor</TabsTrigger>
              <TabsTrigger value="dryrun">Dry-Run &amp; Diff</TabsTrigger>
              {editing && <TabsTrigger value="versions">Versions &amp; Rollback ({versions.length})</TabsTrigger>}
            </TabsList>

            <TabsContent value="code" className="min-h-0 flex-1 overflow-y-auto px-6 py-4">
              {loadingHookDetail ? (
                <div className="flex items-center gap-2 text-xs text-muted-foreground">
                  <Loader2Icon className="size-3.5 animate-spin" />
                  Loading hook code…
                </div>
              ) : (
                <div className="space-y-4">
                  <div className="grid gap-4 sm:grid-cols-3">
                    <div className="space-y-1.5 sm:col-span-2">
                      <Label htmlFor="hk-name">Name</Label>
                      <Input
                        id="hk-name"
                        placeholder="e.g. sign-requests"
                        value={form.name}
                        onChange={(e) => setField({ name: e.target.value })}
                      />
                    </div>
                    <div className="space-y-1.5">
                      <Label htmlFor="hk-priority">Priority</Label>
                      <Input
                        id="hk-priority"
                        type="number"
                        value={form.priority}
                        onChange={(e) => setField({ priority: e.target.value })}
                      />
                    </div>
                  </div>

                  <div className="grid gap-4 sm:grid-cols-3">
                    <div className="space-y-1.5">
                      <Label>Phase</Label>
                      <Select value={form.phase} onValueChange={(v) => setField({ phase: v as TrafficPhase })}>
                        <SelectTrigger>
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="request">Request</SelectItem>
                          <SelectItem value="response">Response</SelectItem>
                          <SelectItem value="both">Both</SelectItem>
                        </SelectContent>
                      </Select>
                    </div>
                    <div className="space-y-1.5">
                      <Label htmlFor="hk-host">Match host (optional)</Label>
                      <Input
                        id="hk-host"
                        className="font-mono"
                        placeholder="example.com"
                        value={form.match_host}
                        onChange={(e) => setField({ match_host: e.target.value })}
                      />
                    </div>
                    <div className="space-y-1.5">
                      <Label htmlFor="hk-path">Match path (optional)</Label>
                      <Input
                        id="hk-path"
                        className="font-mono"
                        placeholder="/api/"
                        value={form.match_path}
                        onChange={(e) => setField({ match_path: e.target.value })}
                      />
                    </div>
                  </div>

                  <div className="space-y-1.5">
                    <Label htmlFor="hk-desc">Description (optional)</Label>
                    <Input
                      id="hk-desc"
                      placeholder="Short summary of what this hook does"
                      value={form.description}
                      onChange={(e) => setField({ description: e.target.value })}
                    />
                  </div>

                  <div className="space-y-1.5">
                    <Label htmlFor="hk-code">Hook code (restricted DSL)</Label>
                    <Textarea
                      id="hk-code"
                      rows={12}
                      spellCheck={false}
                      className="font-mono text-xs leading-relaxed"
                      value={form.code}
                      onChange={(e) => setField({ code: e.target.value })}
                    />
                  </div>

                  <div className="grid gap-4 sm:grid-cols-2">
                    <div className="space-y-1.5">
                      <Label htmlFor="hk-note">Version note (optional)</Label>
                      <Input
                        id="hk-note"
                        placeholder="What changed in this revision"
                        value={form.note}
                        onChange={(e) => setField({ note: e.target.value })}
                      />
                    </div>
                    <div className="flex items-end gap-3 pb-1">
                      <Switch
                        id="hk-enabled"
                        checked={form.enabled}
                        onCheckedChange={(v) => setField({ enabled: v })}
                      />
                      <Label htmlFor="hk-enabled" className="cursor-pointer">
                        Enable this hook
                      </Label>
                    </div>
                  </div>
                </div>
              )}
            </TabsContent>

            <TabsContent value="dryrun" className="min-h-0 flex-1 overflow-y-auto px-6 py-4">
              <div className="space-y-4">
                <div className="grid gap-3 sm:grid-cols-4">
                  <div className="space-y-1.5">
                    <Label>Test phase</Label>
                    <Select value={dryPhase} onValueChange={(v) => setDryPhase(v as "request" | "response")}>
                      <SelectTrigger size="sm">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="request">Request</SelectItem>
                        <SelectItem value="response">Response</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                  <div className="space-y-1.5">
                    <Label htmlFor="dr-method">Method</Label>
                    <Input
                      id="dr-method"
                      className="h-8 font-mono text-xs"
                      value={sampleMethod}
                      onChange={(e) => setSampleMethod(e.target.value)}
                    />
                  </div>
                  <div className="space-y-1.5 sm:col-span-2">
                    <Label htmlFor="dr-url">URL</Label>
                    <Input
                      id="dr-url"
                      className="h-8 font-mono text-xs"
                      value={sampleUrl}
                      onChange={(e) => setSampleUrl(e.target.value)}
                    />
                  </div>
                </div>

                {dryPhase === "response" && (
                  <div className="w-32 space-y-1.5">
                    <Label htmlFor="dr-status">Status code</Label>
                    <Input
                      id="dr-status"
                      type="number"
                      className="h-8 font-mono text-xs"
                      value={sampleStatus}
                      onChange={(e) => setSampleStatus(e.target.value)}
                    />
                  </div>
                )}

                <div className="grid gap-3 sm:grid-cols-2">
                  <div className="space-y-1.5">
                    <Label htmlFor="dr-headers">Sample headers (Header: Value)</Label>
                    <Textarea
                      id="dr-headers"
                      rows={4}
                      spellCheck={false}
                      className="font-mono text-xs"
                      value={sampleHeaders}
                      onChange={(e) => setSampleHeaders(e.target.value)}
                    />
                  </div>
                  <div className="space-y-1.5">
                    <Label htmlFor="dr-body">Sample body</Label>
                    <Textarea
                      id="dr-body"
                      rows={4}
                      spellCheck={false}
                      className="font-mono text-xs"
                      value={sampleBody}
                      onChange={(e) => setSampleBody(e.target.value)}
                    />
                  </div>
                </div>

                <Button type="button" size="sm" onClick={() => void runDryRun()} disabled={runningDryRun}>
                  {runningDryRun ? <Loader2Icon className="size-3.5 animate-spin" /> : <PlayIcon className="size-3.5" />}
                  {runningDryRun ? "Running…" : "Run Dry-Run"}
                </Button>

                {dryResult && (
                  <div className="space-y-3 rounded-lg border bg-muted/20 p-3">
                    <div className="flex items-center gap-2">
                      <Badge variant={dryResult.ok ? "secondary" : "destructive"}>
                        {dryResult.ok ? "Dry-run OK" : "Dry-run error"}
                      </Badge>
                      {dryResult.applied !== undefined && (
                        <span className="text-xs text-muted-foreground">
                          {dryResult.applied ? "Modified sample" : "No changes"}
                        </span>
                      )}
                    </div>

                    {dryResult.error && (
                      <pre className="overflow-auto rounded-md border border-red-500/30 bg-red-500/10 p-2.5 font-mono text-xs text-red-600 whitespace-pre-wrap dark:text-red-400">
                        {dryResult.error}
                      </pre>
                    )}

                    {dryResult.logs && dryResult.logs.length > 0 && (
                      <div className="space-y-1">
                        <span className="text-xs font-medium text-muted-foreground">Logs</span>
                        <pre className="max-h-32 overflow-auto rounded-md border bg-background p-2.5 font-mono text-xs whitespace-pre-wrap">
                          {dryResult.logs.join("\n")}
                        </pre>
                      </div>
                    )}

                    {dryResult.diff && (
                      <div className="space-y-1">
                        <span className="text-xs font-medium text-muted-foreground">Unified diff</span>
                        <pre className="max-h-56 overflow-auto rounded-md border bg-background p-2.5 font-mono text-xs whitespace-pre-wrap">
                          {dryResult.diff.split("\n").map((line, idx) => (
                            <span
                              // biome-ignore lint/suspicious/noArrayIndexKey: diff lines are positional
                              key={idx}
                              className={cn(
                                "block",
                                line.startsWith("+") && !line.startsWith("+++") && "text-emerald-600 dark:text-emerald-400",
                                line.startsWith("-") && !line.startsWith("---") && "text-red-600 dark:text-red-400",
                              )}
                            >
                              {line}
                            </span>
                          ))}
                        </pre>
                      </div>
                    )}

                    {(dryResult.before !== undefined || dryResult.after !== undefined) && (
                      <div className="grid gap-3 sm:grid-cols-2">
                        <div className="space-y-1">
                          <span className="text-xs font-medium text-muted-foreground">Before</span>
                          <pre className="max-h-56 overflow-auto rounded-md border bg-background p-2.5 font-mono text-xs whitespace-pre-wrap">
                            {formatSnapshot(dryResult.before)}
                          </pre>
                        </div>
                        <div className="space-y-1">
                          <span className="text-xs font-medium text-muted-foreground">After</span>
                          <pre className="max-h-56 overflow-auto rounded-md border bg-background p-2.5 font-mono text-xs whitespace-pre-wrap">
                            {formatSnapshot(dryResult.after)}
                          </pre>
                        </div>
                      </div>
                    )}
                  </div>
                )}
              </div>
            </TabsContent>

            {editing && (
              <TabsContent value="versions" className="min-h-0 flex-1 overflow-y-auto px-6 py-4">
                <div className="space-y-3">
                  <div className="flex items-center justify-between">
                    <span className="text-xs text-muted-foreground">
                      Revision history for {editing.name}
                    </span>
                    <Button
                      size="xs"
                      variant="outline"
                      disabled={loadingVersions}
                      onClick={() => void loadVersions(editing.id)}
                    >
                      <RefreshCwIcon className={cn("size-3", loadingVersions && "animate-spin")} />
                      Refresh
                    </Button>
                  </div>
                  {loadingVersions && versions.length === 0 ? (
                    <p className="text-xs text-muted-foreground">Loading versions…</p>
                  ) : versions.length === 0 ? (
                    <p className="text-xs text-muted-foreground">No saved versions yet.</p>
                  ) : (
                    <div className="space-y-2">
                      {versions.map((v) => {
                        const isActive = v.version === editing.active_version;
                        return (
                          <div key={v.id} className="space-y-2 rounded-lg border p-3">
                            <div className="flex flex-wrap items-center gap-2">
                              <Badge variant={isActive ? "default" : "secondary"} className="font-mono text-xs">
                                v{v.version}
                              </Badge>
                              {isActive && (
                                <Badge variant="outline" className="border-emerald-500/40 text-emerald-600 dark:text-emerald-400">
                                  Active
                                </Badge>
                              )}
                              {v.note && <span className="text-xs">{v.note}</span>}
                              <span className="ml-auto text-xs text-muted-foreground">
                                {v.created_by ? `${v.created_by} · ` : ""}
                                {new Date(v.created_at).toLocaleString()}
                              </span>
                            </div>
                            <pre className="max-h-32 overflow-auto rounded bg-muted/50 p-2 font-mono text-[11px] whitespace-pre-wrap">
                              {v.code}
                            </pre>
                            <div className="flex items-center gap-2">
                              <Button
                                size="xs"
                                variant="outline"
                                onClick={() => {
                                  setField({ code: v.code });
                                  setSheetTab("code");
                                }}
                              >
                                Load in editor
                              </Button>
                              {!isActive && (
                                <Button
                                  size="xs"
                                  variant="secondary"
                                  disabled={rollingBackVersion === v.version}
                                  onClick={() => void rollback(v.version)}
                                >
                                  {rollingBackVersion === v.version ? (
                                    <Loader2Icon className="size-3 animate-spin" />
                                  ) : (
                                    <RotateCcwIcon className="size-3" />
                                  )}
                                  Rollback to v{v.version}
                                </Button>
                              )}
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>
              </TabsContent>
            )}
          </Tabs>

          <SheetFooter className="flex-row justify-end gap-2 border-t px-6 py-4">
            <Button variant="outline" onClick={() => setOpen(false)} disabled={saving}>
              Close
            </Button>
            <Button onClick={() => void save()} disabled={saving || loadingHookDetail}>
              {saving ? "Saving…" : editing ? "Save new version" : "Create hook"}
            </Button>
          </SheetFooter>
        </SheetContent>
      </Sheet>

      <AlertDialog open={deleteTarget !== null} onOpenChange={(o) => !o && setDeleteTarget(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Delete hook &ldquo;{deleteTarget?.name}&rdquo;?</AlertDialogTitle>
            <AlertDialogDescription>
              This deletes the hook and all its saved revisions. This action cannot be undone.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={deleting}>Cancel</AlertDialogCancel>
            <AlertDialogAction
              disabled={deleting}
              onClick={(e) => {
                e.preventDefault();
                void confirmDelete();
              }}
              className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
            >
              {deleting ? "Deleting…" : "Delete"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
