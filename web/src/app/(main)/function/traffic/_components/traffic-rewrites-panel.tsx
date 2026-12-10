"use client";

import * as React from "react";

import { PencilIcon, PlusIcon, RefreshCwIcon, SlidersHorizontalIcon, Trash2Icon } from "lucide-react";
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
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { TrafficPhase, TrafficRewriteRule } from "@/lib/types";
import { cn } from "@/lib/utils";

const ACTIONS: { value: string; label: string; hint: string }[] = [
  { value: "set_header", label: "Set header", hint: "Sets header `target` to `value`" },
  { value: "add_header", label: "Add header", hint: "Appends header `target`: `value`" },
  { value: "remove_header", label: "Remove header", hint: "Removes header named `target`" },
  { value: "replace_header", label: "Replace in header", hint: "Replaces `value` with `replace_with` inside header `target`" },
  { value: "replace_body", label: "Replace in body", hint: "Replaces `value` with `replace_with` in body" },
  { value: "replace_url", label: "Replace in URL", hint: "Replaces `value` with `replace_with` in URL" },
  { value: "set_query_param", label: "Set query param", hint: "Sets query parameter `target` to `value`" },
  { value: "remove_query_param", label: "Remove query param", hint: "Removes query parameter `target`" },
];

type RuleForm = {
  name: string;
  enabled: boolean;
  priority: string;
  phase: TrafficPhase;
  match_host: string;
  match_path: string;
  match_method: string;
  action: string;
  target: string;
  value: string;
  replace_with: string;
  note: string;
};

const defaultForm = (): RuleForm => ({
  name: "",
  enabled: true,
  priority: "100",
  phase: "request",
  match_host: "",
  match_path: "",
  match_method: "",
  action: "set_header",
  target: "",
  value: "",
  replace_with: "",
  note: "",
});

export function TrafficRewritesPanel() {
  const [rules, setRules] = React.useState<TrafficRewriteRule[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [open, setOpen] = React.useState(false);
  const [editing, setEditing] = React.useState<TrafficRewriteRule | null>(null);
  const [form, setForm] = React.useState<RuleForm>(defaultForm());
  const [saving, setSaving] = React.useState(false);
  const [deleteTarget, setDeleteTarget] = React.useState<TrafficRewriteRule | null>(null);
  const [deleting, setDeleting] = React.useState(false);

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      setRules(await api.trafficRewriteRules());
    } catch (e) {
      toast.error(`Failed to load rewrite rules: ${(e as Error).message}`);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  const setField = (patch: Partial<RuleForm>) => setForm((cur) => ({ ...cur, ...patch }));

  const openNew = () => {
    setEditing(null);
    setForm(defaultForm());
    setOpen(true);
  };

  const openEdit = (r: TrafficRewriteRule) => {
    setEditing(r);
    setForm({
      name: r.name,
      enabled: r.enabled,
      priority: String(r.priority),
      phase: r.phase,
      match_host: r.match_host,
      match_path: r.match_path,
      match_method: r.match_method,
      action: r.action,
      target: r.target,
      value: r.value,
      replace_with: r.replace_with,
      note: r.note,
    });
    setOpen(true);
  };

  async function save() {
    const name = form.name.trim();
    if (!name) {
      toast.error("Rule name is required");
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
      enabled: form.enabled,
      priority,
      phase: form.phase,
      match_host: form.match_host.trim(),
      match_path: form.match_path.trim(),
      match_method: form.match_method.trim().toUpperCase(),
      action: form.action,
      target: form.target.trim(),
      value: form.value,
      replace_with: form.replace_with,
      note: form.note.trim(),
    };
    try {
      if (editing) {
        await api.updateTrafficRewriteRule(editing.id, payload);
        toast.success("Rewrite rule updated");
      } else {
        await api.createTrafficRewriteRule(payload);
        toast.success("Rewrite rule created");
      }
      setOpen(false);
      await load();
    } catch (e) {
      toast.error(`Save failed: ${(e as Error).message}`);
    } finally {
      setSaving(false);
    }
  }

  async function toggleRule(r: TrafficRewriteRule) {
    setRules((prev) => prev.map((x) => (x.id === r.id ? { ...x, enabled: !x.enabled } : x)));
    try {
      await api.toggleTrafficRewriteRule(r.id, !r.enabled);
      await load();
    } catch (e) {
      setRules((prev) => prev.map((x) => (x.id === r.id ? { ...x, enabled: r.enabled } : x)));
      toast.error(`Toggle failed: ${(e as Error).message}`);
    }
  }

  async function confirmDelete() {
    if (!deleteTarget) return;
    setDeleting(true);
    try {
      await api.deleteTrafficRewriteRule(deleteTarget.id);
      toast.success("Rewrite rule deleted");
      setDeleteTarget(null);
      await load();
    } catch (e) {
      toast.error(`Delete failed: ${(e as Error).message}`);
    } finally {
      setDeleting(false);
    }
  }

  const actionMeta = ACTIONS.find((a) => a.value === form.action);
  const actionOptions = actionMeta ? ACTIONS : [...ACTIONS, { value: form.action, label: form.action, hint: "" }];

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="text-xs text-muted-foreground">
          Declarative rules executed in priority order by the capture proxy and inline replay.
        </p>
        <div className="flex items-center gap-2">
          <Button variant="outline" size="sm" onClick={() => void load()} disabled={loading}>
            <RefreshCwIcon className={cn("size-3.5", loading && "animate-spin")} />
            Refresh
          </Button>
          <Button size="sm" onClick={openNew}>
            <PlusIcon className="size-3.5" />
            Create rule
          </Button>
        </div>
      </div>

      <Card className="py-0">
        <CardContent className="p-0">
          {loading && rules.length === 0 ? (
            <p className="p-6 text-sm text-muted-foreground">Loading rewrite rules…</p>
          ) : rules.length === 0 ? (
            <div className="flex flex-col items-center justify-center gap-2 py-14 text-center">
              <SlidersHorizontalIcon className="size-8 text-muted-foreground/40" />
              <p className="text-sm text-muted-foreground">No traffic rewrite rules configured yet</p>
              <Button size="sm" variant="outline" onClick={openNew}>
                <PlusIcon className="size-3.5" />
                Create the first rule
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
                  <TableHead>Action</TableHead>
                  <TableHead className="w-20 text-center">Enabled</TableHead>
                  <TableHead className="w-20 text-right" />
                </TableRow>
              </TableHeader>
              <TableBody>
                {rules.map((r) => (
                  <TableRow key={r.id} className={!r.enabled ? "opacity-50" : undefined}>
                    <TableCell className="font-mono text-xs tabular-nums">{r.priority}</TableCell>
                    <TableCell>
                      <div className="flex flex-col gap-0.5">
                        <span className="text-sm font-medium">{r.name}</span>
                        {r.note && <span className="text-xs text-muted-foreground">{r.note}</span>}
                      </div>
                    </TableCell>
                    <TableCell>
                      <Badge variant="outline" className="text-[11px] capitalize">
                        {r.phase}
                      </Badge>
                    </TableCell>
                    <TableCell className="font-mono text-xs">
                      {[
                        r.match_method && `method=${r.match_method}`,
                        r.match_host && `host=${r.match_host}`,
                        r.match_path && `path=${r.match_path}`,
                      ]
                        .filter(Boolean)
                        .join(" · ") || <span className="text-muted-foreground">Any</span>}
                    </TableCell>
                    <TableCell className="font-mono text-xs">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <Badge variant="secondary" className="font-mono text-[10px]">
                          {r.action}
                        </Badge>
                        {r.target && <span className="truncate">{r.target}</span>}
                        {r.value && <span className="text-muted-foreground truncate">= {r.value}</span>}
                        {r.replace_with && <span className="text-muted-foreground truncate">-&gt; {r.replace_with}</span>}
                      </div>
                    </TableCell>
                    <TableCell className="text-center">
                      <Switch checked={r.enabled} onCheckedChange={() => void toggleRule(r)} />
                    </TableCell>
                    <TableCell className="text-right">
                      <div className="flex items-center justify-end gap-0.5">
                        <Button size="icon-xs" variant="ghost" onClick={() => openEdit(r)} aria-label="Edit rule">
                          <PencilIcon className="size-3.5" />
                        </Button>
                        <Button
                          size="icon-xs"
                          variant="ghost"
                          className="text-destructive hover:text-destructive"
                          onClick={() => setDeleteTarget(r)}
                          aria-label="Delete rule"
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
        <SheetContent side="right" className="flex flex-col gap-0 p-0 sm:max-w-lg">
          <SheetHeader className="border-b px-6 py-4">
            <SheetTitle>{editing ? "Edit rewrite rule" : "Create rewrite rule"}</SheetTitle>
            <SheetDescription className="text-xs">
              Configure matching conditions and transformation action for intercepted HTTP traffic.
            </SheetDescription>
          </SheetHeader>

          <div className="min-h-0 flex-1 space-y-4 overflow-y-auto px-6 py-5">
            <div className="grid gap-4 sm:grid-cols-3">
              <div className="space-y-1.5 sm:col-span-2">
                <Label htmlFor="rw-name">Name</Label>
                <Input
                  id="rw-name"
                  placeholder="e.g. Inject debug header"
                  value={form.name}
                  onChange={(e) => setField({ name: e.target.value })}
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="rw-priority">Priority</Label>
                <Input
                  id="rw-priority"
                  type="number"
                  value={form.priority}
                  onChange={(e) => setField({ priority: e.target.value })}
                />
              </div>
            </div>

            <div className="grid gap-4 sm:grid-cols-2">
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
                <Label htmlFor="rw-method">Match method (optional)</Label>
                <Input
                  id="rw-method"
                  className="font-mono"
                  placeholder="GET, POST (empty = any)"
                  value={form.match_method}
                  onChange={(e) => setField({ match_method: e.target.value })}
                />
              </div>
            </div>

            <div className="grid gap-4 sm:grid-cols-2">
              <div className="space-y-1.5">
                <Label htmlFor="rw-host">Match host (optional)</Label>
                <Input
                  id="rw-host"
                  className="font-mono"
                  placeholder="api.example.com"
                  value={form.match_host}
                  onChange={(e) => setField({ match_host: e.target.value })}
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="rw-path">Match path (optional)</Label>
                <Input
                  id="rw-path"
                  className="font-mono"
                  placeholder="/api/v1/"
                  value={form.match_path}
                  onChange={(e) => setField({ match_path: e.target.value })}
                />
              </div>
            </div>

            <div className="space-y-1.5">
              <Label>Action</Label>
              <Select value={form.action} onValueChange={(v) => setField({ action: v })}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {actionOptions.map((a) => (
                    <SelectItem key={a.value} value={a.value}>
                      {a.label} ({a.value})
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              {actionMeta?.hint && <p className="text-xs text-muted-foreground">{actionMeta.hint}</p>}
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="rw-target">Target (header / query key)</Label>
              <Input
                id="rw-target"
                className="font-mono"
                placeholder="e.g. Authorization or debug"
                value={form.target}
                onChange={(e) => setField({ target: e.target.value })}
              />
            </div>

            <div className="grid gap-4 sm:grid-cols-2">
              <div className="space-y-1.5">
                <Label htmlFor="rw-value">Value / pattern</Label>
                <Input
                  id="rw-value"
                  className="font-mono"
                  placeholder="Header value or search string"
                  value={form.value}
                  onChange={(e) => setField({ value: e.target.value })}
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="rw-replace">Replace with (optional)</Label>
                <Input
                  id="rw-replace"
                  className="font-mono"
                  placeholder="Replacement string"
                  value={form.replace_with}
                  onChange={(e) => setField({ replace_with: e.target.value })}
                />
              </div>
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="rw-note">Note (optional)</Label>
              <Textarea
                id="rw-note"
                rows={2}
                placeholder="Purpose of this rewrite rule"
                value={form.note}
                onChange={(e) => setField({ note: e.target.value })}
              />
            </div>

            <div className="flex items-center gap-3 pt-1">
              <Switch
                id="rw-enabled"
                checked={form.enabled}
                onCheckedChange={(v) => setField({ enabled: v })}
              />
              <Label htmlFor="rw-enabled" className="cursor-pointer">
                Enable this rule
              </Label>
            </div>
          </div>

          <SheetFooter className="flex-row justify-end gap-2 border-t px-6 py-4">
            <Button variant="outline" onClick={() => setOpen(false)} disabled={saving}>
              Cancel
            </Button>
            <Button onClick={() => void save()} disabled={saving}>
              {saving ? "Saving…" : "Save"}
            </Button>
          </SheetFooter>
        </SheetContent>
      </Sheet>

      <AlertDialog open={deleteTarget !== null} onOpenChange={(o) => !o && setDeleteTarget(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Delete rewrite rule &ldquo;{deleteTarget?.name}&rdquo;?</AlertDialogTitle>
            <AlertDialogDescription>This action cannot be undone.</AlertDialogDescription>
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
