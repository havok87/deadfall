"use client";

import * as React from "react";

import { CheckIcon, PlusIcon, ShieldAlertIcon, ShieldCheckIcon, Trash2Icon, XCircleIcon } from "lucide-react";
import { toast } from "sonner";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect } from "@/components/ui/native-select";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api";
import type { EgressGrantKind, TaskEgressGrantsResp } from "@/lib/types";

export function EgressAllowlistCard({ taskId }: { taskId: string }) {
  const [targetGate, setTargetGate] = React.useState(false);
  const [togglingGate, setTogglingGate] = React.useState(false);
  const [data, setData] = React.useState<TaskEgressGrantsResp>({
    grants: [],
    pending_requests: [],
    unapproved_scope: [],
    decisions: [],
  });
  const [kind, setKind] = React.useState<EgressGrantKind>("domain_suffix");
  const [value, setValue] = React.useState("");
  const [note, setNote] = React.useState("");
  const [adding, setAdding] = React.useState(false);

  const load = React.useCallback(async () => {
    try {
      const [gateRes, grantsRes] = await Promise.all([
        api.targetGateState("tasks", taskId),
        api.taskEgressGrants(taskId),
      ]);
      setTargetGate(Boolean(gateRes.target_gate));
      setData(grantsRes);
    } catch {
      // Keep previous snapshot on transient errors.
    }
  }, [taskId]);

  React.useEffect(() => {
    void load();
  }, [load]);

  async function toggleGate(next: boolean) {
    setTogglingGate(true);
    try {
      await api.setTargetGate("tasks", taskId, next);
      setTargetGate(next);
      toast.success(next ? "Target Gate enabled for this task" : "Target Gate disabled for this task");
    } catch (e) {
      toast.error("Failed to update Target Gate: " + (e as Error).message);
    } finally {
      setTogglingGate(false);
    }
  }

  async function addGrant(e?: React.FormEvent) {
    e?.preventDefault();
    if (!value.trim()) return;
    setAdding(true);
    try {
      await api.createEgressGrant(taskId, { kind, value: value.trim(), note: note.trim() });
      setValue("");
      setNote("");
      toast.success("Egress grant approved");
      await load();
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setAdding(false);
    }
  }

  async function approveScopeItem(itemKind: string, itemValue: string) {
    const grantKind: EgressGrantKind =
      itemKind === "root_domain"
        ? "domain_suffix"
        : itemKind === "subdomain"
          ? "domain"
          : itemKind === "ip" || itemKind === "cidr"
            ? itemKind
            : "domain";
    try {
      await api.createEgressGrant(taskId, { kind: grantKind, value: itemValue, note: "Approved from coverage scope" });
      toast.success(`Approved egress for ${itemValue}`);
      await load();
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  async function approvePending(grantId: number) {
    try {
      await api.approveEgressGrant(taskId, grantId);
      toast.success("Scope request approved");
      await load();
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  async function revokeGrant(grantId: number) {
    try {
      await api.revokeEgressGrant(taskId, grantId);
      toast.success("Egress grant revoked");
      await load();
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  async function removeGrant(grantId: number) {
    try {
      await api.deleteEgressGrant(taskId, grantId);
      await load();
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  return (
    <Card>
      <CardHeader className="flex flex-row items-start justify-between gap-4">
        <div>
          <CardTitle className="flex items-center gap-2 text-base">
            {targetGate ? (
              <ShieldCheckIcon className="size-4 text-emerald-500" />
            ) : (
              <ShieldAlertIcon className="size-4 text-amber-500" />
            )}
            Target Gate &amp; Operator Egress Allowlist
          </CardTitle>
          <CardDescription>
            Operator-owned egress grants are enforced separately from agent coverage scope. Company grants freeze their
            domain/CIDR snapshot at approval time.
          </CardDescription>
        </div>
        <div className="flex items-center gap-2">
          <Label htmlFor={`target-gate-${taskId}`} className="text-xs text-muted-foreground">
            Target Gate
          </Label>
          <Switch
            id={`target-gate-${taskId}`}
            checked={targetGate}
            disabled={togglingGate}
            onCheckedChange={(v) => void toggleGate(v)}
          />
        </div>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        {data.unapproved_scope.length > 0 && (
          <Alert>
            <ShieldAlertIcon className="size-4" />
            <AlertTitle className="text-sm">
              {data.unapproved_scope.length} coverage-only scope item(s) not yet approved for egress
            </AlertTitle>
            <AlertDescription className="mt-2 flex flex-wrap gap-1.5">
              {data.unapproved_scope.slice(0, 12).map((item) => (
                <div
                  key={`${item.kind}:${item.value}`}
                  className="bg-muted flex items-center gap-1.5 rounded border px-2 py-0.5 text-xs"
                >
                  <span className="font-mono">{item.value}</span>
                  <Button
                    type="button"
                    size="sm"
                    variant="ghost"
                    className="h-5 px-1.5 text-[11px]"
                    onClick={() => void approveScopeItem(item.kind, item.value)}
                  >
                    <CheckIcon className="mr-0.5 size-3" />
                    Approve
                  </Button>
                </div>
              ))}
            </AlertDescription>
          </Alert>
        )}

        {data.pending_requests.length > 0 && (
          <div className="rounded-md border border-amber-500/40 bg-amber-500/5 p-3">
            <p className="mb-2 text-xs font-medium text-amber-600 dark:text-amber-400">
              Pending agent network scope requests ({data.pending_requests.length})
            </p>
            <div className="flex flex-col gap-2">
              {data.pending_requests.map((req) => (
                <div key={req.id} className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <div className="flex items-center gap-2">
                    <Badge variant="outline">{req.kind}</Badge>
                    <span className="font-mono font-medium">{req.value}</span>
                    {req.note && <span className="text-muted-foreground">— {req.note}</span>}
                  </div>
                  <div className="flex items-center gap-1">
                    <Button size="sm" variant="default" className="h-6 text-xs" onClick={() => void approvePending(req.id)}>
                      Approve
                    </Button>
                    <Button size="sm" variant="outline" className="h-6 text-xs" onClick={() => void revokeGrant(req.id)}>
                      Deny
                    </Button>
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        <form onSubmit={addGrant} className="flex flex-wrap items-center gap-2">
          <NativeSelect
            value={kind}
            onChange={(e) => setKind(e.target.value as EgressGrantKind)}
            className="w-36 text-xs"
          >
            <option value="domain_suffix">Domain suffix</option>
            <option value="domain">Exact domain</option>
            <option value="ip">IP</option>
            <option value="cidr">CIDR</option>
            <option value="company">Company ID (freeze)</option>
          </NativeSelect>
          <Input
            className="min-w-44 flex-1 font-mono text-xs"
            placeholder="example.com or 10.0.0.0/24"
            value={value}
            onChange={(e) => setValue(e.target.value)}
          />
          <Input
            className="w-48 text-xs"
            placeholder="Note (optional)"
            value={note}
            onChange={(e) => setNote(e.target.value)}
          />
          <Button type="submit" size="sm" disabled={adding || !value.trim()}>
            <PlusIcon data-icon="inline-start" />
            Add Grant
          </Button>
        </form>

        {data.grants.length > 0 && (
          <div className="flex flex-col gap-1.5">
            <p className="text-xs font-medium text-muted-foreground">Enforced Grants ({data.grants.length})</p>
            <div className="divide-y rounded-md border">
              {data.grants.map((g) => (
                <div key={g.id} className="flex flex-wrap items-center justify-between gap-2 px-3 py-1.5 text-xs">
                  <div className="flex flex-wrap items-center gap-2">
                    <Badge variant={g.status === "approved" ? "default" : "secondary"}>{g.status}</Badge>
                    <Badge variant="outline">{g.kind}</Badge>
                    <span className="font-mono">{g.value}</span>
                    {g.kind === "company" && (
                      <span className="text-muted-foreground">({g.frozen_entries?.length ?? 0} frozen entries)</span>
                    )}
                    {g.note && <span className="text-muted-foreground">· {g.note}</span>}
                  </div>
                  <div className="flex items-center gap-1">
                    {g.status === "approved" && (
                      <Button size="icon" variant="ghost" className="size-6" title="Revoke" onClick={() => void revokeGrant(g.id)}>
                        <XCircleIcon className="size-3.5" />
                      </Button>
                    )}
                    <Button size="icon" variant="ghost" className="size-6" title="Delete" onClick={() => void removeGrant(g.id)}>
                      <Trash2Icon className="size-3.5" />
                    </Button>
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        {data.decisions.length > 0 && (
          <div className="flex flex-col gap-1.5">
            <p className="text-xs font-medium text-muted-foreground">
              Recent Proxy / Egress Decisions ({data.decisions.length})
            </p>
            <div className="max-h-40 divide-y overflow-auto rounded-md border font-mono text-[11px]">
              {data.decisions.slice(0, 20).map((d) => (
                <div key={d.id} className="flex items-center justify-between gap-2 px-2.5 py-1">
                  <div className="flex items-center gap-2 truncate">
                    <Badge variant={d.decision === "allow" ? "default" : "destructive"} className="text-[10px]">
                      {d.decision}
                    </Badge>
                    <span className="truncate">
                      {d.host || d.ip}
                      {d.port ? `:${d.port}` : ""}
                    </span>
                    {d.reason && <span className="text-muted-foreground truncate">— {d.reason}</span>}
                  </div>
                  <span className="text-muted-foreground shrink-0">{d.source}</span>
                </div>
              ))}
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
