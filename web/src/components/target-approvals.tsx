"use client";

import * as React from "react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import { setVisibleInterval } from "@/lib/polling";
import type { TargetPin, TargetExemption } from "@/lib/types";

export function TargetApprovals({ kind, id }: { kind: "tasks" | "conversations"; id: string }) {
  const [pins, setPins] = React.useState<TargetPin[]>([]);
  const [enabled, setEnabled] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState("");
  const [owner, setOwner] = React.useState<{kind: "tasks" | "conversations"; id: string} | null>(null);
  const generation = React.useRef(0);
  const refresh = React.useCallback(async () => {
    const gen = generation.current;
    try {
      const [state, values] = await Promise.all([api.targetGateState(kind, id), api.targetPins(kind, id)]);
      if (gen !== generation.current) return;
      setOwner(state.scope); setEnabled(state.target_gate); setPins(values.pins); setError("");
    } catch (e) {
      if (gen === generation.current) setError((e as Error).message);
    }
  }, [kind, id]);
  React.useEffect(() => {
    generation.current++;
    setPins([]); setError(""); setOwner(null); setEnabled(false); setBusy(false);
    const stop = setVisibleInterval(refresh, 5000, true);
    return () => { generation.current++; stop(); };
  }, [refresh]);
  const mutate = async (fn: () => Promise<unknown>) => {
    const gen = generation.current;
    setBusy(true);
    try { await fn(); if (gen === generation.current) await refresh(); }
    catch (e) { toast.error((e as Error).message); }
    finally { if (gen === generation.current) setBusy(false); }
  };
  return (
    <details className="rounded-md border p-3">
      <summary className="cursor-pointer text-sm font-medium">Target approvals · {enabled ? "on" : "off"} · {pins.filter(p => p.state === "active").length} active pins</summary>
      <div className="mt-3 space-y-3">
        <label className="flex items-center justify-between gap-3 text-sm">
          Require approval for new targets
          <Switch checked={enabled} disabled={busy || !owner || Boolean(error)} onCheckedChange={value => void mutate(() => api.setTargetGate(kind, id, value))} />
        </label>
        <p className="text-xs text-muted-foreground">{owner ? `Approvals apply to ${owner.kind === "tasks" ? "task" : "conversation"} #${owner.id}.` : "Resolving approval scope…"} Changed addresses need approval again. External proxies choose their own connection address. Shell checks cover declared targets.</p>
        {error && <p role="alert" className="text-sm text-destructive">{error}</p>}
        <div className="max-h-64 space-y-2 overflow-auto">
          {pins.map(pin => (
            <div key={pin.id} className="flex items-start justify-between gap-3 rounded border p-2 text-xs">
              <div className="min-w-0 break-all"><strong>{pin.host}:{pin.port || "*"}</strong> · v{pin.version} · {pin.state}
                <div className="font-mono">{pin.pinned_ips.join(", ")}</div>
                {pin.name_only && <div>Name-only through upstream proxy</div>}
              </div>
              {pin.state === "active" && <Button size="sm" variant="outline" disabled={busy || !owner || Boolean(error)} onClick={() => void mutate(() => api.revokeTargetPin(kind, id, pin.id))}>Revoke</Button>}
            </div>
          ))}
          {!pins.length && <p className="text-xs text-muted-foreground">No target approvals recorded.</p>}
        </div>
      </div>
    </details>
  );
}

export function TargetExemptionsCard() {
  const [text, setText] = React.useState("");
  const [derived, setDerived] = React.useState<TargetExemption[]>([]);
  const [history, setHistory] = React.useState<{ id: number; changed_by: string; changed_at: string }[]>([]);
  const [ready, setReady] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  React.useEffect(() => {
    let alive = true;
    api.targetExemptions().then(r => {
      if (!alive) return;
      setText(JSON.stringify(r.exemptions, null, 2)); setDerived(r.derived); setReady(true);
    }).catch(e => { if (alive) toast.error(e.message); });
    return () => { alive = false; };
  }, []);
  const save = async () => {
    setBusy(true);
    try {
      const values = JSON.parse(text);
      if (!Array.isArray(values)) throw new Error("Enter an array of exact host and port entries.");
      await api.setTargetExemptions(values);
      toast.success("Target exemptions saved");
    } catch (e) { toast.error((e as Error).message); }
    finally { setBusy(false); }
  };
  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader><CardTitle>Target approval exemptions</CardTitle>
        <CardDescription>Exact hosts and ports that can run without a target pin. Asset block rules still apply. A hostname exemption is void if DNS returns private or metadata addresses.</CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        <label className="text-sm" htmlFor="target-exemptions">Exemptions (JSON)</label>
        <Textarea id="target-exemptions" className="min-h-32 font-mono text-xs" value={text} onChange={e => setText(e.target.value)} placeholder={'[{"host":"example.com","port":443,"note":"service"}]'} />
        <Button disabled={!ready || busy} onClick={() => void save()}>Save exemptions</Button>
        <details><summary className="cursor-pointer text-sm">Configured platform endpoints</summary>
          <ul className="mt-2 text-xs">{derived.map(e => <li key={`${e.host}:${e.port}`}>{e.host}:{e.port}</li>)}</ul>
        </details>
        <Button size="sm" variant="outline" onClick={() => void api.targetExemptionHistory().then(r => setHistory(r.changes)).catch(e => toast.error(e.message))}>Load change history</Button>
        {history.map(row => <p className="text-xs" key={row.id}>#{row.id} · {row.changed_by} · {new Date(row.changed_at).toLocaleString()}</p>)}
      </CardContent>
    </Card>
  );
}
