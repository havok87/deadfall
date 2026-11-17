"use client";

import { setVisibleInterval } from "@/lib/polling";
import * as React from "react";
import { api } from "@/lib/api";
import type { CoverageLedger } from "@/lib/types";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";

export function RiskCoverage({ taskId, enabled }: { taskId: string; enabled: boolean }) {
  const [ledger, setLedger] = React.useState<CoverageLedger | null>(null);
  const [error, setError] = React.useState("");
  const [limit, setLimit] = React.useState(50);
  React.useEffect(() => {
    let active = true;
    setLedger(null);
    setLimit(50);
    const load = async () => {
      try {
        const data = await api.taskCoverage(taskId);
        if (active) { setLedger(data); setError(""); }
      } catch (e) {
        if (active) setError(e instanceof Error ? e.message : "Unable to load coverage");
      }
    };
    const timer = enabled ? setVisibleInterval(load, 10000, true) : undefined;
    return () => { active = false; timer?.(); };
  }, [taskId, enabled]);
  if (!enabled) return null;
  return (
    <Card>
      <CardHeader><CardTitle className="text-sm">Risk coverage</CardTitle></CardHeader>
      <CardContent className="space-y-4 text-sm">
        {error && <p role="alert" className="text-destructive">{error}</p>}
        {!ledger ? <p>Loading risk coverage…</p> : <>
          <div className="flex items-center gap-2">
            <Badge variant={ledger.completeness.complete ? "secondary" : "outline"}>
              {ledger.completeness.state.replaceAll("_", " ")}
            </Badge>
            <span>{ledger.entries.length} entries · {ledger.gaps.length} open gaps</span>
          </div>
          <p>{ledger.completeness.caveat}</p>
          <p><strong>Unexamined classes:</strong> {ledger.unexamined.join(", ") || "None declared without an entry"}</p>
          {!!Object.keys(ledger.findings_by_class).length && (
            <p><strong>Recorded findings:</strong> {Object.entries(ledger.findings_by_class).map(([name, count]) => `${name}: ${count}`).join(", ")}</p>
          )}
          {!!ledger.gaps.length && <details open>
            <summary>Open coverage gaps</summary>
            <ul className="mt-2 list-disc space-y-1 pl-5">
              {ledger.gaps.slice(0, limit).map((gap, i) => (
                <li key={i}>{gap.risk_area} · {gap.surface ? `${gap.surface} · ` : ""}{gap.kind.replaceAll("_", " ")}</li>
              ))}
            </ul>
          </details>}
          <div className="overflow-x-auto">
            <table className="w-full text-left">
              <thead><tr>{["Surface", "Risk class", "Outcome", "Evidence / reason"].map(v => <th key={v} className="border-b p-2">{v}</th>)}</tr></thead>
              <tbody>{ledger.entries.slice(0, limit).map((entry, i) => (
                <tr key={i} className="border-b">
                  <td className="max-w-80 break-words p-2">{entry.surface}</td>
                  <td className="p-2">{entry.risk_area}</td>
                  <td className="p-2">{entry.outcome.replaceAll("_", " ")}</td>
                  <td className="max-w-96 break-words p-2">{[entry.evidence, entry.reason].filter(Boolean).join(" · ") || "Not recorded"}</td>
                </tr>
              ))}</tbody>
            </table>
          </div>
          {Math.max(ledger.entries.length, ledger.gaps.length) > limit &&
            <Button variant="outline" size="sm" onClick={() => setLimit(limit + 100)}>Show more</Button>}
        </>}
      </CardContent>
    </Card>
  );
}
