"use client";

import { setVisibleInterval } from "@/lib/polling";
import * as React from "react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { IntentSkillStatus, SkillPolicyMode, TaskSkillReport } from "@/lib/types";

const MODES = { off: "Off", shadow: "Observe", enforce: "Enforce" };

function IntentSkills({ taskId, intent, reload }: { taskId: string; intent: IntentSkillStatus; reload: () => void }) {
  const [editing, setEditing] = React.useState(false);
  const [names, setNames] = React.useState("");
  const [reason, setReason] = React.useState("");
  const [error, setError] = React.useState("");
  const [saving, setSaving] = React.useState(false);
  const last = intent.last_run;

  function edit() {
    setNames(intent.required_skills.join(", "));
    setReason(intent.skill_rationale || intent.no_skill_reason);
    setError("");
    setEditing(true);
  }

  async function save() {
    const required_skills = names
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    setSaving(true);
    try {
      await api.setIntentSkills(taskId, intent.id, {
        required_skills,
        skill_rationale: required_skills.length ? reason.trim() : "",
        no_skill_reason: required_skills.length ? "" : reason.trim(),
      });
      setEditing(false);
      reload();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setSaving(false);
    }
  }

  return (
    <article className="space-y-3 border-t py-4">
      <div className="flex items-start gap-2">
        <span className="font-mono text-xs text-muted-foreground">#{intent.id}</span>
        <p className="min-w-0 flex-1 text-sm font-medium">{intent.summary}</p>
        <Badge variant="outline">{intent.state}</Badge>
      </div>
      <div className="grid gap-3 text-sm md:grid-cols-2">
        <div>
          <p className="font-medium">Selected</p>
          <p className="break-words text-muted-foreground">
            {intent.required_skills.join(", ") || (intent.no_skill_reason ? "No skill needed" : "Not selected")}
          </p>
          <p className="text-muted-foreground">{intent.skill_rationale || intent.no_skill_reason}</p>
          {intent.selection_error && <p className="text-amber-600">{intent.selection_error}</p>}
        </div>
        <div>
          <p className="font-medium">Last prerequisite check</p>
          {last ? (
            <>
              <p>
                {MODES[last.mode]} · {last.status.replaceAll("_", " ")} · {new Date(last.at).toLocaleString()}
              </p>
              {last.error && <p className="text-amber-600">{last.error}</p>}
              <p className="text-xs text-muted-foreground">
                Selection at that check: {last.required_skills.join(", ") || last.no_skill_reason || "none"}
              </p>
            </>
          ) : (
            <p className="text-muted-foreground">No runtime record</p>
          )}
        </div>
      </div>
      <div className="space-y-1 text-sm">
        <p className="font-medium">Observed loads</p>
        {intent.loads.length ? (
          intent.loads.map((load) => (
            <div key={`${load.skill}-${load.source}`} className="flex flex-wrap items-center gap-x-2">
              <span>{load.skill}</span>
              <Badge variant="secondary">{load.status}</Badge>
              <span className="text-xs text-muted-foreground">
                {load.source} · {new Date(load.at).toLocaleString()}
              </span>
              {load.sha256 && (
                <code title={load.sha256} className="text-xs text-muted-foreground">
                  sha256:{load.sha256.slice(0, 12)}
                </code>
              )}
              {load.error && <span className="text-amber-600">{load.error}</span>}
            </div>
          ))
        ) : (
          <p className="text-muted-foreground">No recorded loads</p>
        )}
      </div>
      {editing ? (
        <div className="space-y-2 rounded border p-3">
          <Input
            aria-label={`Required skills for intent ${intent.id}`}
            placeholder="Exact skill names, separated by commas"
            value={names}
            onChange={(e) => setNames(e.target.value)}
          />
          <Textarea
            aria-label={`Skill rationale for intent ${intent.id}`}
            placeholder="Explain why these skills apply, or why no skill is needed"
            value={reason}
            onChange={(e) => setReason(e.target.value)}
          />
          {error && (
            <p role="alert" className="text-sm text-destructive">
              {error}
            </p>
          )}
          <div className="flex gap-2">
            <Button size="sm" disabled={saving || !reason.trim()} onClick={save}>
              Save selection
            </Button>
            <Button size="sm" variant="ghost" onClick={() => setEditing(false)}>
              Cancel
            </Button>
          </div>
        </div>
      ) : (
        <Button size="sm" variant="outline" disabled={intent.state === "running"} onClick={edit}>
          {intent.state === "running" ? "Pause worker to edit" : "Edit selection"}
        </Button>
      )}
    </article>
  );
}

export function SkillsTab({ taskId }: { taskId: string }) {
  const [report, setReport] = React.useState<TaskSkillReport | null>(null);
  const [error, setError] = React.useState("");
  const [saving, setSaving] = React.useState(false);
  const reload = React.useCallback(async () => {
    try {
      setReport(await api.taskSkills(taskId));
      setError("");
    } catch (e) {
      setError((e as Error).message);
    }
  }, [taskId]);
  React.useEffect(() => {
    const timer = setVisibleInterval(reload, 5000, true);
    return () => timer?.();
  }, [reload]);

  async function changeMode(mode: SkillPolicyMode | "inherit") {
    setSaving(true);
    try {
      await api.setTaskSkillPolicy(taskId, mode);
      await reload();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setSaving(false);
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>Skill prerequisites</CardTitle>
        <CardDescription>
          Compare what each intent selected with the instructions actually loaded. A load confirms delivery, not that
          the worker followed the skill.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {error && (
          <p role="alert" className="text-sm text-destructive">
            {error}
          </p>
        )}
        {report ? (
          <>
            <div className="flex flex-wrap items-center gap-3">
              <label htmlFor="skill-policy-mode" className="text-sm font-medium">
                This task
              </label>
              <select
                id="skill-policy-mode"
                className="rounded border bg-background px-3 py-2 text-sm"
                disabled={saving}
                value={report.override || "inherit"}
                onChange={(e) => void changeMode(e.target.value as SkillPolicyMode | "inherit")}
              >
                <option value="inherit">Use default ({MODES[report.default_mode]})</option>
                {Object.entries(MODES).map(([value, label]) => (
                  <option key={value} value={value}>
                    {label}
                  </option>
                ))}
              </select>
              <Badge variant="secondary">{MODES[report.mode]} active</Badge>
            </div>
            <p className="text-sm text-muted-foreground">
              Observe records gaps without blocking. Enforce loads prerequisites before new workers start. Off restores
              optional loading. Changes apply to new worker sessions.
            </p>
            <details className="text-sm">
              <summary className="cursor-pointer font-medium">Available to workers ({report.catalog.length})</summary>
              <ul className="mt-2 space-y-1">
                {report.catalog.map((skill) => (
                  <li key={skill.name}>
                    <strong>{skill.name}</strong> — {skill.description}
                  </li>
                ))}
              </ul>
            </details>
            <p className="text-sm text-muted-foreground">
              {report.intents.filter((i) => !i.selection_error).length} of {report.intents.length} intents have valid
              selections.
            </p>
            {report.intents.map((intent) => (
              <IntentSkills key={intent.id} taskId={taskId} intent={intent} reload={reload} />
            ))}
            {!report.intents.length && <p className="text-sm text-muted-foreground">No intents yet.</p>}
          </>
        ) : (
          !error && <p className="text-sm text-muted-foreground">Loading skill activity…</p>
        )}
      </CardContent>
    </Card>
  );
}
