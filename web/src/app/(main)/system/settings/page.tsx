"use client";

import { NoiseProfileCard } from "./noise-profile-card";
import { TargetExemptionsCard } from "@/components/target-approvals";

import * as React from "react";

import {
  CheckCircle2Icon,
  CpuIcon,
  DatabaseIcon,
  FlaskConicalIcon,
  GaugeIcon,
  KeyboardIcon,
  Loader2Icon,
  PlugZapIcon,
  PlusIcon,
  RadioTowerIcon,
  SearchIcon,
  ShieldAlertIcon,
  Trash2Icon,
  XCircleIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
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
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api";
import { CHAT_SEND_MODE_OPTIONS, type ChatSendMode, setChatSendMode, useChatSendMode } from "@/lib/chat-send-mode";
import type { ArchiveStorageConfig, PacingMode, ProxyPoolEntry, Settings } from "@/lib/types";
import { cn } from "@/lib/utils";

export default function SystemSettingsPage() {
  const [trafficCapture, setTrafficCapture] = React.useState(false);
  const [agentTrafficBinding, setAgentTrafficBinding] = React.useState(false);
  const [webSearch, setWebSearch] = React.useState(false);
  const [backend, setBackend] = React.useState("ddgs");
  const [braveKeySet, setBraveKeySet] = React.useState(false);
  const [braveKeyInput, setBraveKeyInput] = React.useState("");
  const [tavilyKeySet, setTavilyKeySet] = React.useState(false);
  const [tavilyKeyInput, setTavilyKeyInput] = React.useState("");
  const [savingTavilyKey, setSavingTavilyKey] = React.useState(false);
  const [keenableKeySet, setKeenableKeySet] = React.useState(false);
  const [keenableKeyInput, setKeenableKeyInput] = React.useState("");
  const [savingKeenableKey, setSavingKeenableKey] = React.useState(false);
  const [proxyInput, setProxyInput] = React.useState("");
  const [savingProxy, setSavingProxy] = React.useState(false);
  const [globalProxyInput, setGlobalProxyInput] = React.useState("");
  const [savingGlobalProxy, setSavingGlobalProxy] = React.useState(false);
  const [testingGlobalProxy, setTestingGlobalProxy] = React.useState(false);
  const [globalProxyTestResult, setGlobalProxyTestResult] = React.useState<{
    ok: boolean;
    latency_ms?: number;
    status_code?: number;
    error?: string;
  } | null>(null);
  const [proxyPool, setProxyPool] = React.useState<ProxyPoolEntry[]>([]);
  const [poolLoading, setPoolLoading] = React.useState(true);
  const [testingProxyId, setTestingProxyId] = React.useState<number | null>(null);
  const [activatingProxyId, setActivatingProxyId] = React.useState<number | null>(null);
  const [deletingProxyId, setDeletingProxyId] = React.useState<number | null>(null);
  const [addProxyOpen, setAddProxyOpen] = React.useState(false);
  const [newProxyName, setNewProxyName] = React.useState("");
  const [newProxyUrl, setNewProxyUrl] = React.useState("");
  const [newProxyNote, setNewProxyNote] = React.useState("");
  const [creatingProxy, setCreatingProxy] = React.useState(false);
  const [testing, setTesting] = React.useState(false);
  const [loaded, setLoaded] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  const [savingKey, setSavingKey] = React.useState(false);
  const [pyInterp, setPyInterp] = React.useState("");
  const [workers, setWorkers] = React.useState("3");
  const [savingWorkers, setSavingWorkers] = React.useState(false);
  // Operation constraint injection scope (both on by default).
  const [injectPlanner, setInjectPlanner] = React.useState(true);
  const [injectWorker, setInjectWorker] = React.useState(true);
  const [noaCompaction, setNoaCompaction] = React.useState(false);
  const [pacingMode, setPacingMode] = React.useState<PacingMode>("off");
  const [pacingBase, setPacingBase] = React.useState("0");
  const [pacingJitter, setPacingJitter] = React.useState("0");
  const [pacingIncrement, setPacingIncrement] = React.useState("0");
  const [pacingMax, setPacingMax] = React.useState("0");
  const [savingPacing, setSavingPacing] = React.useState(false);
  // Pure frontend preference: bypasses /api/settings, reads and writes localStorage directly.
  const sendMode = useChatSendMode();

  const apply = React.useCallback((s: Settings) => {
    setTrafficCapture(!!s.traffic_capture);
    setAgentTrafficBinding(!!s.agent_traffic_binding);
    setWebSearch(!!s.web_search_enabled);
    setBackend(s.web_search_backend || "ddgs");
    setBraveKeySet(!!s.brave_key_set);
    setTavilyKeySet(!!s.tavily_key_set);
    setKeenableKeySet(!!s.keenable_key_set);
    setProxyInput(s.web_search_proxy ?? "");
    setGlobalProxyInput(s.global_proxy ?? "");
    setPyInterp(s.python_interpreter ?? "");
    setWorkers(String(s.workers ?? 3));
    setInjectPlanner(s.constraints_inject_planner !== false);
    setInjectWorker(s.constraints_inject_worker !== false);
    setNoaCompaction(!!s.noa_compaction);
    setPacingMode(s.pacing_mode ?? "off");
    setPacingBase(String(s.pacing_base_ms ?? 0));
    setPacingJitter(String(s.pacing_jitter_ms ?? 0));
    setPacingIncrement(String(s.pacing_increment_ms ?? 0));
    setPacingMax(String(s.pacing_max_ms ?? 0));
  }, []);

  const savePacing = () => {
    const patch: Partial<Settings> = { pacing_mode: pacingMode };
    if (pacingMode !== "off") {
      const fields: [string, string, (v: number) => void][] = [["Base delay", pacingBase, (v) => (patch.pacing_base_ms = v)]];
      if (pacingMode === "jitter") fields.push(["Jitter", pacingJitter, (v) => (patch.pacing_jitter_ms = v)]);
      if (pacingMode === "increment") {
        fields.push(["Increment", pacingIncrement, (v) => (patch.pacing_increment_ms = v)]);
        fields.push(["Max cap", pacingMax, (v) => (patch.pacing_max_ms = v)]);
      }
      for (const [label, raw, set] of fields) {
        const n = Number(raw);
        if (!Number.isInteger(n) || n < 0) {
          toast.error(`${label} must be a non-negative integer (ms)`);
          return;
        }
        set(n);
      }
    }
    setSavingPacing(true);
    api
      .setSettings(patch)
      .then((s) => {
        apply(s);
        toast.success("Saved request pacing");
      })
      .catch((e) => toast.error("Save failed: " + (e as Error).message))
      .finally(() => setSavingPacing(false));
  };

  const saveWorkers = () => {
    const n = Number(workers);
    if (!Number.isInteger(n) || n <= 0) {
      toast.error("Concurrency must be an integer greater than 0");
      return;
    }
    setSavingWorkers(true);
    api
      .setSettings({ workers: n })
      .then((s) => {
        apply(s);
        toast.success("Saved the concurrent worker agent count (applies to tasks started afterwards)");
      })
      .catch((e) => toast.error("Save failed: " + (e as Error).message))
      .finally(() => setSavingWorkers(false));
  };

  const savePython = () => {
    setSaving(true);
    api
      .setSettings({ python_interpreter: pyInterp.trim() })
      .then((s) => {
        apply(s);
        toast.success("Saved Python interpreter config");
      })
      .catch((e) => toast.error("Save failed: " + (e as Error).message))
      .finally(() => setSaving(false));
  };
  const detectPython = () => {
    setSaving(true);
    api
      .detectPython()
      .then((r) => setPyInterp(r.python_interpreter))
      .catch(() => undefined)
      .finally(() => setSaving(false));
  };

  const loadProxies = React.useCallback(async () => {
    setPoolLoading(true);
    try {
      setProxyPool(await api.proxies());
    } catch {
      // Keep previous list on transient error.
    } finally {
      setPoolLoading(false);
    }
  }, []);

  React.useEffect(() => {
    api
      .settings()
      .then(apply)
      .catch(() => undefined)
      .finally(() => setLoaded(true));
    void loadProxies();
  }, [apply, loadProxies]);

  const toggleTraffic = (v: boolean) => {
    setTrafficCapture(v); // optimistic
    setSaving(true);
    api
      .setSettings({ traffic_capture: v })
      .then(apply)
      .catch(() => setTrafficCapture(!v)) // revert on failure
      .finally(() => setSaving(false));
  };

  const toggleInjectPlanner = (v: boolean) => {
    setInjectPlanner(v); // optimistic
    api
      .setSettings({ constraints_inject_planner: v })
      .then(apply)
      .catch(() => setInjectPlanner(!v)); // revert on failure
  };

  const toggleAgentTrafficBinding = (v: boolean) => {
    setAgentTrafficBinding(v);
    setSaving(true);
    api
      .setSettings({ agent_traffic_binding: v })
      .then((s) => {
        apply(s);
        toast.success(v ? "Enabled automatic agent traffic binding" : "Disabled automatic agent traffic binding");
      })
      .catch((e) => {
        setAgentTrafficBinding(!v);
        toast.error(`Save failed: ${(e as Error).message}`);
      })
      .finally(() => setSaving(false));
  };

  const toggleInjectWorker = (v: boolean) => {
    setInjectWorker(v); // optimistic
    api
      .setSettings({ constraints_inject_worker: v })
      .then(apply)
      .catch(() => setInjectWorker(!v)); // revert on failure
  };

  const toggleNoaCompaction = (v: boolean) => {
    setNoaCompaction(v); // optimistic
    api
      .setSettings({ noa_compaction: v })
      .then((s) => {
        apply(s);
        toast.success(v ? "Enabled noa context compaction (applies to runs started afterwards)" : "Disabled noa context compaction (built-in compaction restored)");
      })
      .catch((e) => {
        setNoaCompaction(!v); // revert on failure
        toast.error(`Save failed: ${(e as Error).message}`);
      });
  };

  // Persist a web-search patch (enable and/or backend). Optimistic with refetch.
  const saveWebSearch = (patch: Partial<Settings>) => {
    setSaving(true);
    api
      .setSettings(patch)
      .then((s) => {
        apply(s);
        toast.success("Saved web search config");
      })
      .catch((e) => {
        toast.error("Save failed: " + (e as Error).message);
        api
          .settings()
          .then(apply)
          .catch(() => undefined);
      })
      .finally(() => setSaving(false));
  };

  const saveBraveKey = () => {
    setSavingKey(true);
    api
      .setSettings({ brave_search_api_key: braveKeyInput })
      .then((s) => {
        apply(s);
        setBraveKeyInput("");
        toast.success("Saved Brave API Key");
      })
      .catch((e) => toast.error("Save failed: " + (e as Error).message))
      .finally(() => setSavingKey(false));
  };

  const saveTavilyKey = () => {
    setSavingTavilyKey(true);
    api
      .setSettings({ tavily_search_api_key: tavilyKeyInput })
      .then((s) => {
        apply(s);
        setTavilyKeyInput("");
        toast.success("Saved Tavily API Key");
      })
      .catch((e) => toast.error("Save failed: " + (e as Error).message))
      .finally(() => setSavingTavilyKey(false));
  };

  const saveKeenableKey = (value = keenableKeyInput) => {
    setSavingKeenableKey(true);
    api
      .setSettings({ keenable_search_api_key: value })
      .then((s) => {
        apply(s);
        setKeenableKeyInput("");
        toast.success(value ? "Saved Keenable API Key" : "Cleared Keenable API Key");
      })
      .catch((e) => toast.error("Save failed: " + (e as Error).message))
      .finally(() => setSavingKeenableKey(false));
  };

  const saveProxy = () => {
    setSavingProxy(true);
    api
      .setSettings({ web_search_proxy: proxyInput.trim() })
      .then((s) => {
        apply(s);
        toast.success(proxyInput.trim() ? "Saved egress proxy" : "Cleared egress proxy (direct connection)");
      })
      .catch((e) => toast.error("Save failed: " + (e as Error).message))
      .finally(() => setSavingProxy(false));
  };

  const saveGlobalProxy = () => {
    setSavingGlobalProxy(true);
    api
      .setSettings({ global_proxy: globalProxyInput.trim() })
      .then((s) => {
        apply(s);
        setGlobalProxyTestResult(null);
        toast.success(globalProxyInput.trim() ? "Saved global proxy" : "Cleared global proxy (direct connection)");
      })
      .catch((e) => toast.error("Save failed: " + (e as Error).message))
      .finally(() => setSavingGlobalProxy(false));
  };

  const testGlobalProxy = async () => {
    if (testingGlobalProxy) return;
    setTestingGlobalProxy(true);
    setGlobalProxyTestResult(null);
    try {
      const res = await api.testProxy({ url: globalProxyInput.trim() });
      setGlobalProxyTestResult(res);
      if (res.ok) {
        toast.success(`Proxy connection OK${res.latency_ms != null ? ` (${res.latency_ms} ms)` : ""}`);
      } else {
        toast.error(res.error || "Proxy connection failed");
      }
    } catch (e) {
      const msg = (e as Error).message;
      setGlobalProxyTestResult({ ok: false, error: msg });
      toast.error(`Proxy test failed: ${msg}`);
    } finally {
      setTestingGlobalProxy(false);
    }
  };

  const createPoolProxy = async () => {
    const name = newProxyName.trim();
    const url = newProxyUrl.trim();
    if (!name || !url) {
      toast.error("Proxy name and URL are required");
      return;
    }
    setCreatingProxy(true);
    try {
      await api.createProxy({ name, url, note: newProxyNote.trim(), enabled: true });
      toast.success(`Added proxy "${name}"`);
      setAddProxyOpen(false);
      setNewProxyName("");
      setNewProxyUrl("");
      setNewProxyNote("");
      await loadProxies();
    } catch (e) {
      toast.error(`Failed to add proxy: ${(e as Error).message}`);
    } finally {
      setCreatingProxy(false);
    }
  };

  const testPoolProxy = async (p: ProxyPoolEntry) => {
    setTestingProxyId(p.id);
    try {
      const res = await api.testProxy({ id: p.id });
      if (res.ok) toast.success(`${p.name}: OK (${res.latency_ms ?? "?"} ms)`);
      else toast.error(`${p.name}: ${res.error || "test failed"}`);
      await loadProxies();
    } catch (e) {
      toast.error(`Proxy test failed: ${(e as Error).message}`);
    } finally {
      setTestingProxyId(null);
    }
  };

  const activatePoolProxy = async (p: ProxyPoolEntry) => {
    setActivatingProxyId(p.id);
    try {
      await api.activateProxy(p.id);
      toast.success(`Activated proxy "${p.name}"`);
      await Promise.all([loadProxies(), api.settings().then(apply).catch(() => undefined)]);
    } catch (e) {
      toast.error(`Activation failed: ${(e as Error).message}`);
    } finally {
      setActivatingProxyId(null);
    }
  };

  const deletePoolProxy = async (p: ProxyPoolEntry) => {
    if (!window.confirm(`Delete proxy "${p.name}" from the pool?`)) return;
    setDeletingProxyId(p.id);
    try {
      await api.deleteProxy(p.id);
      toast.success(`Deleted proxy "${p.name}"`);
      await loadProxies();
    } catch (e) {
      toast.error(`Delete failed: ${(e as Error).message}`);
    } finally {
      setDeletingProxyId(null);
    }
  };

  // Run a real "test" search ("test") against the CURRENT form values (backend +
  // proxy + entered key), falling back to saved values server-side. Toasts result.
  const runTest = () => {
    setTesting(true);
    api
      .testWebSearch({
        web_search_backend: backend,
        web_search_proxy: proxyInput.trim(),
        brave_search_api_key: braveKeyInput,
        tavily_search_api_key: tavilyKeyInput,
        keenable_search_api_key: keenableKeyInput,
      })
      .then((r) => {
        if (r.ok) toast.success(`Search test succeeded · ${r.backend} returned ${r.count} results`);
        else toast.error("Search test failed: " + (r.error || "unknown error"));
      })
      .catch((e) => toast.error("Search test failed: " + (e as Error).message))
      .finally(() => setTesting(false));
  };

  // brave-free selected but no key stored and none being entered → tool stays off.
  const braveNeedsKey = webSearch && backend === "brave-free" && !braveKeySet;

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">System settings</h1>
        <p className="text-muted-foreground text-sm">Global runtime switches</p>
      </div>

      {/* Multi-column instead of grid: the web search card is several times taller than the others and
          its height varies with the selected backend (brave/tavily key inputs are conditional). A grid
          would stretch the row to the tallest card and leave blank space beside the others, while columns
          balance-fill by content height. Card spacing uses mb rather than gap — in a multi-column layout
          column-gap only covers the gaps between columns; row spacing must come from the children. */}
      <div className="columns-1 gap-4 md:gap-6 lg:columns-2">
        <NoiseProfileCard />
        <TargetExemptionsCard />
        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <FlaskConicalIcon className="size-4" />
              Experimental features
            </CardTitle>
            <CardDescription>
              Mechanisms still being validated, off by default. They may change agent behavior or affect stability; enable only after understanding the impact.
              <br />
              <b>noa context compaction</b>: the model actively compacts long conversation history. When enabled, the four agent types integrated into the platform (
              <b>planner / worker / main agent / chat</b>) switch to noa-managed context in place of the built-in compaction,
              and the pre-compaction originals are archived under the task working directory for later review. Switching takes effect immediately (for runs started afterwards) without rebuilding agents;
              when disabled, the built-in compaction is restored immediately.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="noa-compaction" className="text-sm font-normal text-muted-foreground">
              noa context compaction{noaCompaction ? " · On" : " · Off"}
            </Label>
            <Switch
              id="noa-compaction"
              checked={noaCompaction}
              disabled={!loaded}
              onCheckedChange={toggleNoaCompaction}
            />
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <RadioTowerIcon className="size-4" />
              Traffic capture
            </CardTitle>
            <CardDescription>
              When enabled, every agent's HTTP traffic is stored in full through the recording proxy, and agents are injected with the traffic_search / traffic_get
              tools and proxy configuration (the prompt includes proxy notes).
              <br />
              When off (default) no traffic is recorded: the agent
              does <b>not</b> receive proxy configuration or traffic tools, and the prompt contains <b>no</b> proxy-related content. Agents are rebuilt immediately after switching.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="traffic-capture" className="text-sm font-normal text-muted-foreground">
              {trafficCapture ? "On · recording traffic and injecting proxy" : "Off · no recording, no proxy injection"}
            </Label>
            <Switch
              id="traffic-capture"
              checked={trafficCapture}
              disabled={!loaded || saving}
              onCheckedChange={toggleTraffic}
            />
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <RadioTowerIcon className="size-4" />
              Automatic agent traffic binding
            </CardTitle>
            <CardDescription id="agent-traffic-binding-description">
              Off by default. When enabled, the report agent triggered on vulnerability creation reviews existing HTTP requests/responses and links the matching traffic before writing the report.
              <b>Reading packets and the extra tool calls increase token consumption.</b>
              <br />
              Reporting still works for TCP, uncaptured traffic, or when no traffic matches. This switch does not affect traffic capture, manual binding, or viewing saved evidence. It takes effect for the
              next round of agents; once disabled, new automatic bindings are rejected immediately.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="agent-traffic-binding" className="text-sm font-normal text-muted-foreground">
              {agentTrafficBinding ? "On · increases token consumption" : "Off · manual binding still available"}
            </Label>
            <Switch
              id="agent-traffic-binding"
              aria-describedby="agent-traffic-binding-description"
              checked={agentTrafficBinding}
              disabled={!loaded || saving}
              onCheckedChange={toggleAgentTrafficBinding}
            />
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <RadioTowerIcon className="size-4" />
              Global proxy
            </CardTitle>
            <CardDescription>
              All agents' <b>target traffic</b> egresses through this proxy (hide the source IP / use a jump host). Supports <b>http / https / socks5</b>, optionally with{" "}
              <code>user:pass</code> authentication. Empty = direct connection.
              <br />
              With <b>traffic capture</b> on, it acts as the recording proxy's <b>upstream</b> (traffic is still stored in full, then egresses through this proxy); with capture off, it is injected directly into
              the agent's bash / WebFetch egress. Independent of the web search proxy and the LLM proxy.
              <br />
              <b>Note</b>: with <b>capture off</b>, socks5 relies on each CLI tool honoring <code>ALL_PROXY</code> (curl
              works; some tools may ignore it). If you mainly use socks5, enable traffic capture — on that path the MITM
              does the dialing itself, invisible to tools and reliably effective.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <Label htmlFor="global-proxy" className="text-sm font-normal text-muted-foreground">
              Proxy address
            </Label>
            <div className="flex flex-wrap items-center gap-2">
              <Input
                id="global-proxy"
                autoComplete="off"
                className="min-w-48 flex-1"
                placeholder="socks5://user:pass@host:1080 or http://host:port (empty = direct)"
                value={globalProxyInput}
                disabled={!loaded || savingGlobalProxy}
                onChange={(e) => {
                  setGlobalProxyInput(e.target.value);
                  setGlobalProxyTestResult(null);
                }}
              />
              <Button
                type="button"
                variant="outline"
                onClick={() => void testGlobalProxy()}
                disabled={!loaded || testingGlobalProxy || !globalProxyInput.trim()}
              >
                {testingGlobalProxy ? (
                  <Loader2Icon className="size-3.5 animate-spin" />
                ) : (
                  <PlugZapIcon className="size-3.5" />
                )}
                {testingGlobalProxy ? "Testing…" : "Test Connection"}
              </Button>
              <Button type="button" onClick={saveGlobalProxy} disabled={!loaded || savingGlobalProxy}>
                Save
              </Button>
            </div>
            {globalProxyTestResult && (
              <Alert variant={globalProxyTestResult.ok ? "default" : "destructive"}>
                {globalProxyTestResult.ok ? (
                  <CheckCircle2Icon className="text-emerald-500" />
                ) : (
                  <XCircleIcon />
                )}
                <AlertTitle>
                  {globalProxyTestResult.ok ? "Proxy connection succeeded" : "Proxy connection failed"}
                </AlertTitle>
                <AlertDescription>
                  {globalProxyTestResult.ok
                    ? [
                        globalProxyTestResult.latency_ms != null ? `Latency: ${globalProxyTestResult.latency_ms} ms` : "",
                        globalProxyTestResult.status_code ? `HTTP ${globalProxyTestResult.status_code}` : "",
                      ]
                        .filter(Boolean)
                        .join(" · ") || "Reachable"
                    : globalProxyTestResult.error || "Connection check failed"}
                </AlertDescription>
              </Alert>
            )}
            <p className="text-muted-foreground text-xs">
              {globalProxyInput.trim() ? "Configured · all target traffic egresses through this proxy" : "Not configured · target traffic egresses directly"}
            </p>

            <div className="mt-2 border-t pt-4">
              <div className="mb-3 flex items-center justify-between gap-2">
                <div>
                  <div className="text-sm font-medium">Proxy Pool</div>
                  <p className="text-xs text-muted-foreground">
                    Save reusable upstream proxies, verify connectivity, and switch the active global proxy in one click.
                  </p>
                </div>
                <Button type="button" size="sm" variant="outline" onClick={() => setAddProxyOpen(true)}>
                  <PlusIcon className="size-3.5" />
                  Add Proxy
                </Button>
              </div>
              {poolLoading && proxyPool.length === 0 ? (
                <p className="text-xs text-muted-foreground">Loading proxy pool…</p>
              ) : proxyPool.length === 0 ? (
                <p className="rounded-md border border-dashed p-3 text-center text-xs text-muted-foreground">
                  No saved proxies in the pool yet.
                </p>
              ) : (
                <div className="flex flex-col gap-2">
                  {proxyPool.map((p) => (
                    <div
                      key={p.id}
                      className={cn(
                        "flex flex-col gap-2 rounded-md border p-2.5 text-xs sm:flex-row sm:items-center sm:justify-between",
                        p.is_active && "border-emerald-500/40 bg-emerald-500/5",
                      )}
                    >
                      <div className="min-w-0 space-y-1">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="font-medium text-sm">{p.name}</span>
                          {p.is_active && (
                            <Badge variant="outline" className="border-emerald-500/40 text-emerald-600 dark:text-emerald-400">
                              Active
                            </Badge>
                          )}
                          {p.last_test_ok === true && (
                            <Badge variant="secondary" className="font-mono text-[10px] text-emerald-600 dark:text-emerald-400">
                              OK{p.last_test_ms != null ? ` · ${p.last_test_ms} ms` : ""}
                            </Badge>
                          )}
                          {p.last_test_ok === false && (
                            <Badge variant="destructive" className="text-[10px]" title={p.last_test_error}>
                              Failed
                            </Badge>
                          )}
                        </div>
                        <div className="truncate font-mono text-muted-foreground">{p.url}</div>
                        {p.last_test_ok === false && p.last_test_error && (
                          <div className="text-destructive truncate">{p.last_test_error}</div>
                        )}
                        {p.note && <div className="text-muted-foreground">{p.note}</div>}
                      </div>
                      <div className="flex shrink-0 items-center gap-1.5">
                        <Button
                          type="button"
                          size="xs"
                          variant="outline"
                          disabled={testingProxyId === p.id}
                          onClick={() => void testPoolProxy(p)}
                        >
                          {testingProxyId === p.id ? <Loader2Icon className="size-3 animate-spin" /> : "Test"}
                        </Button>
                        <Button
                          type="button"
                          size="xs"
                          variant={p.is_active ? "secondary" : "default"}
                          disabled={p.is_active || activatingProxyId === p.id}
                          onClick={() => void activatePoolProxy(p)}
                        >
                          {activatingProxyId === p.id ? "Activating…" : p.is_active ? "Active" : "Activate"}
                        </Button>
                        <Button
                          type="button"
                          size="icon-xs"
                          variant="ghost"
                          className="text-destructive hover:text-destructive"
                          disabled={deletingProxyId === p.id}
                          onClick={() => void deletePoolProxy(p)}
                          aria-label={`Delete proxy ${p.name}`}
                        >
                          <Trash2Icon className="size-3.5" />
                        </Button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </CardContent>
        </Card>

        <Dialog open={addProxyOpen} onOpenChange={setAddProxyOpen}>
          <DialogContent className="sm:max-w-md">
            <DialogHeader>
              <DialogTitle>Add proxy to pool</DialogTitle>
              <DialogDescription>
                Credentials in the proxy URL are masked when displayed back in the pool list.
              </DialogDescription>
            </DialogHeader>
            <div className="space-y-3 py-1">
              <div className="space-y-1.5">
                <Label htmlFor="pool-proxy-name">Name</Label>
                <Input
                  id="pool-proxy-name"
                  placeholder="e.g. Corp Jumpbox SOCKS5"
                  value={newProxyName}
                  onChange={(e) => setNewProxyName(e.target.value)}
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="pool-proxy-url">Proxy URL</Label>
                <Input
                  id="pool-proxy-url"
                  className="font-mono"
                  placeholder="socks5://user:pass@127.0.0.1:1080"
                  value={newProxyUrl}
                  onChange={(e) => setNewProxyUrl(e.target.value)}
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="pool-proxy-note">Note (optional)</Label>
                <Input
                  id="pool-proxy-note"
                  placeholder="Region or egress note"
                  value={newProxyNote}
                  onChange={(e) => setNewProxyNote(e.target.value)}
                />
              </div>
            </div>
            <DialogFooter>
              <Button variant="outline" onClick={() => setAddProxyOpen(false)} disabled={creatingProxy}>
                Cancel
              </Button>
              <Button onClick={() => void createPoolProxy()} disabled={creatingProxy}>
                {creatingProxy ? "Adding…" : "Add Proxy"}
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <GaugeIcon className="size-4" />
              Request pacing
            </CardTitle>
            <CardDescription>
              Throttles how fast agents send requests to the target, applied <b>globally</b> across the recording proxy. Use it to stay under rate limits or avoid tripping WAF/IDS
              defenses. <b>Off</b> sends at full speed.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            <div className="flex items-center justify-between gap-4">
              <Label className="text-sm font-normal text-muted-foreground">Mode</Label>
              <Select
                value={pacingMode}
                disabled={!loaded || savingPacing}
                onValueChange={(v) => setPacingMode(v as PacingMode)}
              >
                <SelectTrigger className="w-56 shrink-0">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="off">Off</SelectItem>
                  <SelectItem value="fixed">Fixed interval</SelectItem>
                  <SelectItem value="jitter">With random jitter</SelectItem>
                  <SelectItem value="increment">Increasing increments</SelectItem>
                </SelectContent>
              </Select>
            </div>

            {pacingMode !== "off" && (
              <div className="flex flex-col gap-2">
                <Label htmlFor="pacing-base" className="text-sm font-normal text-muted-foreground">
                  Base delay (ms)
                </Label>
                <Input
                  id="pacing-base"
                  type="number"
                  min={0}
                  className="font-mono text-sm"
                  value={pacingBase}
                  disabled={!loaded || savingPacing}
                  onChange={(e) => setPacingBase(e.target.value)}
                />
              </div>
            )}

            {pacingMode === "jitter" && (
              <div className="flex flex-col gap-2">
                <Label htmlFor="pacing-jitter" className="text-sm font-normal text-muted-foreground">
                  Jitter (± ms)
                </Label>
                <Input
                  id="pacing-jitter"
                  type="number"
                  min={0}
                  className="font-mono text-sm"
                  value={pacingJitter}
                  disabled={!loaded || savingPacing}
                  onChange={(e) => setPacingJitter(e.target.value)}
                />
                <p className="text-muted-foreground text-xs">Each delay varies randomly within base ± this amount.</p>
              </div>
            )}

            {pacingMode === "increment" && (
              <>
                <div className="flex flex-col gap-2">
                  <Label htmlFor="pacing-increment" className="text-sm font-normal text-muted-foreground">
                    Increment per request (ms)
                  </Label>
                  <Input
                    id="pacing-increment"
                    type="number"
                    min={0}
                    className="font-mono text-sm"
                    value={pacingIncrement}
                    disabled={!loaded || savingPacing}
                    onChange={(e) => setPacingIncrement(e.target.value)}
                  />
                </div>
                <div className="flex flex-col gap-2">
                  <Label htmlFor="pacing-max" className="text-sm font-normal text-muted-foreground">
                    Max delay cap (ms)
                  </Label>
                  <Input
                    id="pacing-max"
                    type="number"
                    min={0}
                    className="font-mono text-sm"
                    value={pacingMax}
                    disabled={!loaded || savingPacing}
                    onChange={(e) => setPacingMax(e.target.value)}
                  />
                  <p className="text-muted-foreground text-xs">The delay grows by the increment each request, capped here (0 = uncapped).</p>
                </div>
              </>
            )}

            <div className="flex justify-end">
              <Button type="button" onClick={savePacing} disabled={!loaded || savingPacing}>
                Save
              </Button>
            </div>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldAlertIcon className="size-4" />
              Operation constraint injection
            </CardTitle>
            <CardDescription>
              When enabled, each task's <b>operation constraints</b> (the allow/deny entries maintained under "Operation constraints" in the task overview) are spliced into the corresponding agent's
              system prompt to bound the exploration scope (e.g. "only test the current port", "no brute forcing").
              <br />
              You can control injection into the <b>planner</b> and the <b>worker</b> separately
              ; both are on by default. Switching takes effect immediately (read on the next turn) without rebuilding agents. When off, the agent no longer sees the constraints.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="inject-planner" className="text-sm font-normal text-muted-foreground">
                Inject into planner{injectPlanner ? " · On" : " · Off"}
              </Label>
              <Switch
                id="inject-planner"
                checked={injectPlanner}
                disabled={!loaded}
                onCheckedChange={toggleInjectPlanner}
              />
            </div>
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="inject-worker" className="text-sm font-normal text-muted-foreground">
                Inject into worker{injectWorker ? " · On" : " · Off"}
              </Label>
              <Switch
                id="inject-worker"
                checked={injectWorker}
                disabled={!loaded}
                onCheckedChange={toggleInjectWorker}
              />
            </div>
          </CardContent>
        </Card>


        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <SearchIcon className="size-4" />
              Web search
            </CardTitle>
            <CardDescription>
              This is the web search <b>master switch + source config</b>. Only when it is enabled can <b>each agent's config</b> separately choose whether to enable
              <b>web_search</b> (returns only titles/links/snippets without fetching bodies; fetching is handled by WebFetch). Web search does <b>not</b> go through
              the recording proxy and is independent of traffic capture.
              <br />
              Sources: <b>DuckDuckGo (ddgs)</b> (no key needed), <b>Brave (free tier)</b> (requires a Brave API Key),{" "}
              <b>Tavily</b> (requires a Tavily API Key) or <b>DeepSeek</b> (reuses the current LLM config). When the master switch is off, the
              per-agent web search switches are unavailable.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="web-search" className="text-sm font-normal text-muted-foreground">
                {webSearch ? "Master switch on · can be enabled per agent config" : "Off · agents cannot enable web search"}
              </Label>
              <Switch
                id="web-search"
                checked={webSearch}
                disabled={!loaded || saving}
                onCheckedChange={(v) => {
                  setWebSearch(v); // optimistic
                  saveWebSearch({ web_search_enabled: v });
                }}
              />
            </div>

            {webSearch && (
              <div className="flex items-center justify-between gap-4">
                <Label className="text-sm font-normal text-muted-foreground">Search source</Label>
                <Select
                  value={backend}
                  disabled={!loaded || saving}
                  onValueChange={(v) => {
                    setBackend(v); // optimistic
                    saveWebSearch({ web_search_backend: v });
                  }}
                >
                  <SelectTrigger className="w-48 shrink-0">
                    <SelectValue placeholder="Choose a source" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="ddgs">DuckDuckGo (ddgs · free, no key)</SelectItem>
                    <SelectItem value="brave-free">Brave (free tier · requires key)</SelectItem>
                    <SelectItem value="tavily">Tavily (requires key)</SelectItem>
                    <SelectItem value="keenable">Keenable (requires key)</SelectItem>
                    <SelectItem value="deepseek">DeepSeek (official)</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            )}

            {webSearch && backend === "deepseek" && (
              <div className="border-border/60 bg-muted/30 flex flex-col gap-2 rounded-md border p-3">
                <p className="text-sm font-medium">DeepSeek official web search</p>
                <p className="text-muted-foreground text-xs leading-relaxed">
                  This source directly reuses the <b>currently active LLM config</b>. It therefore
                  supports <b>official DeepSeek models only</b>, and that config <b>must use the anthropic protocol</b>
                  — DeepSeek's OpenAI-protocol endpoint does not support server-side search. This source may stop working after switching LLM configs.
                </p>
                <p className="text-muted-foreground text-xs leading-relaxed">
                  Unlike other sources, the search runs <b>server-side on DeepSeek</b>: each search consumes an extra model call (incurring token
                  costs), search requests <b>do not go through the egress proxy above</b> and are <b>not recorded as traffic</b>; results contain <b>titles and links only</b>
                  (no snippets); use WebFetch when you need the page body.
                </p>
                <p className="text-muted-foreground text-xs leading-relaxed">
                  Verify these conditions yourself; the system does not block on them. Use the "Test search" button below to run a real search and check.
                </p>
              </div>
            )}

            {webSearch && backend === "brave-free" && (
              <div className="flex flex-col gap-2">
                <Label htmlFor="brave-key" className="text-sm font-normal text-muted-foreground">
                  Brave Search API Key
                  {braveKeySet && <span className="ml-2 text-xs text-emerald-500">Configured</span>}
                </Label>
                <div className="flex items-center gap-2">
                  <Input
                    id="brave-key"
                    name="provider-token-brave"
                    type="password"
                    autoComplete="new-password"
                    data-1p-ignore="true"
                    data-lpignore="true"
                    data-bwignore="true"
                    spellCheck={false}
                    placeholder={braveKeySet ? "Configured (leave empty to keep)" : "Enter Brave API Key"}
                    value={braveKeyInput}
                    disabled={!loaded || savingKey}
                    onChange={(e) => setBraveKeyInput(e.target.value)}
                  />
                  <Button
                    type="button"
                    onClick={saveBraveKey}
                    disabled={!loaded || savingKey || braveKeyInput.trim() === ""}
                  >
                    Save
                  </Button>
                </div>
                {braveNeedsKey && (
                  <p className="text-xs text-amber-500">
                    Brave is selected but no key is configured — the search tool stays disabled until you save one.
                  </p>
                )}
                <p className="text-muted-foreground text-xs">
                  The free tier allows about 2,000 queries/month. Get a key at https://brave.com/search/api/.
                </p>
              </div>
            )}

            {webSearch && backend === "tavily" && (
              <div className="flex flex-col gap-2">
                <Label htmlFor="tavily-key" className="text-sm font-normal text-muted-foreground">
                  Tavily Search API Key
                  {tavilyKeySet && <span className="ml-2 text-xs text-emerald-500">Configured</span>}
                </Label>
                <div className="flex items-center gap-2">
                  <Input
                    id="tavily-key"
                    name="provider-token-tavily"
                    type="password"
                    autoComplete="new-password"
                    data-1p-ignore="true"
                    data-lpignore="true"
                    data-bwignore="true"
                    spellCheck={false}
                    placeholder={tavilyKeySet ? "Configured (leave empty to keep)" : "Enter Tavily API Key (tvly-…)"}
                    value={tavilyKeyInput}
                    disabled={!loaded || savingTavilyKey}
                    onChange={(e) => setTavilyKeyInput(e.target.value)}
                  />
                  <Button
                    type="button"
                    onClick={saveTavilyKey}
                    disabled={!loaded || savingTavilyKey || tavilyKeyInput.trim() === ""}
                  >
                    Save
                  </Button>
                </div>
                {webSearch && backend === "tavily" && !tavilyKeySet && (
                  <p className="text-xs text-amber-500">
                    Tavily is selected but no key is configured — the search tool stays disabled until you save one.
                  </p>
                )}
                <p className="text-muted-foreground text-xs">Register and get an API key at https://tavily.com.</p>
              </div>
            )}

            {webSearch && backend === "keenable" && (
              <div className="flex flex-col gap-2">
                <Label htmlFor="keenable-key" className="text-sm font-normal text-muted-foreground">
                  Keenable Search API Key
                  {keenableKeySet && <span className="ml-2 text-xs text-emerald-500">Configured</span>}
                </Label>
                <div className="flex items-center gap-2">
                  <Input
                    id="keenable-key"
                    name="provider-token-keenable"
                    type="password"
                    autoComplete="new-password"
                    data-1p-ignore="true"
                    data-lpignore="true"
                    data-bwignore="true"
                    spellCheck={false}
                    placeholder={keenableKeySet ? "Configured (leave empty to keep)" : "Enter Keenable API Key"}
                    value={keenableKeyInput}
                    disabled={!loaded || savingKeenableKey}
                    onChange={(e) => setKeenableKeyInput(e.target.value)}
                  />
                  <Button
                    type="button"
                    onClick={() => saveKeenableKey(keenableKeyInput)}
                    disabled={!loaded || savingKeenableKey || keenableKeyInput.trim() === ""}
                  >
                    Save
                  </Button>
                  {keenableKeySet && (
                    <Button
                      type="button"
                      variant="outline"
                      onClick={() => saveKeenableKey("")}
                      disabled={!loaded || savingKeenableKey}
                    >
                      Clear
                    </Button>
                  )}
                </div>
                {webSearch && backend === "keenable" && !keenableKeySet && (
                  <p className="text-xs text-amber-500">
                    Keenable is selected but no key is configured — the search tool stays disabled until you save one.
                  </p>
                )}
                <p className="text-muted-foreground text-xs">Opt-in Keenable search backend using Bearer token authentication.</p>
              </div>
            )}

            {webSearch && (
              <div className="flex flex-col gap-2">
                <Label htmlFor="ws-proxy" className="text-sm font-normal text-muted-foreground">
                  Egress proxy (optional)
                </Label>
                <div className="flex items-center gap-2">
                  <Input
                    id="ws-proxy"
                    autoComplete="off"
                    placeholder="http://host:port or socks5://host:port (empty = direct)"
                    value={proxyInput}
                    disabled={!loaded || savingProxy}
                    onChange={(e) => setProxyInput(e.target.value)}
                  />
                  <Button type="button" onClick={saveProxy} disabled={!loaded || savingProxy}>
                    Save
                  </Button>
                </div>
                <p className="text-muted-foreground text-xs">
                  A dedicated egress proxy used only to reach search endpoints (VPN/SOCKS etc.). Unrelated to the traffic-recording MITM proxy; use it to reach endpoints when the network is blocked.
                </p>
              </div>
            )}

            {webSearch && (
              <div className="flex items-center justify-between gap-4 border-t pt-4">
                <p className="text-muted-foreground text-xs">
                  Run a real "test" search with the current config (source + proxy + key) to verify it works.
                </p>
                <Button
                  type="button"
                  variant="outline"
                  onClick={runTest}
                  disabled={!loaded || testing}
                  className="shrink-0"
                >
                  {testing ? "Testing…" : "Test search"}
                </Button>
              </div>
            )}
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <RadioTowerIcon className="size-4" />
              Custom scripts · Python interpreter
            </CardTitle>
            <CardDescription>
              Custom <b>script</b> tools run Python with it. Auto-detected at startup (python3 first); you can enter an absolute path to a venv /
              specific version here; leave empty to auto-detect at runtime.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <div className="flex items-center gap-2">
              <Input
                className="font-mono text-sm"
                placeholder="/usr/bin/python3 (empty = auto-detect)"
                value={pyInterp}
                disabled={!loaded || saving}
                onChange={(e) => setPyInterp(e.target.value)}
              />
              <Button variant="outline" onClick={detectPython} disabled={!loaded || saving}>
                Re-detect
              </Button>
              <Button onClick={savePython} disabled={!loaded || saving}>
                Save
              </Button>
            </div>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <CpuIcon className="size-4" />
              Work concurrency · worker agent count
            </CardTitle>
            <CardDescription>
              The number of worker agents running concurrently per task (default 3). Higher values mean more parallel probing and higher consumption. Changes
              <b>apply to tasks started afterwards</b>; running tasks are unaffected.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <div className="flex items-center gap-2">
              <Input
                type="number"
                min={1}
                className="w-32 font-mono text-sm"
                placeholder="3"
                value={workers}
                disabled={!loaded || savingWorkers}
                onChange={(e) => setWorkers(e.target.value)}
              />
              <Button onClick={saveWorkers} disabled={!loaded || savingWorkers}>
                Save
              </Button>
            </div>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <KeyboardIcon className="size-4" />
              Chat input send key binding
            </CardTitle>
            <CardDescription>
              Shared by the main-agent chat inputs on the chat page and task details; takes effect immediately on selection, no saving needed.
              <br />
              This preference <b>lives only in this browser</b>, does not sync with the account, and must be set again after switching browsers or clearing site data.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="chat-send-mode" className="text-sm font-normal text-muted-foreground">
              Send mode
            </Label>
            <Select value={sendMode} onValueChange={(v) => setChatSendMode(v as ChatSendMode)}>
              <SelectTrigger id="chat-send-mode" className="w-72">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {CHAT_SEND_MODE_OPTIONS.map((option) => (
                  <SelectItem key={option.value} value={option.value}>
                    {option.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </CardContent>
        </Card>
        <ArchiveStorageCard />
      </div>
    </div>
  );
}

function ArchiveStorageCard() {
  const [cfg, setCfg] = React.useState<ArchiveStorageConfig>({
    backend: "local",
    bucket: "",
    prefix: "deadfall/archives/",
    region: "us-east-1",
    endpoint_url: "",
    encryption_mode: "aes256-gcm",
    access_key_id: "",
    secret_access_key: "",
    encryption_key_b64: "",
    configured: false,
  });
  const [loaded, setLoaded] = React.useState(false);
  const [saving, setSaving] = React.useState(false);

  React.useEffect(() => {
    api
      .archiveStorage()
      .then((res) => {
        setCfg(res);
        setLoaded(true);
      })
      .catch(() => setLoaded(true));
  }, []);

  async function save() {
    setSaving(true);
    try {
      const updated = await api.saveArchiveStorage(cfg);
      setCfg(updated);
      toast.success("Archive storage settings saved");
    } catch (e) {
      toast.error("Save failed: " + (e as Error).message);
    } finally {
      setSaving(false);
    }
  }

  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <DatabaseIcon className="size-4" />
          Task archive storage
          <Badge variant={cfg.backend === "s3" ? "default" : "secondary"} className="ml-auto text-xs">
            {cfg.backend === "s3" ? `S3 (${cfg.encryption_mode || "plain"})` : "Local"}
          </Badge>
        </CardTitle>
        <CardDescription>
          Store cold task archives on local disk or in an encrypted S3-compatible bucket (AES-256-GCM, SSE-S3, or
          SSE-KMS).
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        <div className="flex items-center justify-between gap-4">
          <Label htmlFor="archive-backend" className="text-sm font-normal text-muted-foreground">
            Storage backend
          </Label>
          <Select
            value={cfg.backend}
            onValueChange={(v) => setCfg((c) => ({ ...c, backend: v as "local" | "s3" }))}
            disabled={!loaded || saving}
          >
            <SelectTrigger id="archive-backend" className="w-52">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="local">Local filesystem</SelectItem>
              <SelectItem value="s3">Encrypted S3</SelectItem>
            </SelectContent>
          </Select>
        </div>
        {cfg.backend === "s3" && (
          <div className="grid gap-2.5 pt-1">
            <div className="grid grid-cols-2 gap-2">
              <div className="grid gap-1">
                <Label className="text-xs text-muted-foreground">Bucket</Label>
                <Input
                  value={cfg.bucket}
                  placeholder="my-deadfall-archives"
                  onChange={(e) => setCfg((c) => ({ ...c, bucket: e.target.value }))}
                />
              </div>
              <div className="grid gap-1">
                <Label className="text-xs text-muted-foreground">Region</Label>
                <Input
                  value={cfg.region}
                  placeholder="us-east-1"
                  onChange={(e) => setCfg((c) => ({ ...c, region: e.target.value }))}
                />
              </div>
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div className="grid gap-1">
                <Label className="text-xs text-muted-foreground">Key prefix</Label>
                <Input
                  value={cfg.prefix}
                  placeholder="deadfall/archives/"
                  onChange={(e) => setCfg((c) => ({ ...c, prefix: e.target.value }))}
                />
              </div>
              <div className="grid gap-1">
                <Label className="text-xs text-muted-foreground">Encryption</Label>
                <Select
                  value={cfg.encryption_mode || "aes256-gcm"}
                  onValueChange={(v) => setCfg((c) => ({ ...c, encryption_mode: v }))}
                >
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="aes256-gcm">Client-side AES-256-GCM</SelectItem>
                    <SelectItem value="SSE-S3">SSE-S3 (AES256)</SelectItem>
                    <SelectItem value="SSE-KMS">SSE-KMS</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>
            <div className="grid gap-1">
              <Label className="text-xs text-muted-foreground">Custom Endpoint URL (optional, for MinIO/R2)</Label>
              <Input
                value={cfg.endpoint_url}
                placeholder="https://s3.internal.example:9000"
                onChange={(e) => setCfg((c) => ({ ...c, endpoint_url: e.target.value }))}
              />
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div className="grid gap-1">
                <Label className="text-xs text-muted-foreground">Access Key ID</Label>
                <Input
                  value={cfg.access_key_id}
                  onChange={(e) => setCfg((c) => ({ ...c, access_key_id: e.target.value }))}
                />
              </div>
              <div className="grid gap-1">
                <Label className="text-xs text-muted-foreground">Secret Access Key</Label>
                <Input
                  type="password"
                  autoComplete="new-password"
                  data-1p-ignore="true"
                  data-lpignore="true"
                  data-bwignore="true"
                  spellCheck={false}
                  value={cfg.secret_access_key ?? ""}
                  placeholder={cfg.secret_key_set ? "Configured (leave masked to keep)" : "Enter secret key"}
                  onChange={(e) => setCfg((c) => ({ ...c, secret_access_key: e.target.value }))}
                />
              </div>
            </div>
            {cfg.encryption_mode === "aes256-gcm" && (
              <div className="grid gap-1">
                <Label className="text-xs text-muted-foreground">
                  AES-256-GCM Key (base64, leave blank to auto-generate)
                </Label>
                <Input
                  type="password"
                  autoComplete="new-password"
                  data-1p-ignore="true"
                  data-lpignore="true"
                  data-bwignore="true"
                  spellCheck={false}
                  value={cfg.encryption_key_b64 ?? ""}
                  placeholder={cfg.encryption_key_set ? "Configured (leave masked to keep)" : "Auto-generated if blank"}
                  onChange={(e) => setCfg((c) => ({ ...c, encryption_key_b64: e.target.value }))}
                />
              </div>
            )}
          </div>
        )}
        <div className="flex justify-end pt-1">
          <Button size="sm" onClick={save} disabled={!loaded || saving}>
            {saving ? "Saving…" : "Save storage"}
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}
