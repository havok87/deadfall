"use client";

import * as React from "react";

import {
  AlertCircleIcon,
  BotIcon,
  CheckCircle2Icon,
  Loader2Icon,
  MessagesSquareIcon,
  PlusIcon,
  RefreshCwIcon,
  ShieldCheckIcon,
  ShieldOffIcon,
  Trash2Icon,
  UserPlusIcon,
  XCircleIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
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
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api } from "@/lib/api";
import { setVisibleInterval } from "@/lib/polling";
import type {
  Agent,
  ChatBridgeConfig,
  ChatBridgeMessage,
  ChatBridgeUser,
  ChatBridgeUserRole,
  ChatBridgeUserStatus,
} from "@/lib/types";
import { cn } from "@/lib/utils";

const DEFAULT_TELEGRAM_BASE_URL = "https://api.telegram.org";

function formatTimestamp(value?: string | null): string {
  if (!value) return "Never";
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) return value;
  return parsed.toLocaleString();
}

function UserStatusBadge({ status }: { status: ChatBridgeUserStatus }) {
  if (status === "approved") {
    return (
      <Badge variant="outline" className="border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400">
        Approved
      </Badge>
    );
  }
  if (status === "blocked") {
    return <Badge variant="destructive">Blocked</Badge>;
  }
  return (
    <Badge variant="outline" className="border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-400">
      Pending
    </Badge>
  );
}

export default function ChatBridgePage() {
  const [tab, setTab] = React.useState<"config" | "users" | "messages">("config");
  const [loading, setLoading] = React.useState(true);
  const [refreshing, setRefreshing] = React.useState(false);

  // Configuration state
  const [config, setConfig] = React.useState<ChatBridgeConfig | null>(null);
  const [enabled, setEnabled] = React.useState(false);
  const [botTokenInput, setBotTokenInput] = React.useState("");
  const [botTokenSet, setBotTokenSet] = React.useState(false);
  const [baseUrl, setBaseUrl] = React.useState(DEFAULT_TELEGRAM_BASE_URL);
  const [pollInterval, setPollInterval] = React.useState("2");
  const [defaultAgentKey, setDefaultAgentKey] = React.useState("mainagent");
  const [allowApprovals, setAllowApprovals] = React.useState(true);
  const [agents, setAgents] = React.useState<Agent[]>([]);
  const [savingConfig, setSavingConfig] = React.useState(false);
  const [testingBot, setTestingBot] = React.useState(false);
  const [testResult, setTestResult] = React.useState<{
    ok: boolean;
    username?: string;
    bot_name?: string;
    latency_ms?: number;
    error?: string;
  } | null>(null);
  const formDirtyRef = React.useRef(false);

  // Users state
  const [users, setUsers] = React.useState<ChatBridgeUser[]>([]);
  const [userSearch, setUserSearch] = React.useState("");
  const [userStatusFilter, setUserStatusFilter] = React.useState<"all" | ChatBridgeUserStatus>("all");
  const [updatingUserId, setUpdatingUserId] = React.useState<number | null>(null);
  const [deleteTarget, setDeleteTarget] = React.useState<ChatBridgeUser | null>(null);
  const [deletingUser, setDeletingUser] = React.useState(false);

  // Pre-approve dialog state
  const [addOpen, setAddOpen] = React.useState(false);
  const [newUserId, setNewUserId] = React.useState("");
  const [newChatId, setNewChatId] = React.useState("");
  const [newUsername, setNewUsername] = React.useState("");
  const [newDisplayName, setNewDisplayName] = React.useState("");
  const [newRole, setNewRole] = React.useState<ChatBridgeUserRole>("operator");
  const [creatingUser, setCreatingUser] = React.useState(false);

  // Messages audit state
  const [messages, setMessages] = React.useState<ChatBridgeMessage[]>([]);
  const [messageLimit, setMessageLimit] = React.useState("100");
  const [directionFilter, setDirectionFilter] = React.useState<"all" | "inbound" | "outbound">("all");
  const [loadingMessages, setLoadingMessages] = React.useState(false);

  const applyConfig = React.useCallback((cfg: ChatBridgeConfig, forceFields = false) => {
    setConfig(cfg);
    const hasToken = Boolean(cfg.bot_token_set) || (typeof cfg.bot_token === "string" && cfg.bot_token.length > 0);
    setBotTokenSet(hasToken);
    if (forceFields || !formDirtyRef.current) {
      setEnabled(Boolean(cfg.enabled));
      setBaseUrl(cfg.base_url || DEFAULT_TELEGRAM_BASE_URL);
      setPollInterval(String(cfg.poll_interval_seconds || 2));
      setDefaultAgentKey(cfg.default_agent_key || "mainagent");
      setAllowApprovals(cfg.allow_approvals ?? true);
    }
  }, []);

  const loadAll = React.useCallback(
    async (opts?: { silent?: boolean; forceFields?: boolean }) => {
      if (!opts?.silent) setRefreshing(true);
      try {
        const limitNum = Math.max(10, Math.min(500, Number(messageLimit) || 100));
        const [cfgRes, usersRes, msgsRes] = await Promise.allSettled([
          api.chatBridgeConfig(),
          api.chatBridgeUsers(),
          api.chatBridgeMessages(limitNum),
        ]);
        if (cfgRes.status === "fulfilled") {
          applyConfig(cfgRes.value, opts?.forceFields);
        } else if (!opts?.silent) {
          toast.error(`Failed to load chat bridge config: ${(cfgRes.reason as Error).message}`);
        }
        if (usersRes.status === "fulfilled") {
          setUsers(usersRes.value);
        } else if (!opts?.silent) {
          toast.error(`Failed to load bridge users: ${(usersRes.reason as Error).message}`);
        }
        if (msgsRes.status === "fulfilled") {
          setMessages(msgsRes.value);
        } else if (!opts?.silent) {
          toast.error(`Failed to load bridge messages: ${(msgsRes.reason as Error).message}`);
        }
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [applyConfig, messageLimit],
  );

  React.useEffect(() => {
    api
      .agents()
      .then(setAgents)
      .catch(() => {
        // Agent list is optional; fall back to manual/default agent key.
      });
    void loadAll({ forceFields: true });
    const stop = setVisibleInterval(() => loadAll({ silent: true }), 10_000);
    return () => stop?.();
  }, [loadAll]);

  async function refreshMessages() {
    setLoadingMessages(true);
    try {
      const limitNum = Math.max(10, Math.min(500, Number(messageLimit) || 100));
      setMessages(await api.chatBridgeMessages(limitNum));
    } catch (error) {
      toast.error(`Failed to refresh messages: ${(error as Error).message}`);
    } finally {
      setLoadingMessages(false);
    }
  }

  async function saveConfig(clearToken = false) {
    const trimmedBaseUrl = baseUrl.trim() || DEFAULT_TELEGRAM_BASE_URL;
    if (!/^https?:\/\//i.test(trimmedBaseUrl)) {
      toast.error("API Base URL must start with http:// or https://");
      return;
    }
    const intervalNum = Number(pollInterval);
    if (!Number.isInteger(intervalNum) || intervalNum < 1 || intervalNum > 300) {
      toast.error("Poll interval must be a whole number between 1 and 300 seconds");
      return;
    }
    setSavingConfig(true);
    try {
      const payload: Partial<ChatBridgeConfig> = {
        kind: "telegram",
        enabled,
        base_url: trimmedBaseUrl,
        poll_interval_seconds: intervalNum,
        default_agent_key: defaultAgentKey.trim() || "mainagent",
        allow_approvals: allowApprovals,
      };
      if (clearToken) {
        payload.bot_token = "";
      } else if (botTokenInput.trim() !== "") {
        payload.bot_token = botTokenInput.trim();
      }
      const saved = await api.saveChatBridgeConfig(payload);
      formDirtyRef.current = false;
      setBotTokenInput("");
      applyConfig(saved, true);
      toast.success(clearToken ? "Cleared bot token and saved configuration" : "Saved Telegram bridge configuration");
    } catch (error) {
      toast.error(`Save failed: ${(error as Error).message}`);
    } finally {
      setSavingConfig(false);
    }
  }

  async function testBot() {
    setTestingBot(true);
    setTestResult(null);
    try {
      const res = await api.testChatBridge({
        base_url: baseUrl.trim() || DEFAULT_TELEGRAM_BASE_URL,
        ...(botTokenInput.trim() ? { bot_token: botTokenInput.trim() } : {}),
      });
      setTestResult(res);
      if (res.ok) {
        const identity = res.username ? `@${res.username}` : res.bot_name || "Telegram bot";
        toast.success(`Bot connection OK (${identity}${res.latency_ms != null ? ` · ${res.latency_ms} ms` : ""})`);
      } else {
        toast.error(res.error || "Bot test failed");
      }
    } catch (error) {
      const msg = (error as Error).message;
      setTestResult({ ok: false, error: msg });
      toast.error(`Bot test failed: ${msg}`);
    } finally {
      setTestingBot(false);
    }
  }

  async function preApproveUser() {
    const extUserId = newUserId.trim();
    if (!extUserId) {
      toast.error("Telegram User ID is required");
      return;
    }
    setCreatingUser(true);
    try {
      await api.createChatBridgeUser({
        kind: "telegram",
        external_user_id: extUserId,
        external_chat_id: newChatId.trim() || extUserId,
        username: newUsername.trim().replace(/^@+/, ""),
        display_name: newDisplayName.trim(),
        role: newRole,
        status: "approved",
      });
      toast.success(`Pre-approved Telegram user ${extUserId}`);
      setAddOpen(false);
      setNewUserId("");
      setNewChatId("");
      setNewUsername("");
      setNewDisplayName("");
      setNewRole("operator");
      setUsers(await api.chatBridgeUsers());
    } catch (error) {
      toast.error(`Failed to add user: ${(error as Error).message}`);
    } finally {
      setCreatingUser(false);
    }
  }

  async function updateUser(
    user: ChatBridgeUser,
    patchData: Partial<Pick<ChatBridgeUser, "role" | "status">>,
    successMsg: string,
  ) {
    setUpdatingUserId(user.id);
    try {
      const updated = await api.updateChatBridgeUser(user.id, patchData);
      setUsers((prev) => prev.map((u) => (u.id === user.id ? updated : u)));
      toast.success(successMsg);
    } catch (error) {
      toast.error(`Update failed: ${(error as Error).message}`);
    } finally {
      setUpdatingUserId(null);
    }
  }

  async function confirmDeleteUser() {
    if (!deleteTarget) return;
    setDeletingUser(true);
    try {
      await api.deleteChatBridgeUser(deleteTarget.id);
      setUsers((prev) => prev.filter((u) => u.id !== deleteTarget.id));
      toast.success(`Removed user ${deleteTarget.external_user_id}`);
      setDeleteTarget(null);
    } catch (error) {
      toast.error(`Delete failed: ${(error as Error).message}`);
    } finally {
      setDeletingUser(false);
    }
  }

  const isRunning =
    typeof config?.running === "boolean"
      ? config.running
      : Boolean(config?.enabled && config?.last_poll_at && !config?.last_error);

  const pendingCount = React.useMemo(() => users.filter((u) => u.status === "pending").length, [users]);

  const filteredUsers = React.useMemo(() => {
    const q = userSearch.trim().toLowerCase();
    return users.filter((u) => {
      if (userStatusFilter !== "all" && u.status !== userStatusFilter) return false;
      if (!q) return true;
      return (
        u.external_user_id.toLowerCase().includes(q) ||
        u.username.toLowerCase().includes(q) ||
        u.display_name.toLowerCase().includes(q)
      );
    });
  }, [users, userSearch, userStatusFilter]);

  const filteredMessages = React.useMemo(() => {
    if (directionFilter === "all") return messages;
    return messages.filter((m) => m.direction === directionFilter);
  }, [messages, directionFilter]);

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">Chat Bridge</h1>
          <p className="text-muted-foreground text-sm">
            Two-way Telegram bot console for remote commands, agent chats, and inline intercept approvals
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Badge
            variant={isRunning ? "outline" : "secondary"}
            className={cn(
              "gap-1.5",
              isRunning && "border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400",
            )}
          >
            <span className={cn("size-2 rounded-full", isRunning ? "bg-emerald-500" : "bg-muted-foreground/60")} />
            {isRunning ? "Running" : "Stopped"}
          </Badge>
          <span className="text-muted-foreground text-xs">
            Last poll: {formatTimestamp(config?.last_poll_at)}
          </span>
          <Button
            type="button"
            size="sm"
            variant="outline"
            disabled={refreshing}
            onClick={() => void loadAll({ forceFields: false })}
          >
            <RefreshCwIcon className={cn("size-3.5", refreshing && "animate-spin")} />
            Refresh
          </Button>
        </div>
      </div>

      {config?.last_error && (
        <Alert variant="destructive">
          <AlertCircleIcon />
          <AlertTitle>Bridge polling error</AlertTitle>
          <AlertDescription className="font-mono text-xs [overflow-wrap:anywhere]">{config.last_error}</AlertDescription>
        </Alert>
      )}

      <Tabs value={tab} onValueChange={(v) => setTab(v as "config" | "users" | "messages")} className="gap-4">
        <TabsList>
          <TabsTrigger value="config">
            <BotIcon />
            Telegram Bot
          </TabsTrigger>
          <TabsTrigger value="users">
            <ShieldCheckIcon />
            User Access Control
            {pendingCount > 0 && (
              <Badge variant="secondary" className="ml-1 h-4 px-1.5 text-[10px] tabular-nums">
                {pendingCount} pending
              </Badge>
            )}
          </TabsTrigger>
          <TabsTrigger value="messages">
            <MessagesSquareIcon />
            Recent Messages
          </TabsTrigger>
        </TabsList>

        <TabsContent value="config">
          <Card>
            <CardHeader>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <CardTitle className="text-base">Telegram Bot Configuration</CardTitle>
                  <CardDescription>
                    Configure long-polling against the Telegram Bot API. Unknown senders register as pending until approved.
                  </CardDescription>
                </div>
                <div className="flex items-center gap-2">
                  <Label htmlFor="bridge-enabled" className="text-sm font-normal text-muted-foreground">
                    {enabled ? "Enabled" : "Disabled"}
                  </Label>
                  <Switch
                    id="bridge-enabled"
                    checked={enabled}
                    disabled={loading || savingConfig}
                    onCheckedChange={(v) => {
                      formDirtyRef.current = true;
                      setEnabled(v);
                    }}
                  />
                </div>
              </div>
            </CardHeader>
            <CardContent className="grid gap-5">
              <div className="grid gap-4 md:grid-cols-2">
                <div className="grid gap-2">
                  <Label htmlFor="bridge-bot-token">
                    Bot Token
                    {botTokenSet && <span className="ml-2 text-xs text-emerald-600 dark:text-emerald-400">Configured</span>}
                  </Label>
                  <div className="flex items-center gap-2">
                    <Input
                      id="bridge-bot-token"
                      name="telegram-bridge-bot-token"
                      type="password"
                      autoComplete="new-password"
                      data-1p-ignore="true"
                      data-lpignore="true"
                      data-bwignore="true"
                      spellCheck={false}
                      className="font-mono text-sm"
                      placeholder={botTokenSet ? "Configured (leave empty to keep)" : "123456789:ABCdef..."}
                      value={botTokenInput}
                      disabled={loading || savingConfig}
                      onChange={(e) => {
                        formDirtyRef.current = true;
                        setBotTokenInput(e.target.value);
                      }}
                    />
                    {botTokenSet && (
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        disabled={loading || savingConfig}
                        onClick={() => void saveConfig(true)}
                      >
                        Clear
                      </Button>
                    )}
                  </div>
                  <p className="text-muted-foreground text-xs">
                    Token from @BotFather. Leave blank when saving to keep the currently stored token.
                  </p>
                </div>

                <div className="grid gap-2">
                  <Label htmlFor="bridge-base-url">API Base URL</Label>
                  <Input
                    id="bridge-base-url"
                    autoComplete="off"
                    className="font-mono text-sm"
                    placeholder={DEFAULT_TELEGRAM_BASE_URL}
                    value={baseUrl}
                    disabled={loading || savingConfig}
                    onChange={(e) => {
                      formDirtyRef.current = true;
                      setBaseUrl(e.target.value);
                    }}
                  />
                  <p className="text-muted-foreground text-xs">
                    Default is {DEFAULT_TELEGRAM_BASE_URL}. Override for local Bot API servers or proxies.
                  </p>
                </div>

                <div className="grid gap-2">
                  <Label htmlFor="bridge-poll-interval">Poll Interval (seconds)</Label>
                  <Input
                    id="bridge-poll-interval"
                    type="number"
                    min={1}
                    max={300}
                    className="w-40 font-mono text-sm"
                    value={pollInterval}
                    disabled={loading || savingConfig}
                    onChange={(e) => {
                      formDirtyRef.current = true;
                      setPollInterval(e.target.value);
                    }}
                  />
                  <p className="text-muted-foreground text-xs">Interval between getUpdates polling cycles (1–300s).</p>
                </div>

                <div className="grid gap-2">
                  <Label htmlFor="bridge-default-agent">Default Agent</Label>
                  {agents.length > 0 ? (
                    <Select
                      value={defaultAgentKey}
                      disabled={loading || savingConfig}
                      onValueChange={(v) => {
                        formDirtyRef.current = true;
                        setDefaultAgentKey(v);
                      }}
                    >
                      <SelectTrigger id="bridge-default-agent" className="w-full sm:w-64">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        {agents.map((a) => (
                          <SelectItem key={a.key} value={a.key}>
                            {a.name} ({a.key})
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  ) : (
                    <Input
                      id="bridge-default-agent"
                      className="w-full font-mono text-sm sm:w-64"
                      value={defaultAgentKey}
                      disabled={loading || savingConfig}
                      onChange={(e) => {
                        formDirtyRef.current = true;
                        setDefaultAgentKey(e.target.value);
                      }}
                    />
                  )}
                  <p className="text-muted-foreground text-xs">Agent key used for inbound free-text chat conversations.</p>
                </div>
              </div>

              <div className="flex items-center justify-between gap-4 rounded-lg border p-3.5">
                <div className="grid gap-0.5">
                  <Label htmlFor="bridge-allow-approvals" className="text-sm font-medium">
                    Allow Inline Approvals
                  </Label>
                  <p className="text-muted-foreground text-xs">
                    Let approved admins and operators approve or deny pending intercept requests directly from Telegram callbacks.
                  </p>
                </div>
                <Switch
                  id="bridge-allow-approvals"
                  checked={allowApprovals}
                  disabled={loading || savingConfig}
                  onCheckedChange={(v) => {
                    formDirtyRef.current = true;
                    setAllowApprovals(v);
                  }}
                />
              </div>

              <div className="grid gap-2 rounded-lg border bg-muted/30 p-3.5 text-xs sm:grid-cols-3">
                <div>
                  <span className="text-muted-foreground block">Worker Status</span>
                  <span className="font-medium">{isRunning ? "Running" : "Stopped"}</span>
                </div>
                <div>
                  <span className="text-muted-foreground block">Last Poll</span>
                  <span className="font-medium">{formatTimestamp(config?.last_poll_at)}</span>
                </div>
                <div>
                  <span className="text-muted-foreground block">Last Error</span>
                  <span className={cn("font-mono [overflow-wrap:anywhere]", config?.last_error ? "text-destructive" : "text-muted-foreground")}>
                    {config?.last_error || "None"}
                  </span>
                </div>
              </div>

              {testResult && (
                <Alert variant={testResult.ok ? "default" : "destructive"}>
                  {testResult.ok ? <CheckCircle2Icon className="text-emerald-500" /> : <XCircleIcon />}
                  <AlertTitle>{testResult.ok ? "Telegram bot reachable" : "Telegram bot test failed"}</AlertTitle>
                  <AlertDescription>
                    {testResult.ok
                      ? [
                          testResult.username ? `@${testResult.username}` : testResult.bot_name,
                          testResult.latency_ms != null ? `${testResult.latency_ms} ms` : "",
                        ]
                          .filter(Boolean)
                          .join(" · ") || "Authenticated with Telegram Bot API"
                      : testResult.error || "Unable to verify bot token"}
                  </AlertDescription>
                </Alert>
              )}

              <div className="flex flex-wrap items-center gap-2 border-t pt-4">
                <Button type="button" disabled={loading || savingConfig} onClick={() => void saveConfig(false)}>
                  {savingConfig && <Loader2Icon className="animate-spin" />}
                  Save Configuration
                </Button>
                <Button type="button" variant="outline" disabled={loading || testingBot} onClick={() => void testBot()}>
                  {testingBot && <Loader2Icon className="animate-spin" />}
                  Test Bot
                </Button>
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="users">
          <Card>
            <CardContent className="flex flex-col gap-4 px-0 pt-6">
              <div className="flex flex-wrap items-center gap-2 px-4 lg:px-6">
                <Input
                  placeholder="Search user ID, username, or name"
                  value={userSearch}
                  onChange={(e) => setUserSearch(e.target.value)}
                  className="w-full sm:max-w-xs"
                />
                <Select
                  value={userStatusFilter}
                  onValueChange={(v) => setUserStatusFilter(v as "all" | ChatBridgeUserStatus)}
                >
                  <SelectTrigger className="w-36">
                    <SelectValue placeholder="Status" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">All statuses</SelectItem>
                    <SelectItem value="pending">Pending</SelectItem>
                    <SelectItem value="approved">Approved</SelectItem>
                    <SelectItem value="blocked">Blocked</SelectItem>
                  </SelectContent>
                </Select>
                <span className="text-muted-foreground text-xs tabular-nums">
                  {filteredUsers.length}/{users.length} users
                </span>
                <Button type="button" size="sm" className="ml-auto" onClick={() => setAddOpen(true)}>
                  <UserPlusIcon />
                  Pre-approve User
                </Button>
              </div>

              {loading ? (
                <div className="flex justify-center py-16">
                  <Loader2Icon className="text-muted-foreground size-6 animate-spin" />
                </div>
              ) : filteredUsers.length === 0 ? (
                <Empty className="mx-4 border border-dashed lg:mx-6">
                  <EmptyHeader>
                    <EmptyTitle>{users.length === 0 ? "No bridge users yet" : "No matching users"}</EmptyTitle>
                    <EmptyDescription>
                      {users.length === 0
                        ? "Send a message to your Telegram bot or pre-approve a Telegram user ID here."
                        : "Adjust the status filter or search query to see other users."}
                    </EmptyDescription>
                  </EmptyHeader>
                </Empty>
              ) : (
                <Table className="**:data-[slot='table-cell']:px-4 **:data-[slot='table-head']:px-4">
                  <TableHeader className="[&_tr]:border-t">
                    <TableRow>
                      <TableHead>Telegram User ID</TableHead>
                      <TableHead>Username</TableHead>
                      <TableHead>Name</TableHead>
                      <TableHead>Role</TableHead>
                      <TableHead>Status</TableHead>
                      <TableHead>Last seen</TableHead>
                      <TableHead className="text-right">Actions</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {filteredUsers.map((u) => {
                      const busy = updatingUserId === u.id;
                      return (
                        <TableRow key={u.id}>
                          <TableCell className="font-mono text-xs">
                            <div>{u.external_user_id}</div>
                            {u.external_chat_id && u.external_chat_id !== u.external_user_id && (
                              <div className="text-muted-foreground text-[11px]">chat: {u.external_chat_id}</div>
                            )}
                          </TableCell>
                          <TableCell className="text-xs">
                            {u.username ? `@${u.username.replace(/^@+/, "")}` : "—"}
                          </TableCell>
                          <TableCell className="text-sm">{u.display_name || "—"}</TableCell>
                          <TableCell>
                            <Select
                              value={u.role}
                              disabled={busy}
                              onValueChange={(role) =>
                                void updateUser(
                                  u,
                                  { role: role as ChatBridgeUserRole },
                                  `Updated ${u.external_user_id} role to ${role}`,
                                )
                              }
                            >
                              <SelectTrigger size="sm" className="w-28">
                                <SelectValue />
                              </SelectTrigger>
                              <SelectContent>
                                <SelectItem value="admin">admin</SelectItem>
                                <SelectItem value="operator">operator</SelectItem>
                                <SelectItem value="viewer">viewer</SelectItem>
                              </SelectContent>
                            </Select>
                          </TableCell>
                          <TableCell>
                            <UserStatusBadge status={u.status} />
                          </TableCell>
                          <TableCell className="text-muted-foreground whitespace-nowrap text-xs">
                            {formatTimestamp(u.last_seen_at)}
                          </TableCell>
                          <TableCell className="text-right">
                            <div className="flex justify-end gap-1.5">
                              {u.status !== "approved" && (
                                <Button
                                  type="button"
                                  size="xs"
                                  variant="outline"
                                  disabled={busy}
                                  onClick={() =>
                                    void updateUser(u, { status: "approved" }, `Approved user ${u.external_user_id}`)
                                  }
                                >
                                  <ShieldCheckIcon className="size-3.5 text-emerald-600" />
                                  Approve
                                </Button>
                              )}
                              {u.status !== "blocked" && (
                                <Button
                                  type="button"
                                  size="xs"
                                  variant="outline"
                                  disabled={busy}
                                  onClick={() =>
                                    void updateUser(u, { status: "blocked" }, `Blocked user ${u.external_user_id}`)
                                  }
                                >
                                  <ShieldOffIcon className="size-3.5 text-amber-600" />
                                  Block
                                </Button>
                              )}
                              <Button
                                type="button"
                                size="icon-xs"
                                variant="ghost"
                                className="text-destructive hover:text-destructive"
                                disabled={busy}
                                aria-label={`Delete user ${u.external_user_id}`}
                                onClick={() => setDeleteTarget(u)}
                              >
                                <Trash2Icon className="size-3.5" />
                              </Button>
                            </div>
                          </TableCell>
                        </TableRow>
                      );
                    })}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="messages">
          <Card>
            <CardContent className="flex flex-col gap-4 px-0 pt-6">
              <div className="flex flex-wrap items-center gap-2 px-4 lg:px-6">
                <Select
                  value={directionFilter}
                  onValueChange={(v) => setDirectionFilter(v as "all" | "inbound" | "outbound")}
                >
                  <SelectTrigger className="w-36">
                    <SelectValue placeholder="Direction" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">All directions</SelectItem>
                    <SelectItem value="inbound">Inbound</SelectItem>
                    <SelectItem value="outbound">Outbound</SelectItem>
                  </SelectContent>
                </Select>
                <Select value={messageLimit} onValueChange={setMessageLimit}>
                  <SelectTrigger className="w-28">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="50">50 rows</SelectItem>
                    <SelectItem value="100">100 rows</SelectItem>
                    <SelectItem value="200">200 rows</SelectItem>
                  </SelectContent>
                </Select>
                <span className="text-muted-foreground text-xs tabular-nums">
                  {filteredMessages.length} messages
                </span>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  className="ml-auto"
                  disabled={loadingMessages}
                  onClick={() => void refreshMessages()}
                >
                  <RefreshCwIcon className={cn("size-3.5", loadingMessages && "animate-spin")} />
                  Refresh Log
                </Button>
              </div>

              {loading ? (
                <div className="flex justify-center py-16">
                  <Loader2Icon className="text-muted-foreground size-6 animate-spin" />
                </div>
              ) : filteredMessages.length === 0 ? (
                <Empty className="mx-4 border border-dashed lg:mx-6">
                  <EmptyHeader>
                    <EmptyTitle>No bridge messages recorded</EmptyTitle>
                    <EmptyDescription>
                      Inbound commands and outbound Telegram bot replies appear here for auditing.
                    </EmptyDescription>
                  </EmptyHeader>
                </Empty>
              ) : (
                <Table className="**:data-[slot='table-cell']:px-4 **:data-[slot='table-head']:px-4">
                  <TableHeader className="[&_tr]:border-t">
                    <TableRow>
                      <TableHead>Time</TableHead>
                      <TableHead>Direction</TableHead>
                      <TableHead>User ID</TableHead>
                      <TableHead>Command</TableHead>
                      <TableHead>Body</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {filteredMessages.map((msg) => (
                      <TableRow key={msg.id}>
                        <TableCell className="text-muted-foreground whitespace-nowrap text-xs">
                          {formatTimestamp(msg.created_at)}
                        </TableCell>
                        <TableCell>
                          <Badge
                            variant={msg.direction === "inbound" ? "outline" : "secondary"}
                            className="capitalize"
                          >
                            {msg.direction}
                          </Badge>
                        </TableCell>
                        <TableCell className="font-mono text-xs">{msg.external_user_id || "—"}</TableCell>
                        <TableCell>
                          {msg.command ? (
                            <code className="bg-muted rounded px-1.5 py-0.5 font-mono text-xs">{msg.command}</code>
                          ) : (
                            <span className="text-muted-foreground text-xs">—</span>
                          )}
                        </TableCell>
                        <TableCell className="max-w-xl text-xs whitespace-pre-wrap [overflow-wrap:anywhere]">
                          {msg.body || "—"}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>

      <Dialog open={addOpen} onOpenChange={setAddOpen}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>Pre-approve Telegram User</DialogTitle>
            <DialogDescription>
              Allow a Telegram user ID to interact with the bridge immediately with the assigned role.
            </DialogDescription>
          </DialogHeader>
          <div className="grid gap-3 py-1">
            <div className="grid gap-1.5">
              <Label htmlFor="preapprove-user-id">
                Telegram User ID <span className="text-destructive">*</span>
              </Label>
              <Input
                id="preapprove-user-id"
                className="font-mono"
                placeholder="e.g. 123456789"
                value={newUserId}
                disabled={creatingUser}
                onChange={(e) => setNewUserId(e.target.value)}
              />
            </div>
            <div className="grid gap-1.5">
              <Label htmlFor="preapprove-chat-id">Chat ID (optional)</Label>
              <Input
                id="preapprove-chat-id"
                className="font-mono"
                placeholder="Defaults to User ID for direct messages"
                value={newChatId}
                disabled={creatingUser}
                onChange={(e) => setNewChatId(e.target.value)}
              />
            </div>
            <div className="grid gap-1.5">
              <Label htmlFor="preapprove-username">Username (optional)</Label>
              <Input
                id="preapprove-username"
                placeholder="e.g. alice"
                value={newUsername}
                disabled={creatingUser}
                onChange={(e) => setNewUsername(e.target.value)}
              />
            </div>
            <div className="grid gap-1.5">
              <Label htmlFor="preapprove-display-name">Display Name (optional)</Label>
              <Input
                id="preapprove-display-name"
                placeholder="e.g. Alice Operator"
                value={newDisplayName}
                disabled={creatingUser}
                onChange={(e) => setNewDisplayName(e.target.value)}
              />
            </div>
            <div className="grid gap-1.5">
              <Label htmlFor="preapprove-role">Role</Label>
              <Select
                value={newRole}
                disabled={creatingUser}
                onValueChange={(v) => setNewRole(v as ChatBridgeUserRole)}
              >
                <SelectTrigger id="preapprove-role">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="admin">admin — full control & approvals</SelectItem>
                  <SelectItem value="operator">operator — tasks, chat & approvals</SelectItem>
                  <SelectItem value="viewer">viewer — read-only status</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" disabled={creatingUser} onClick={() => setAddOpen(false)}>
              Cancel
            </Button>
            <Button type="button" disabled={creatingUser || !newUserId.trim()} onClick={() => void preApproveUser()}>
              {creatingUser ? <Loader2Icon className="animate-spin" /> : <PlusIcon />}
              Pre-approve User
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <AlertDialog open={deleteTarget !== null} onOpenChange={(open) => !open && !deletingUser && setDeleteTarget(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Remove Telegram user {deleteTarget?.external_user_id}?</AlertDialogTitle>
            <AlertDialogDescription>
              This removes the user access record. If they message the bot again later, they will be queued as pending.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={deletingUser}>Cancel</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              disabled={deletingUser}
              onClick={(event) => {
                event.preventDefault();
                void confirmDeleteUser();
              }}
            >
              {deletingUser && <Loader2Icon className="animate-spin" />}
              Remove
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
