import {
  Activity,
  Ban,
  BellRing,
  Bot,
  Brain,
  Bug,
  ClipboardList,
  FolderOpen,
  FolderSync,
  Globe,
  LayoutDashboard,
  type LucideIcon,
  MessageSquare,
  MessagesSquare,
  Network,
  Plug,
  Radio,
  Repeat2,
  ScrollText,
  ShieldAlert,
  Sparkles,
  Target,
  Terminal,
  Wrench,
} from "lucide-react";

export type NavBadge = "new" | "soon";

export interface NavSubItem {
  id: string;
  title: string;
  url: string;
  icon?: LucideIcon;
  badge?: NavBadge;
  disabled?: boolean;
  newTab?: boolean;
}

interface NavItemBase {
  id: string;
  title: string;
  icon?: LucideIcon;
  badge?: NavBadge;
  disabled?: boolean;
  newTab?: boolean;
}

export interface NavMainLinkItem extends NavItemBase {
  url: string;
  subItems?: never;
}

export interface NavMainParentItem extends NavItemBase {
  subItems: NavSubItem[];
}

export type NavMainItem = NavMainLinkItem | NavMainParentItem;

export interface NavGroup {
  id: number;
  label?: string;
  items: NavMainItem[];
}

export const sidebarItems: NavGroup[] = [
  {
    id: 1,
    label: "Operations",
    items: [
      { id: "dashboard", title: "Dashboard", url: "/dashboard", icon: LayoutDashboard },
      { id: "chat", title: "Chat", url: "/chat", icon: MessageSquare },
      { id: "tasks", title: "Tasks", url: "/function/tasks", icon: Target },
      { id: "findings", title: "Findings", url: "/function/findings", icon: Bug },
    ],
  },
  {
    id: 2,
    label: "Traffic & Recon",
    items: [
      { id: "traffic", title: "Traffic", url: "/function/traffic", icon: Activity },
      { id: "repeater", title: "Repeater", url: "/function/repeater", icon: Repeat2 },
      { id: "browser", title: "Browser", url: "/function/browser", icon: Globe },
      { id: "assets", title: "Assets", url: "/function/assets", icon: Network },
      { id: "sync", title: "Asset Sync", url: "/function/sync", icon: FolderSync },
      { id: "commands", title: "Commands", url: "/function/commands", icon: Terminal },
      { id: "workspace", title: "Workspace", url: "/function/workspace", icon: FolderOpen },
      { id: "llm-records", title: "LLM Records", url: "/function/llm-records", icon: Radio },
    ],
  },
  {
    id: 3,
    label: "AI & Automation",
    items: [
      { id: "llm", title: "LLM Pool", url: "/system/llm", icon: Brain },
      { id: "agents", title: "Agents", url: "/system/agents", icon: Bot },
      { id: "mcp", title: "MCP", url: "/system/mcp", icon: Plug },
      { id: "skills", title: "Skills", url: "/system/skills", icon: Sparkles },
      { id: "tools", title: "Tools", url: "/system/tools", icon: Wrench },
      { id: "notify", title: "Notifications", url: "/system/notify", icon: BellRing },
      { id: "chat-bridge", title: "Chat Bridge", url: "/system/chat-bridge", icon: MessagesSquare },
    ],
  },
  {
    id: 4,
    label: "Governance",
    items: [
      { id: "intercept", title: "Command Intercept", url: "/system/intercept", icon: ShieldAlert },
      { id: "asset-intercept", title: "Asset Intercept", url: "/system/intercept/assets", icon: Ban },
      { id: "approvals", title: "Approvals", url: "/system/intercept/approvals", icon: ClipboardList },
      { id: "logs", title: "System Logs", url: "/system/logs", icon: ScrollText },
    ],
  },
];
