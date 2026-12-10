"use client";

import { type ReactNode, useEffect, useState } from "react";

import Link from "next/link";
import { usePathname } from "next/navigation";

import { ShieldAlert, X } from "lucide-react";

import { Separator } from "@/components/ui/separator";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { useCurrentUser } from "@/hooks/use-current-user";
import { api } from "@/lib/api";
import { getLocalStorageValue, setLocalStorageValue } from "@/lib/local-storage.client";
import { setVisibleInterval } from "@/lib/polling";
import type { TargetGatePosture } from "@/lib/types";
import { cn } from "@/lib/utils";

import { AccountSwitcher } from "./sidebar/account-switcher";
import { LayoutControls } from "./sidebar/layout-controls";
import { SearchDialog } from "./sidebar/search-dialog";
import { ThemeSwitcher } from "./sidebar/theme-switcher";

// Task detail pages stay as-is: they bring their own header/Tabs and padding, so no extra global header or padding is stacked here.
function isFullBleed(pathname: string) {
  const p = (() => {
    try {
      return decodeURIComponent(pathname);
    } catch {
      return pathname;
    }
  })();
  // Static export enables trailingSlash, so the list page's own pathname is "/function/tasks/",
  // strip the trailing slash before the prefix test, or the list page would be mistaken for a detail page and lose the global header.
  const normalized = p.replace(/\/+$/, "");
  return normalized.startsWith("/function/tasks/");
}

const UPDATE_DISMISSED_KEY = "deadfall-update-dismissed";

export function MainContent({ children }: { children: ReactNode }) {
  const currentUser = useCurrentUser();
  const pathname = usePathname();
  const [version, setVersion] = useState("");
  const [gitSha, setGitSha] = useState("");
  const [buildTime, setBuildTime] = useState("");
  const [pythonVersion, setPythonVersion] = useState("");
  // Only set when the backend has the opt-in update check on (DEADFALL_UPDATE_CHECK) and found a newer release.
  const [latest, setLatest] = useState("");
  const [releaseURL, setReleaseURL] = useState("");
  const [posture, setPosture] = useState<TargetGatePosture | null>(null);
  const [postureDismissed, setPostureDismissed] = useState(false);

  useEffect(() => {
    const loadPosture = () => {
      api
        .targetGatePosture()
        .then(setPosture)
        .catch(() => {
          /* Ignore transient posture fetch errors. */
        });
    };
    const stop = setVisibleInterval(loadPosture, 30_000, true);
    return () => stop?.();
  }, []);

  useEffect(() => {
    api
      .health()
      .then((h) => {
        setVersion((h.version ?? "").replace(/^v(?=\d)/, ""));
        setGitSha((h.git_sha ?? "").trim());
        setBuildTime((h.build_time ?? "").trim());
        setPythonVersion((h.python_version ?? "").trim());
        const l = h.latest_version ?? "";
        const url = h.release_url ?? "";
        const valid = /^https:\/\/github\.com\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+\/releases\/tag\/v?\d+\.\d+\.\d+$/.test(url) && !url.toLowerCase().includes("/baarai/artex/");
        setReleaseURL(valid ? url : "");
        setLatest(l && valid && getLocalStorageValue(UPDATE_DISMISSED_KEY) !== l ? l : "");
      })
      .catch(() => {
        setVersion("");
        setGitSha("");
        setBuildTime("");
        setPythonVersion("");
      });
  }, []);

  const shortSha = gitSha ? gitSha.slice(0, 7) : "";
  const hasBuildMeta = Boolean(gitSha || buildTime || pythonVersion);

  const updateBanner = latest ? (
    <div className="flex shrink-0 items-center justify-center gap-2 border-b bg-muted/50 px-4 py-1 text-xs">
      <a href={releaseURL} target="_blank" rel="noreferrer" className="underline-offset-2 hover:underline">
        DEADFALL {latest} is available. See the release notes.
      </a>
      <button
        type="button"
        aria-label="Dismiss update notice"
        className="text-muted-foreground hover:text-foreground"
        onClick={() => {
          setLocalStorageValue(UPDATE_DISMISSED_KEY, latest);
          setLatest("");
        }}
      >
        <X className="size-3.5" />
      </button>
    </div>
  ) : null;

  const postureBanner =
    posture && posture.tasks_ungated_running > 0 && !postureDismissed ? (
      <div className="flex shrink-0 flex-wrap items-center justify-center gap-2 border-b border-amber-500/30 bg-amber-500/10 px-4 py-1 text-xs text-amber-800 dark:text-amber-300">
        <ShieldAlert className="size-3.5 shrink-0" />
        <span>
          Target Gate is disabled on {posture.tasks_ungated_running} running task
          {posture.tasks_ungated_running > 1 ? "s" : ""}:{" "}
          {posture.ungated_tasks.slice(0, 3).map((t, idx) => (
            <span key={t.id}>
              {idx > 0 ? ", " : ""}
              <Link href={`/function/tasks/detail?id=${encodeURIComponent(t.id)}`} className="font-medium underline">
                #{t.id} {t.name}
              </Link>
            </span>
          ))}
        </span>
        <button
          type="button"
          aria-label="Dismiss target gate warning"
          className="opacity-70 hover:opacity-100"
          onClick={() => setPostureDismissed(true)}
        >
          <X className="size-3.5" />
        </button>
      </div>
    ) : null;

  if (isFullBleed(pathname)) {
    return (
      <>
        {updateBanner}
        {postureBanner}
        {children}
      </>
    );
  }

  return (
    <>
      {updateBanner}
      {postureBanner}
      <header
        className={cn(
          "flex h-12 shrink-0 items-center gap-2 border-b transition-[width,height] ease-linear group-has-data-[collapsible=icon]/sidebar-wrapper:h-12",
          "[html[data-navbar-style=sticky]_&]:sticky [html[data-navbar-style=sticky]_&]:top-0 [html[data-navbar-style=sticky]_&]:z-50 [html[data-navbar-style=sticky]_&]:overflow-hidden [html[data-navbar-style=sticky]_&]:rounded-t-[inherit] [html[data-navbar-style=sticky]_&]:bg-background/50 [html[data-navbar-style=sticky]_&]:backdrop-blur-md",
        )}
      >
        <div className="flex w-full items-center justify-between px-4 lg:px-6">
          <div className="flex items-center gap-1 lg:gap-2">
            <SidebarTrigger className="-ml-1" />
            <Separator
              orientation="vertical"
              className="mx-2 data-[orientation=vertical]:h-4 data-[orientation=vertical]:self-center"
            />
            <SearchDialog />
          </div>
          <div className="flex items-center gap-2">
            {version &&
              (hasBuildMeta ? (
                <Tooltip>
                  <TooltipTrigger asChild>
                    <span className="cursor-default font-medium text-muted-foreground text-xs tabular-nums">
                      Version · {version}
                      {shortSha ? ` · ${shortSha}` : ""}
                    </span>
                  </TooltipTrigger>
                  <TooltipContent side="bottom" align="end">
                    <div className="flex flex-col gap-0.5 text-left font-mono text-[11px]">
                      <span>Version: {version}</span>
                      {gitSha && <span>Commit: {gitSha}</span>}
                      {buildTime && <span>Build: {buildTime}</span>}
                      {pythonVersion && <span>Python: {pythonVersion}</span>}
                    </div>
                  </TooltipContent>
                </Tooltip>
              ) : (
                <span className="font-medium text-muted-foreground text-xs tabular-nums">Version · {version}</span>
              ))}
            <LayoutControls />
            <ThemeSwitcher />
            <AccountSwitcher users={[currentUser]} />
          </div>
        </div>
      </header>
      <div className="min-h-0 min-w-0 flex-1 overflow-x-hidden p-4 has-data-[content-padding=false]:p-0 md:p-6 md:has-data-[content-padding=false]:p-0">
        {children}
      </div>
    </>
  );
}
