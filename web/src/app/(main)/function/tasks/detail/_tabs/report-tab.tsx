"use client";

import * as React from "react";

import { CheckIcon, CopyIcon, FileTextIcon } from "lucide-react";
import { toast } from "sonner";

import { Markdown } from "@/components/markdown";
import { ScrollToEndButton } from "@/components/scroll-to-end-button";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { api } from "@/lib/api";
import { copyText } from "@/lib/utils";

export function ReportTab({ taskId }: { taskId: string }) {
  const [report, setReport] = React.useState<string>("");
  const [loading, setLoading] = React.useState(true);
  const [copied, setCopied] = React.useState(false);
  const [showScrollToEnd, setShowScrollToEnd] = React.useState(false);
  const scrollRef = React.useRef<HTMLDivElement>(null);

  const updateScrollButton = React.useCallback(() => {
    const el = scrollRef.current;
    if (!el) {
      setShowScrollToEnd(false);
      return;
    }
    const distanceToBottom = el.scrollHeight - el.scrollTop - el.clientHeight;
    setShowScrollToEnd(distanceToBottom > 48);
  }, []);

  React.useEffect(() => {
    let active = true;
    setLoading(true);
    api
      .report(taskId)
      .then((text) => {
        if (active) setReport(text);
      })
      .catch(() => {
        if (active) setReport("");
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [taskId]);

  React.useEffect(() => {
    if (!report) {
      setShowScrollToEnd(false);
      return;
    }
    const frame = window.requestAnimationFrame(updateScrollButton);
    return () => window.cancelAnimationFrame(frame);
  }, [report, updateScrollButton]);

  function scrollToEnd() {
    const el = scrollRef.current;
    if (!el) return;
    el.scrollTo({ top: el.scrollHeight, behavior: "smooth" });
  }

  async function copy() {
    if (!report) return;
    const ok = await copyText(report);
    if (ok) {
      setCopied(true);
      toast.success("Markdown copied");
      setTimeout(() => setCopied(false), 1500);
    } else {
      toast.error("Copy failed; please select the text and copy it manually");
    }
  }

  let content: React.ReactNode;
  if (loading) {
    content = (
      <div className="flex flex-col items-center justify-center gap-2 rounded-md border border-dashed py-16 text-muted-foreground text-sm">
        <FileTextIcon className="size-8 opacity-40" />
        Loading…
      </div>
    );
  } else if (report) {
    content = (
      <div className="relative">
        <div
          ref={scrollRef}
          onScroll={updateScrollButton}
          className="max-h-[60vh] overflow-auto rounded-md border bg-muted/20 p-4"
        >
          <Markdown text={report} />
        </div>
        <ScrollToEndButton visible={showScrollToEnd} onClick={scrollToEnd} />
      </div>
    );
  } else {
    content = (
      <div className="flex flex-col items-center justify-center gap-2 rounded-md border border-dashed py-16 text-muted-foreground text-sm">
        <FileTextIcon className="size-8 opacity-40" />
        No report yet
      </div>
    );
  }

  return (
    <Card>
      <CardHeader className="flex-row items-center justify-between">
        <CardTitle className="flex items-center gap-2 text-sm">
          <FileTextIcon className="size-4" /> Penetration test report (Markdown)
        </CardTitle>
        <div className="flex gap-2">
          {report && (
            <Button size="sm" variant="outline" onClick={copy}>
              {copied ? <CheckIcon /> : <CopyIcon />} Copy
            </Button>
          )}
        </div>
      </CardHeader>
      <CardContent>{content}</CardContent>
    </Card>
  );
}
