"use client";

import * as React from "react";

import { useSearchParams } from "next/navigation";

import {
  DownloadIcon,
  EyeIcon,
  FileIcon,
  FolderIcon,
  FolderPlusIcon,
  HardDriveIcon,
  Loader2Icon,
  PencilIcon,
  RefreshCwIcon,
  SaveIcon,
  Trash2Icon,
  UploadIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Markdown } from "@/components/markdown";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import {
  Sheet,
  SheetContent,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import { auth } from "@/lib/auth";
import { MOCK } from "@/lib/mock/enabled";
import type { WorkspaceEntry, WorkspaceFile } from "@/lib/types";
import { cn } from "@/lib/utils";

const IMAGE_EXTENSIONS = new Set(["png", "jpg", "jpeg", "gif", "webp", "svg"]);
const MARKDOWN_EXTENSIONS = new Set(["md", "markdown"]);

function fileExtension(filePath: string): string {
  const base = filePath.split("/").pop() ?? "";
  const dot = base.lastIndexOf(".");
  return dot >= 0 ? base.slice(dot + 1).toLowerCase() : "";
}

function prettyJson(raw: string): string {
  try {
    return JSON.stringify(JSON.parse(raw), null, 2);
  } catch {
    return raw;
  }
}

function fmtSize(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / 1024 / 1024).toFixed(1)} MB`;
  return `${(n / 1024 / 1024 / 1024).toFixed(1)} GB`;
}

function fmtTime(ms: number): string {
  return new Date(ms).toLocaleString("en-US", {
    year: "2-digit",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

type EditState = {
  file: WorkspaceFile;
  content: string;
  dirty: boolean;
  saving: boolean;
  mode: "preview" | "edit";
};

function WorkspaceInner() {
  const searchParams = useSearchParams();
  const initialParamPath = searchParams.get("path") ?? "";
  const [path, setPath] = React.useState(initialParamPath);
  const [entries, setEntries] = React.useState<WorkspaceEntry[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [edit, setEdit] = React.useState<EditState | null>(null);
  const [imagePreviewUrl, setImagePreviewUrl] = React.useState<string | null>(null);
  const [imageLoading, setImageLoading] = React.useState(false);
  const [imageError, setImageError] = React.useState<string | null>(null);
  const [mkdirOpen, setMkdirOpen] = React.useState(false);
  const [mkdirName, setMkdirName] = React.useState("");
  const uploadRef = React.useRef<HTMLInputElement>(null);

  const syncUrlPath = React.useCallback((nextPath: string) => {
    if (typeof window === "undefined") return;
    const url = new URL(window.location.href);
    if (nextPath) url.searchParams.set("path", nextPath);
    else url.searchParams.delete("path");
    window.history.replaceState(null, "", url);
  }, []);

  const load = React.useCallback(
    (p: string) => {
      setLoading(true);
      api
        .workspaceList(p)
        .then((r) => {
          setEntries(r.entries);
          setPath(r.path);
          syncUrlPath(r.path);
        })
        .catch((e) => toast.error(`Failed to read directory: ${(e as Error).message}`))
        .finally(() => setLoading(false));
    },
    [syncUrlPath],
  );

  React.useEffect(() => {
    load(initialParamPath);
  }, [initialParamPath, load]);

  const activeFilePath = edit?.file.path ?? null;
  const activeTooLarge = Boolean(edit?.file.too_large);
  const activeIsImage = activeFilePath ? IMAGE_EXTENSIONS.has(fileExtension(activeFilePath)) : false;

  React.useEffect(() => {
    let cancelled = false;
    let objectUrl: string | null = null;

    if (!activeFilePath || !activeIsImage || activeTooLarge) {
      setImagePreviewUrl(null);
      setImageLoading(false);
      setImageError(null);
      return;
    }

    setImagePreviewUrl(null);
    setImageLoading(true);
    setImageError(null);

    const loadImage = async () => {
      try {
        let blob: Blob;
        if (MOCK) {
          const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="320" height="120"><rect width="100%" height="100%" fill="#1e293b"/><text x="50%" y="50%" dominant-baseline="middle" text-anchor="middle" fill="#e2e8f0" font-size="13" font-family="monospace">${activeFilePath}</text></svg>`;
          blob = new Blob([svg], { type: "image/svg+xml" });
        } else {
          const token = auth.getToken();
          const res = await fetch(`/api/workspace/download?path=${encodeURIComponent(activeFilePath)}`, {
            headers: token ? { Authorization: `Bearer ${token}` } : {},
          });
          if (!res.ok) throw new Error(`Preview failed (${res.status})`);
          blob = await res.blob();
        }
        if (cancelled) return;
        objectUrl = URL.createObjectURL(blob);
        setImagePreviewUrl(objectUrl);
      } catch (err) {
        if (!cancelled) setImageError((err as Error).message);
      } finally {
        if (!cancelled) setImageLoading(false);
      }
    };

    void loadImage();

    return () => {
      cancelled = true;
      if (objectUrl) URL.revokeObjectURL(objectUrl);
    };
  }, [activeFilePath, activeIsImage, activeTooLarge]);

  const crumbs = React.useMemo(() => {
    const parts = path ? path.split("/") : [];
    const acc: { name: string; path: string }[] = [{ name: "Workspace", path: "" }];
    let cur = "";
    for (const part of parts) {
      cur = cur ? `${cur}/${part}` : part;
      acc.push({ name: part, path: cur });
    }
    return acc;
  }, [path]);

  const openFile = (e: WorkspaceEntry) => {
    api
      .workspaceRead(e.path)
      .then((f) => setEdit({ file: f, content: f.content ?? "", dirty: false, saving: false, mode: "preview" }))
      .catch((err) => toast.error(`Failed to open file: ${(err as Error).message}`));
  };

  const saveFile = () => {
    if (!edit) return;
    setEdit({ ...edit, saving: true });
    api
      .workspaceWrite(edit.file.path, edit.content)
      .then(() => {
        toast.success("Saved");
        setEdit((cur) => (cur ? { ...cur, dirty: false, saving: false } : cur));
        load(path);
      })
      .catch((err) => {
        toast.error(`Save failed: ${(err as Error).message}`);
        setEdit((cur) => (cur ? { ...cur, saving: false } : cur));
      });
  };

  const del = (e: WorkspaceEntry) => {
    if (
      !window.confirm(
        `Confirm deleting ${e.dir ? "directory" : "file"} "${e.name}"?${e.dir ? " (including everything inside)" : ""}`,
      )
    ) {
      return;
    }
    api
      .workspaceDelete(e.path)
      .then(() => {
        toast.success("Deleted");
        load(path);
      })
      .catch((err) => toast.error(`Delete failed: ${(err as Error).message}`));
  };

  const doUpload = (files: FileList | null) => {
    if (!files || files.length === 0) return;
    api
      .workspaceUpload(path, Array.from(files))
      .then((r) => {
        const count = Array.isArray(r.uploaded) ? r.uploaded.length : r.uploaded;
        toast.success(`Uploaded ${count} ${count === 1 ? "file" : "files"}`);
        load(path);
      })
      .catch((err) => toast.error(`Upload failed: ${(err as Error).message}`))
      .finally(() => {
        if (uploadRef.current) uploadRef.current.value = "";
      });
  };

  const doMkdir = () => {
    const name = mkdirName.trim();
    if (!name) return;
    const target = path ? `${path}/${name}` : name;
    api
      .workspaceMkdir(target)
      .then(() => {
        toast.success("Directory created");
        setMkdirOpen(false);
        setMkdirName("");
        load(path);
      })
      .catch((err) => toast.error(`Create failed: ${(err as Error).message}`));
  };

  const renderPreview = (state: EditState) => {
    const ext = fileExtension(state.file.path);
    if (IMAGE_EXTENSIONS.has(ext)) {
      if (imageLoading) {
        return (
          <div className="flex flex-1 items-center justify-center gap-2 text-xs text-muted-foreground">
            <Loader2Icon className="size-4 animate-spin" />
            Loading image preview…
          </div>
        );
      }
      if (imageError) {
        return (
          <div className="flex flex-1 flex-col items-center justify-center gap-3 p-6 text-center">
            <p className="text-sm text-destructive">{imageError}</p>
            <Button variant="outline" onClick={() => api.workspaceDownload(state.file.path)}>
              <DownloadIcon /> Download file
            </Button>
          </div>
        );
      }
      if (imagePreviewUrl) {
        return (
          <div className="flex h-full items-center justify-center overflow-auto rounded-md border bg-muted/20 p-4">
            {/* eslint-disable-next-line @next/next/no-img-element */}
            <img
              src={imagePreviewUrl}
              alt={state.file.path}
              className="max-h-full max-w-full rounded border object-contain"
            />
          </div>
        );
      }
    }

    if (MARKDOWN_EXTENSIONS.has(ext)) {
      return (
        <div className="h-full overflow-auto rounded-md border bg-background p-4">
          {state.content.trim() ? (
            <Markdown text={state.content} />
          ) : (
            <p className="text-xs text-muted-foreground">(empty markdown file)</p>
          )}
        </div>
      );
    }

    if (ext === "json") {
      return (
        <pre className="h-full overflow-auto rounded-md border bg-muted/30 p-4 font-mono text-xs leading-relaxed whitespace-pre-wrap">
          {state.content.trim() ? prettyJson(state.content) : "(empty JSON file)"}
        </pre>
      );
    }

    return (
      <pre className="h-full overflow-auto rounded-md border bg-muted/30 p-4 font-mono text-xs leading-relaxed whitespace-pre-wrap">
        {state.content || "(empty file)"}
      </pre>
    );
  };

  const editExt = edit ? fileExtension(edit.file.path) : "";
  const isImage = edit ? IMAGE_EXTENSIONS.has(editExt) : false;
  const isUnsupportedBinary = Boolean(edit && (edit.file.too_large || (edit.file.binary && !isImage)));
  const canEdit = Boolean(edit && !edit.file.binary && !edit.file.too_large);

  return (
    <div className="flex flex-col gap-4">
      {/* Header: breadcrumb + actions */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex min-w-0 items-center gap-1 text-sm">
          <HardDriveIcon className="text-muted-foreground mr-1 size-4 shrink-0" />
          {crumbs.map((c, i) => (
            <React.Fragment key={c.path}>
              {i > 0 && <span className="text-muted-foreground">/</span>}
              <button
                type="button"
                onClick={() => load(c.path)}
                className={cn(
                  "max-w-[160px] truncate rounded px-1.5 py-0.5 hover:bg-accent",
                  i === crumbs.length - 1 ? "text-foreground font-medium" : "text-muted-foreground",
                )}
              >
                {c.name}
              </button>
            </React.Fragment>
          ))}
        </div>
        <div className="flex items-center gap-2">
          <Button variant="outline" size="sm" onClick={() => setMkdirOpen(true)}>
            <FolderPlusIcon /> New folder
          </Button>
          <Button variant="outline" size="sm" onClick={() => uploadRef.current?.click()}>
            <UploadIcon /> Upload
          </Button>
          <Button variant="ghost" size="icon" className="size-8" onClick={() => load(path)} title="Refresh">
            <RefreshCwIcon className={cn("size-4", loading && "animate-spin")} />
          </Button>
          <input
            ref={uploadRef}
            type="file"
            multiple
            className="hidden"
            onChange={(e) => doUpload(e.target.files)}
          />
        </div>
      </div>

      <Card>
        <CardContent className="p-0">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Name</TableHead>
                <TableHead className="w-28 text-right">Size</TableHead>
                <TableHead className="w-40">Modified</TableHead>
                <TableHead className="w-24 text-right">Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {entries.length === 0 && (
                <TableRow>
                  <TableCell colSpan={4} className="text-muted-foreground py-10 text-center text-sm">
                    {loading ? "Loading…" : "Empty directory"}
                  </TableCell>
                </TableRow>
              )}
              {entries.map((e) => (
                <TableRow key={e.path}>
                  <TableCell>
                    <button
                      type="button"
                      onClick={() => (e.dir ? load(e.path) : openFile(e))}
                      className="flex items-center gap-2 text-left hover:underline"
                    >
                      {e.dir ? (
                        <FolderIcon className="size-4 shrink-0 text-blue-500" />
                      ) : (
                        <FileIcon className="text-muted-foreground size-4 shrink-0" />
                      )}
                      <span className="truncate font-mono text-sm">{e.name}</span>
                    </button>
                  </TableCell>
                  <TableCell className="text-muted-foreground text-right font-mono text-xs">
                    {e.dir ? "—" : fmtSize(e.size)}
                  </TableCell>
                  <TableCell className="text-muted-foreground text-xs">{fmtTime(e.mtime)}</TableCell>
                  <TableCell>
                    <div className="flex items-center justify-end gap-1">
                      {!e.dir && (
                        <Button
                          variant="ghost"
                          size="icon"
                          className="size-7"
                          title="Download"
                          onClick={() =>
                            api.workspaceDownload(e.path).catch((err) => toast.error(`Download failed: ${(err as Error).message}`))
                          }
                        >
                          <DownloadIcon className="size-3.5" />
                        </Button>
                      )}
                      <Button
                        variant="ghost"
                        size="icon"
                        className="text-destructive size-7"
                        title="Delete"
                        onClick={() => del(e)}
                      >
                        <Trash2Icon className="size-3.5" />
                      </Button>
                    </div>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </CardContent>
      </Card>

      {/* File preview / edit */}
      <Sheet open={edit !== null} onOpenChange={(o) => !o && setEdit(null)}>
        <SheetContent side="right" className="flex w-full flex-col gap-0 p-0 sm:max-w-2xl">
          {edit && (
            <>
              <SheetHeader className="border-b p-4">
                <div className="flex flex-wrap items-center justify-between gap-2 pr-8">
                  <div className="min-w-0">
                    <SheetTitle className="flex items-center gap-2 truncate font-mono text-sm">
                      <FileIcon className="size-4 shrink-0" />
                      <span className="truncate" title={edit.file.path}>
                        {edit.file.path}
                      </span>
                    </SheetTitle>
                    <span className="text-muted-foreground text-xs">{fmtSize(edit.file.size)}</span>
                  </div>
                  {!isUnsupportedBinary && (
                    <div className="flex items-center gap-1 rounded-md border p-0.5">
                      <Button
                        type="button"
                        size="xs"
                        variant={edit.mode === "preview" ? "secondary" : "ghost"}
                        onClick={() => setEdit((cur) => (cur ? { ...cur, mode: "preview" } : cur))}
                      >
                        <EyeIcon className="size-3.5" />
                        Preview
                      </Button>
                      {canEdit && (
                        <Button
                          type="button"
                          size="xs"
                          variant={edit.mode === "edit" ? "secondary" : "ghost"}
                          onClick={() => setEdit((cur) => (cur ? { ...cur, mode: "edit" } : cur))}
                        >
                          <PencilIcon className="size-3.5" />
                          Edit
                        </Button>
                      )}
                    </div>
                  )}
                </div>
              </SheetHeader>

              {isUnsupportedBinary ? (
                <div className="flex flex-1 flex-col items-center justify-center gap-3 p-8 text-center">
                  <p className="text-muted-foreground text-sm">
                    {edit.file.too_large
                      ? "File too large for online preview/editing."
                      : "Binary file; online preview/editing is not supported."}
                  </p>
                  <Button variant="outline" onClick={() => api.workspaceDownload(edit.file.path)}>
                    <DownloadIcon /> Download file
                  </Button>
                </div>
              ) : (
                <>
                  <div className="min-h-0 flex-1 overflow-hidden p-3">
                    {edit.mode === "preview" || !canEdit ? (
                      renderPreview(edit)
                    ) : (
                      <Textarea
                        value={edit.content}
                        onChange={(ev) => setEdit({ ...edit, content: ev.target.value, dirty: true })}
                        spellCheck={false}
                        className="h-full min-h-[50vh] resize-none font-mono text-xs leading-relaxed"
                      />
                    )}
                  </div>
                  <SheetFooter className="flex-row items-center justify-between border-t p-3">
                    <span className="text-muted-foreground text-xs">
                      {canEdit ? (edit.dirty ? "Unsaved changes" : "In sync") : "Read-only image preview"}
                    </span>
                    <div className="flex gap-2">
                      <Button variant="outline" onClick={() => api.workspaceDownload(edit.file.path)}>
                        <DownloadIcon /> Download
                      </Button>
                      {canEdit && (
                        <Button onClick={saveFile} disabled={!edit.dirty || edit.saving}>
                          <SaveIcon /> {edit.saving ? "Saving…" : "Save"}
                        </Button>
                      )}
                    </div>
                  </SheetFooter>
                </>
              )}
            </>
          )}
        </SheetContent>
      </Sheet>

      {/* New folder */}
      <Dialog open={mkdirOpen} onOpenChange={setMkdirOpen}>
        <DialogContent className="sm:max-w-sm">
          <DialogHeader>
            <DialogTitle>New folder</DialogTitle>
          </DialogHeader>
          <Input
            autoFocus
            value={mkdirName}
            onChange={(e) => setMkdirName(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && doMkdir()}
            placeholder="Folder name"
          />
          <DialogFooter>
            <Button variant="outline" onClick={() => setMkdirOpen(false)}>
              Cancel
            </Button>
            <Button onClick={doMkdir} disabled={!mkdirName.trim()}>
              Create
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}

// useSearchParams must sit under a Suspense boundary for static export.
export default function WorkspacePage() {
  return (
    <React.Suspense fallback={null}>
      <WorkspaceInner />
    </React.Suspense>
  );
}
