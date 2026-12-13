// Talks to the RustShield protection service running on this PC.
const BASE = "http://127.0.0.1:7878";

export interface Status {
  status: string;
  engine_version: string;
  watch_paths: string[];
  drives: string[];
  protection_enabled?: boolean;
}
export interface Progress {
  active: boolean;
  cancelled: boolean;
  phase: string;
  current_file: string;
  current_root: string;
  current_root_index: number;
  total_roots: number;
  files_scanned: number;
  threats_found: number;
  elapsed_secs: number;
}
export interface Detection {
  file_path: string;
  sha256: string;
  verdict: string;
  timestamp: string;
}
export interface DetectionPage {
  items: Detection[];
  total: number;
  page: number;
  per_page: number;
}
export interface ScanResult {
  files_scanned: number;
  threats_found: number;
  cancelled: boolean;
}
export interface Report {
  scan_path: string;
  files_scanned: number;
  threats_found: number;
  duration_secs: number;
  cancelled: boolean;
  detections: Detection[];
}
export interface QuarantineItem {
  id: number;
  sha256: string;
  threat_name: string;
  original_path: string;
  quarantined_at: string;
}
export interface AllowedItem {
  id: number;
  sha256?: string;
  file_path?: string;
  file_name: string;
  reason?: string;
  added_at: string;
}

async function req<T>(path: string, init?: RequestInit): Promise<T> {
  const r = await fetch(BASE + path, {
    ...init,
    headers: init?.body ? { "Content-Type": "application/json" } : undefined,
  });
  if (!r.ok) throw new Error((await r.text()) || r.statusText);
  return r.json() as Promise<T>;
}
const post = <T>(path: string, body?: unknown) =>
  req<T>(path, { method: "POST", body: body === undefined ? undefined : JSON.stringify(body) });

export const api = {
  status: () => req<Status>("/status"),
  setProtection: (enabled: boolean) => post<{ enabled: boolean }>("/protection", { enabled }),
  scan: (path: string) => post<ScanResult>("/scan", { path }),
  cancel: () => post<unknown>("/scan/cancel"),
  progress: () => req<Progress>("/scan/progress"),
  report: () => req<Report | null>("/scan/report"),
  detections: (page: number, perPage: number) => req<DetectionPage>(`/detections?page=${page}&per_page=${perPage}`),
  quarantine: () => req<QuarantineItem[]>("/quarantine"),
  restore: (id: number, trust: boolean) =>
    post<{ success: boolean; message?: string }>("/quarantine/restore", { id, add_exception: trust }),
  /** Permanently delete a quarantined file from the PC. */
  remove: (id: number) => req<{ deleted: boolean }>(`/quarantine/${id}`, { method: "DELETE" }),
  allowed: () => req<AllowedItem[]>("/exceptions"),
  allow: (item: { sha256?: string; file_path?: string; file_name: string; reason: string }) =>
    post<unknown>("/exceptions", item),
  disallow: (id: number) => req<unknown>(`/exceptions/${id}`, { method: "DELETE" }),
};

// ── Desktop-app helpers (no-ops when the interface runs in a plain browser) ──
export const inDesktopApp = () => "__TAURI_INTERNALS__" in window;

export async function startService(): Promise<void> {
  const { invoke } = await import("@tauri-apps/api/core");
  await invoke("start_engine");
}

/** Looks for a newer version. The app shows its own dialogs with the result. */
export async function checkForUpdates(): Promise<void> {
  const { invoke } = await import("@tauri-apps/api/core");
  await invoke("check_for_updates");
}

export async function pickPath(kind: "folder" | "file"): Promise<string | null> {
  const { open } = await import("@tauri-apps/plugin-dialog");
  const picked = await open({
    directory: kind === "folder",
    multiple: false,
    title: kind === "folder" ? "Choose a folder to scan" : "Choose a file to scan",
  });
  return typeof picked === "string" ? picked : null;
}

/**
 * Save a text file where the user chooses. Returns the full path it was saved
 * to, or null if the user cancelled. In a plain browser it falls back to a
 * download and returns the file name.
 */
export async function saveTextFile(suggestedName: string, text: string, startFolder?: string): Promise<string | null> {
  if (!inDesktopApp()) {
    const url = URL.createObjectURL(new Blob([text], { type: "text/plain;charset=utf-8" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = suggestedName;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    return suggestedName;
  }
  const { save } = await import("@tauri-apps/plugin-dialog");
  const { invoke } = await import("@tauri-apps/api/core");
  const path = await save({
    title: "Save scan report",
    defaultPath: startFolder ? `${startFolder}\\${suggestedName}` : suggestedName,
    filters: [{ name: "Text file", extensions: ["txt"] }],
  });
  if (!path) return null;
  await invoke("save_text_file", { path, contents: text });
  return path;
}
