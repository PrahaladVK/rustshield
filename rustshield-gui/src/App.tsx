import { useCallback, useEffect, useRef, useState } from "react";
import {
  api,
  checkForUpdates,
  inDesktopApp,
  pickPath,
  saveTextFile,
  startService,
  type AllowedItem,
  type Detection,
  type Progress,
  type QuarantineItem,
  type Status,
} from "./api";
import { Icon, icons, type IconPath } from "./components/Icon";
import { ConfirmDialog } from "./components/ui";
import { APP_VERSION, reportFileName, reportText } from "./report";
import type { FinishedScan, LastScan, ScanKind, Tone, View } from "./types";
import { ActivityView } from "./views/ActivityView";
import { HomeView } from "./views/HomeView";
import { QuarantineView } from "./views/QuarantineView";
import { ScanView } from "./views/ScanView";
import { TrustedView } from "./views/TrustedView";
import { fileName, friendlyPlace, threatInfo } from "./words";

const PAGE_SIZE = 50;
const STATUS_EVERY_MS = 4_000;
const LISTS_EVERY_MS = 15_000;
const PROGRESS_EVERY_MS = 400;
const TOAST_MS = 4_000;
/** The engine takes a few seconds to open its port after it starts. */
const ENGINE_START_TRIES = 20;
const ENGINE_START_WAIT_MS = 500;

/** Values the engine accepts instead of a folder. */
const SCAN_PATHS: Record<Exclude<ScanKind, "custom">, string> = { quick: "__QUICK__", full: "__FULL__" };

const STATE_LABELS: Record<Tone, string> = {
  idle: "Checking…",
  bad: "Not protected",
  warn: "Partly protected",
  good: "Protected",
};

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

// localStorage can be unavailable (private mode, full disk); none of this is essential.
function readSetting<T>(key: string, parse: (raw: string) => T): T | null {
  try {
    const raw = localStorage.getItem(key);
    return raw === null ? null : parse(raw);
  } catch {
    return null;
  }
}
function writeSetting(key: string, value: string) {
  try {
    localStorage.setItem(key, value);
  } catch {
    /* not remembered */
  }
}

const folderOfPath = (path: string) => path.replace(/[\\/][^\\/]*$/, "");

function scanLabel(kind: ScanKind, target: string): string {
  if (kind === "quick") return "Quick scan";
  if (kind === "full") return "Full scan";
  return `Scan of “${fileName(target.trim()) || target}”`;
}

function scanErrorMessage(error: unknown): string {
  const message = String(error instanceof Error ? error.message : error);
  if (/already running/i.test(message)) return "A scan is already running.";
  if (/not exist|not found|bad path|400/i.test(message)) return "That folder or file couldn't be found.";
  return "The scan couldn't start. Make sure protection is running.";
}

interface Toast {
  id: number;
  text: string;
  bad?: boolean;
}

function useToasts() {
  const [toasts, setToasts] = useState<Toast[]>([]);
  const toast = useCallback((text: string, bad = false) => {
    const id = Date.now() + Math.random();
    setToasts((shown) => [...shown, { id, text, bad }]);
    setTimeout(() => setToasts((shown) => shown.filter((t) => t.id !== id)), TOAST_MS);
  }, []);
  return { toasts, toast };
}

function Sidebar({
  view,
  setView,
  tone,
  scanning,
  quarantineCount,
}: {
  view: View;
  setView: (view: View) => void;
  tone: Tone;
  scanning: boolean;
  quarantineCount: number;
}) {
  const items: { id: View; label: string; icon: IconPath; count?: number; live?: boolean }[] = [
    { id: "home", label: "Home", icon: icons.home },
    { id: "scan", label: "Scan", icon: icons.search, live: scanning },
    { id: "activity", label: "Activity", icon: icons.clock },
    { id: "quarantine", label: "Quarantine", icon: icons.lock, count: quarantineCount },
    { id: "trusted", label: "Trusted files", icon: icons.heart },
  ];
  return (
    <aside className="sidebar">
      <div className="brand">
        <div className="brand-mark">
          <Icon d={icons.shield} size={18} stroke={2.2} />
        </div>
        <div className="brand-name">RustShield</div>
      </div>
      <nav className="nav" aria-label="Main">
        {items.map((item) => (
          <button
            key={item.id}
            className={`nav-item${view === item.id ? " active" : ""}`}
            onClick={() => setView(item.id)}
            aria-current={view === item.id ? "page" : undefined}
          >
            <Icon d={item.icon} />
            {item.label}
            {item.live ? (
              <span className="nav-live" title="Scan in progress" />
            ) : item.count ? (
              <span className="nav-count">{item.count}</span>
            ) : null}
          </button>
        ))}
      </nav>
      <div className="sidebar-foot">
        <div className="foot-state">
          <span className={`dot ${tone}`} />
          {STATE_LABELS[tone]}
        </div>
        <div className="foot-version">
          Version {APP_VERSION}
          {inDesktopApp() && (
            <button className="foot-update" onClick={() => checkForUpdates().catch(() => {})}>
              Check for updates
            </button>
          )}
        </div>
      </div>
    </aside>
  );
}

export default function App() {
  const [view, setView] = useState<View>("home");
  const [status, setStatus] = useState<Status | null>(null);
  const [online, setOnline] = useState<boolean | null>(null);
  const [starting, setStarting] = useState(false);
  const { toasts, toast } = useToasts();

  const [activity, setActivity] = useState<Detection[]>([]);
  const [activityTotal, setActivityTotal] = useState(0);
  const [activityPage, setActivityPage] = useState(0);
  const [quarantine, setQuarantine] = useState<QuarantineItem[]>([]);
  const [trusted, setTrusted] = useState<AllowedItem[]>([]);

  const [kind, setKind] = useState<ScanKind>("quick");
  const [target, setTarget] = useState("");
  const [scanning, setScanning] = useState(false);
  const [progress, setProgress] = useState<Progress | null>(null);
  const [result, setResult] = useState<FinishedScan | null>(null);
  const [lastScan, setLastScan] = useState<LastScan | null>(() => readSetting("lastScan", JSON.parse));

  const [restoring, setRestoring] = useState<QuarantineItem | null>(null);
  const [trustAfterRestore, setTrustAfterRestore] = useState(false);
  const [deleting, setDeleting] = useState<QuarantineItem | null>(null);
  const [trusting, setTrusting] = useState<Detection | null>(null);

  // ── Data from the engine ────────────────────────────────────────────────
  // While the engine is offline these fail quietly; the app shows it as offline.
  const refreshStatus = useCallback(async () => {
    try {
      setStatus(await api.status());
      setOnline(true);
    } catch {
      setOnline(false);
    }
  }, []);
  const refreshActivity = useCallback(async () => {
    try {
      const page = await api.detections(0, PAGE_SIZE);
      setActivity(page.items);
      setActivityTotal(page.total);
      setActivityPage(0);
    } catch {
      /* offline */
    }
  }, []);
  const refreshQuarantine = useCallback(async () => {
    try {
      setQuarantine(await api.quarantine());
    } catch {
      /* offline */
    }
  }, []);
  const refreshTrusted = useCallback(async () => {
    try {
      setTrusted(await api.allowed());
    } catch {
      /* offline */
    }
  }, []);
  const refreshAll = useCallback(() => {
    refreshStatus();
    refreshActivity();
    refreshQuarantine();
    refreshTrusted();
  }, [refreshStatus, refreshActivity, refreshQuarantine, refreshTrusted]);

  useEffect(() => {
    refreshAll();
    const statusTimer = setInterval(refreshStatus, STATUS_EVERY_MS);
    const listsTimer = setInterval(() => {
      refreshActivity();
      refreshQuarantine();
    }, LISTS_EVERY_MS);
    return () => {
      clearInterval(statusTimer);
      clearInterval(listsTimer);
    };
  }, [refreshAll, refreshStatus, refreshActivity, refreshQuarantine]);

  // Reload everything when the engine comes back after being offline.
  const wasOnline = useRef(online);
  useEffect(() => {
    if (online && wasOnline.current === false) refreshAll();
    wasOnline.current = online;
  }, [online, refreshAll]);

  const loadMoreActivity = async () => {
    try {
      const page = await api.detections(activityPage + 1, PAGE_SIZE);
      setActivity((shown) => [...shown, ...page.items]);
      setActivityTotal(page.total);
      setActivityPage(activityPage + 1);
    } catch {
      toast("Couldn't load more activity.", true);
    }
  };

  // ── Protection ──────────────────────────────────────────────────────────
  const protectionOn = status?.protection_enabled ?? true;
  const setProtection = async (on: boolean) => {
    try {
      await api.setProtection(on);
      await refreshStatus();
      toast(on ? "Real-time protection is on." : "Real-time protection is off. Turn it back on soon.");
    } catch {
      toast("Couldn't change real-time protection. Try again.", true);
    }
  };
  const startProtection = async () => {
    setStarting(true);
    try {
      await startService();
      for (let attempt = 0; attempt < ENGINE_START_TRIES; attempt++) {
        await sleep(ENGINE_START_WAIT_MS);
        if (
          await api.status().then(
            () => true,
            () => false,
          )
        )
          break;
      }
      await refreshStatus();
    } catch (e) {
      toast(String(e), true);
    } finally {
      setStarting(false);
    }
  };

  // ── Scanning ────────────────────────────────────────────────────────────
  const progressTimer = useRef<ReturnType<typeof setInterval> | null>(null);
  const stopPollingProgress = () => {
    if (progressTimer.current) clearInterval(progressTimer.current);
    progressTimer.current = null;
  };
  useEffect(() => stopPollingProgress, []);

  const rememberLastScan = (scan: FinishedScan) => {
    const last: LastScan = {
      at: scan.at.toISOString(),
      label: scan.label,
      files: scan.res.files_scanned,
      threats: scan.res.threats_found,
      cancelled: scan.res.cancelled,
    };
    setLastScan(last);
    writeSetting("lastScan", JSON.stringify(last));
  };

  const runScan = async (scanKind: ScanKind, path = target) => {
    if (scanKind === "custom" && !path.trim()) {
      toast("Choose a folder or file to scan first.", true);
      return;
    }
    setKind(scanKind);
    setView("scan");
    setScanning(true);
    setProgress(null);
    setResult(null);
    stopPollingProgress();
    progressTimer.current = setInterval(async () => {
      try {
        setProgress(await api.progress());
      } catch {
        /* keep showing the last progress */
      }
    }, PROGRESS_EVERY_MS);

    try {
      // The request returns when the scan has finished.
      const res = await api.scan(scanKind === "custom" ? path.trim() : SCAN_PATHS[scanKind]);
      const report = await api.report().catch(() => null);
      const finished: FinishedScan = { res, report, label: scanLabel(scanKind, path), at: new Date(), kind: scanKind };
      setResult(finished);
      rememberLastScan(finished);
      refreshActivity();
      refreshQuarantine();
    } catch (e) {
      toast(scanErrorMessage(e), true);
    } finally {
      stopPollingProgress();
      setScanning(false);
      setProgress(null);
    }
  };
  const stopScan = () => api.cancel().catch(() => {});

  const browse = async (what: "folder" | "file") => {
    try {
      const picked = await pickPath(what);
      if (picked) {
        setTarget(picked);
        setKind("custom");
      }
    } catch {
      toast("Couldn't open the file picker.", true);
    }
  };

  const saveReport = async () => {
    if (!result?.report) return;
    const lastFolder = readSetting("reportFolder", String) ?? undefined;
    try {
      const saved = await saveTextFile(
        reportFileName(result.kind, result.at),
        reportText(result.report, result.label, result.at),
        lastFolder,
      );
      if (!saved) return; // the user closed the dialog
      if (inDesktopApp()) {
        const folder = folderOfPath(saved);
        writeSetting("reportFolder", folder);
        toast(`Report saved to ${friendlyPlace(folder)}.`);
      } else {
        toast("Report downloaded.");
      }
    } catch {
      toast("The report couldn't be saved there. Try another folder.", true);
    }
  };

  // ── Quarantine & trusted files ─────────────────────────────────────────
  const restore = async () => {
    const item = restoring;
    if (!item) return;
    setRestoring(null);
    try {
      const outcome = await api.restore(item.id, trustAfterRestore);
      if (outcome.success) {
        toast(`${fileName(item.original_path)} was put back where it was.`);
        refreshQuarantine();
        refreshTrusted();
      } else if (/exist/i.test(outcome.message ?? "")) {
        toast("A file with that name is already there, so it wasn't replaced.", true);
      } else {
        toast("The file couldn't be restored.", true);
      }
    } catch {
      toast("The file couldn't be restored.", true);
    }
  };

  const deleteForGood = async () => {
    const item = deleting;
    if (!item) return;
    setDeleting(null);
    try {
      await api.remove(item.id);
      toast(`${fileName(item.original_path)} was deleted from your PC.`);
      refreshQuarantine();
    } catch {
      toast("The file couldn't be deleted. Try again.", true);
    }
  };

  const trust = async () => {
    const detection = trusting;
    if (!detection) return;
    setTrusting(null);
    const name = fileName(detection.file_path);
    try {
      await api.allow({
        sha256: detection.sha256,
        file_path: detection.file_path,
        file_name: name,
        reason: "Trusted from Activity",
      });
      toast(`RustShield will no longer flag ${name}.`);
      refreshTrusted();
    } catch {
      toast("Couldn't trust that file. Try again.", true);
    }
  };

  const stopTrusting = async (item: AllowedItem) => {
    try {
      await api.disallow(item.id);
      toast(`${item.file_name} will be checked again.`);
      refreshTrusted();
    } catch {
      toast("Couldn't change that. Try again.", true);
    }
  };

  const tone: Tone = online === null ? "idle" : !online ? "bad" : !protectionOn ? "warn" : "good";
  const restoringThreat = restoring && threatInfo(restoring.threat_name);

  return (
    <div className="app">
      <Sidebar view={view} setView={setView} tone={tone} scanning={scanning} quarantineCount={quarantine.length} />

      <main className="main">
        {view === "home" && (
          <HomeView
            tone={tone}
            online={online}
            protectionOn={protectionOn}
            starting={starting}
            status={status}
            lastScan={lastScan}
            scanning={scanning}
            activity={activity}
            quarantineCount={quarantine.length}
            onStart={startProtection}
            onProtection={setProtection}
            onQuickScan={() => runScan("quick")}
            go={setView}
          />
        )}
        {view === "scan" && (
          <ScanView
            kind={kind}
            setKind={setKind}
            target={target}
            setTarget={setTarget}
            online={!!online}
            scanning={scanning}
            progress={progress}
            result={result}
            status={status}
            onRun={() => runScan(kind)}
            onStop={stopScan}
            onBrowse={browse}
            onSaveReport={saveReport}
            go={setView}
          />
        )}
        {view === "activity" && (
          <ActivityView
            items={activity}
            total={activityTotal}
            trusted={trusted}
            onMore={loadMoreActivity}
            onTrust={setTrusting}
          />
        )}
        {view === "quarantine" && (
          <QuarantineView
            items={quarantine}
            onRestore={(item) => {
              setTrustAfterRestore(false);
              setRestoring(item);
            }}
            onDelete={setDeleting}
          />
        )}
        {view === "trusted" && <TrustedView items={trusted} onRemove={stopTrusting} />}
      </main>

      {restoring && restoringThreat && (
        <ConfirmDialog
          icon={icons.alert}
          tone="warn"
          title={`Restore ${fileName(restoring.original_path)}?`}
          cancelLabel="Keep it blocked"
          confirmLabel="Restore file"
          danger
          onCancel={() => setRestoring(null)}
          onConfirm={restore}
        >
          <p>
            RustShield blocked this file because it looks like a <b>{restoringThreat.name.toLowerCase()}</b>.{" "}
            {restoringThreat.about} Only restore it if you're sure it's safe.
          </p>
          <label className="check">
            <input
              type="checkbox"
              checked={trustAfterRestore}
              onChange={(e) => setTrustAfterRestore(e.target.checked)}
            />
            <span>Trust this file so RustShield doesn't block it again</span>
          </label>
        </ConfirmDialog>
      )}

      {deleting && (
        <ConfirmDialog
          icon={icons.trash}
          tone="bad"
          title={`Delete ${fileName(deleting.original_path)}?`}
          cancelLabel="Keep it"
          confirmLabel="Delete file"
          danger
          onCancel={() => setDeleting(null)}
          onConfirm={deleteForGood}
        >
          <p>This permanently removes the file from your PC. You won't be able to get it back.</p>
        </ConfirmDialog>
      )}

      {trusting && (
        <ConfirmDialog
          icon={icons.heart}
          tone="neutral"
          title={`Trust ${fileName(trusting.file_path)}?`}
          cancelLabel="Cancel"
          confirmLabel="Trust file"
          onCancel={() => setTrusting(null)}
          onConfirm={trust}
        >
          <p>RustShield won't flag or block this file again. Only do this if you know where the file came from.</p>
        </ConfirmDialog>
      )}

      <div className="toasts" aria-live="polite">
        {toasts.map((t) => (
          <div key={t.id} className={`toast${t.bad ? " bad" : ""}`}>
            <Icon d={t.bad ? icons.alert : icons.checkCircle} size={16} />
            {t.text}
          </div>
        ))}
      </div>
    </div>
  );
}
