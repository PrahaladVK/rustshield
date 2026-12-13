import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import {
  api, checkForUpdates, inDesktopApp, pickPath, saveTextFile, startService,
  type AllowedItem, type Detection, type Progress, type QuarantineItem, type Report, type ScanResult, type Status,
} from "./api";
import { ago, duration, fileName, folderOf, friendlyPlace, placeLabel, plural, threatInfo, when } from "./words";

const VERSION = "1.3.0";
const PAGE_SIZE = 50;

type View = "home" | "scan" | "activity" | "quarantine" | "trusted";
type ScanKind = "quick" | "full" | "custom";
type Tone = "good" | "warn" | "bad" | "idle";

interface LastScan { at: string; label: string; files: number; threats: number; cancelled: boolean; }

// ── Icons ─────────────────────────────────────────────────────────────────
const P = {
  shield: "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z",
  shieldCheck: ["M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z", "m9 12 2 2 4-4"],
  shieldAlert: ["M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z", "M12 8v4", "M12 16h.01"],
  shieldOff: ["M19.7 14c.2-.6.3-1.3.3-2V5l-8-3-3.2 1.2", "M14.7 4.7 19 6v6c0 .8-.1 1.6-.4 2.3", "M6 6H5v6c0 6 8 10 8 10 2.3-.9 4.3-2.2 5.8-3.8", "m2 2 20 20"],
  home: ["M3 10.5 12 3l9 7.5", "M5 9.5V20a1 1 0 0 0 1 1h4v-6h4v6h4a1 1 0 0 0 1-1V9.5"],
  search: ["M11 19a8 8 0 1 0 0-16 8 8 0 0 0 0 16z", "m21 21-4.3-4.3"],
  zap: "M13 2 3 14h9l-1 8 10-12h-9l1-8z",
  drive: ["M22 12H2", "M5.45 5.11 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z", "M6 16h.01", "M10 16h.01"],
  folder: "M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z",
  file: ["M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z", "M14 2v6h6"],
  clock: ["M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20z", "M12 6v6l4 2"],
  lock: ["M19 11H5a2 2 0 0 0-2 2v7a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7a2 2 0 0 0-2-2z", "M7 11V7a5 5 0 0 1 10 0v4"],
  check: "M20 6 9 17l-5-5",
  checkCircle: ["M22 11.08V12a10 10 0 1 1-5.93-9.14", "M22 4 12 14.01l-3-3"],
  alert: ["M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z", "M12 9v4", "M12 17h.01"],
  x: "M18 6 6 18M6 6l12 12",
  download: ["M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4", "M7 10l5 5 5-5", "M12 15V3"],
  undo: ["M3 7v6h6", "M21 17a9 9 0 0 0-9-9 9 9 0 0 0-6 2.3L3 13"],
  heart: "M20.8 4.6a5.5 5.5 0 0 0-7.8 0L12 5.7l-1-1.1a5.5 5.5 0 0 0-7.8 7.8l1 1.1L12 21l7.8-7.5 1-1.1a5.5 5.5 0 0 0 0-7.8z",
  info: ["M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20z", "M12 16v-4", "M12 8h.01"],
  chevron: "M6 9l6 6 6-6",
  trash: ["M3 6h18", "M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6", "M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2", "M10 11v6", "M14 11v6"],
};
function Icon({ d, size = 18, stroke = 1.8 }: { d: string | string[]; size?: number; stroke?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={stroke} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      {(Array.isArray(d) ? d : [d]).map((p, i) => <path key={i} d={p} />)}
    </svg>
  );
}

// ── Small pieces ──────────────────────────────────────────────────────────
function Switch({ on, onChange, label, disabled }: { on: boolean; onChange: (v: boolean) => void; label: string; disabled?: boolean }) {
  return <button className={`switch${on ? " on" : ""}`} role="switch" aria-checked={on} aria-label={label} disabled={disabled} onClick={() => onChange(!on)} />;
}

function Dialog({ children, onClose }: { children: ReactNode; onClose: () => void }) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);
  return (
    <div className="backdrop" onClick={onClose}>
      <div className="dialog" role="dialog" aria-modal="true" onClick={(e) => e.stopPropagation()}>{children}</div>
    </div>
  );
}

function Empty({ icon, title, text }: { icon: string | string[]; title: string; text: string }) {
  return (
    <div className="empty">
      <div className="empty-icon"><Icon d={icon} size={28} /></div>
      <h3>{title}</h3>
      <p>{text}</p>
    </div>
  );
}

function verdictView(v: string): { tone: "bad" | "warn"; label: string; icon: string | string[] } {
  return v === "malicious"
    ? { tone: "bad", label: "Blocked", icon: P.shieldAlert }
    : { tone: "warn", label: "Needs review", icon: P.alert };
}

// ── Scan report (plain text the user can save) ───────────────────────────
function reportText(r: Report, label: string, finished: Date): string {
  const started = new Date(finished.getTime() - r.duration_secs * 1000);
  const line = (k: string, v: string) => `${(k + ":").padEnd(16)}${v}`;
  const outcome = r.cancelled ? "Stopped before finishing"
    : r.threats_found ? `${plural(r.threats_found, "threat")} found` : "No threats found";
  const out = [
    "RustShield scan report", "======================", "",
    line("Scan", label),
    line("Started", started.toLocaleString()),
    line("Finished", finished.toLocaleString()),
    line("Time taken", duration(r.duration_secs)),
    line("Result", outcome),
    line("Files checked", r.files_scanned.toLocaleString()),
    "",
  ];
  if (r.detections.length) {
    out.push("What was found", "--------------");
    r.detections.forEach((d, i) => {
      out.push(
        `${i + 1}. ${fileName(d.file_path)}`,
        `   Location: ${d.file_path}`,
        `   Status:   ${d.verdict === "malicious" ? "Moved to quarantine" : "Needs review (looks unusual, but isn't a known threat)"}`,
        `   Found:    ${new Date(d.timestamp).toLocaleString()}`, "",
      );
    });
  } else out.push("Nothing harmful was found.", "");
  out.push(`RustShield ${VERSION}`);
  return out.join("\r\n");
}

function loadLastScan(): LastScan | null {
  try { return JSON.parse(localStorage.getItem("lastScan") ?? "null"); } catch { return null; }
}

// ══════════════════════════════════════════════════════════════════════════
export default function App() {
  const [view, setView] = useState<View>("home");
  const [status, setStatus] = useState<Status | null>(null);
  const [online, setOnline] = useState<boolean | null>(null);
  const [starting, setStarting] = useState(false);

  const [activity, setActivity] = useState<Detection[]>([]);
  const [activityTotal, setActivityTotal] = useState(0);
  const [activityPage, setActivityPage] = useState(0);
  const [quarantine, setQuarantine] = useState<QuarantineItem[]>([]);
  const [trusted, setTrusted] = useState<AllowedItem[]>([]);

  const [kind, setKind] = useState<ScanKind>("quick");
  const [target, setTarget] = useState("");
  const [scanning, setScanning] = useState(false);
  const [progress, setProgress] = useState<Progress | null>(null);
  const [result, setResult] = useState<{ res: ScanResult; report: Report | null; label: string; at: Date; kind: ScanKind } | null>(null);
  const [lastScan, setLastScan] = useState<LastScan | null>(loadLastScan);

  const [toasts, setToasts] = useState<{ id: number; text: string; bad?: boolean }[]>([]);
  const toast = useCallback((text: string, bad = false) => {
    const id = Date.now() + Math.random();
    setToasts((t) => [...t, { id, text, bad }]);
    setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), 4000);
  }, []);

  // ── Data ────────────────────────────────────────────────────────────────
  const refreshStatus = useCallback(async () => {
    try { setStatus(await api.status()); setOnline(true); }
    catch { setOnline(false); }
  }, []);
  const refreshActivity = useCallback(async () => {
    try {
      const p = await api.detections(0, PAGE_SIZE);
      setActivity(p.items); setActivityTotal(p.total); setActivityPage(0);
    } catch { /* shown as offline */ }
  }, []);
  const refreshQuarantine = useCallback(async () => {
    try { setQuarantine(await api.quarantine()); } catch { /* offline */ }
  }, []);
  const refreshTrusted = useCallback(async () => {
    try { setTrusted(await api.allowed()); } catch { /* offline */ }
  }, []);
  const refreshAll = useCallback(() => {
    refreshStatus(); refreshActivity(); refreshQuarantine(); refreshTrusted();
  }, [refreshStatus, refreshActivity, refreshQuarantine, refreshTrusted]);

  useEffect(() => {
    refreshAll();
    const a = setInterval(refreshStatus, 4000);
    const b = setInterval(() => { refreshActivity(); refreshQuarantine(); }, 15000);
    return () => { clearInterval(a); clearInterval(b); };
  }, [refreshAll, refreshStatus, refreshActivity, refreshQuarantine]);

  const wasOnline = useRef(online);
  useEffect(() => {
    if (online && wasOnline.current === false) refreshAll();
    wasOnline.current = online;
  }, [online, refreshAll]);

  const loadMoreActivity = async () => {
    try {
      const p = await api.detections(activityPage + 1, PAGE_SIZE);
      setActivity((a) => [...a, ...p.items]); setActivityTotal(p.total); setActivityPage(activityPage + 1);
    } catch { toast("Couldn't load more activity.", true); }
  };

  // ── Protection ──────────────────────────────────────────────────────────
  const protectionOn = status?.protection_enabled ?? true;
  const setProtection = async (on: boolean) => {
    try {
      await api.setProtection(on);
      await refreshStatus();
      toast(on ? "Real-time protection is on." : "Real-time protection is off. Turn it back on soon.");
    } catch { toast("Couldn't change real-time protection. Try again.", true); }
  };
  const startProtection = async () => {
    setStarting(true);
    try {
      await startService();
      for (let i = 0; i < 20; i++) {
        await new Promise((r) => setTimeout(r, 500));
        try { await api.status(); break; } catch { /* still starting */ }
      }
      await refreshStatus();
    } catch (e) { toast(String(e), true); }
    finally { setStarting(false); }
  };

  // ── Scanning ────────────────────────────────────────────────────────────
  const poll = useRef<ReturnType<typeof setInterval> | null>(null);
  const stopPolling = () => { if (poll.current) clearInterval(poll.current); poll.current = null; };
  useEffect(() => stopPolling, []);

  const scanLabel = (k: ScanKind, t: string) =>
    k === "quick" ? "Quick scan" : k === "full" ? "Full scan" : `Scan of “${fileName(t.trim()) || t}”`;

  const runScan = async (k: ScanKind, path = target) => {
    if (k === "custom" && !path.trim()) { toast("Choose a folder or file to scan first.", true); return; }
    const label = scanLabel(k, path);
    setKind(k); setView("scan"); setScanning(true); setProgress(null); setResult(null);
    stopPolling();
    poll.current = setInterval(async () => {
      try { setProgress(await api.progress()); } catch { /* keep last */ }
    }, 400);
    try {
      const res = await api.scan(k === "quick" ? "__QUICK__" : k === "full" ? "__FULL__" : path.trim());
      const report = await api.report().catch(() => null);
      const at = new Date();
      setResult({ res, report, label, at, kind: k });
      const ls: LastScan = { at: at.toISOString(), label, files: res.files_scanned, threats: res.threats_found, cancelled: res.cancelled };
      setLastScan(ls);
      try { localStorage.setItem("lastScan", JSON.stringify(ls)); } catch { /* not saved */ }
      refreshActivity(); refreshQuarantine();
    } catch (e) {
      const msg = String(e instanceof Error ? e.message : e);
      toast(/already running/i.test(msg) ? "A scan is already running."
        : /not exist|not found|bad path|400/i.test(msg) ? "That folder or file couldn't be found."
        : "The scan couldn't start. Make sure protection is running.", true);
    } finally {
      stopPolling(); setScanning(false); setProgress(null);
    }
  };
  const stopScan = async () => { try { await api.cancel(); } catch { /* ignore */ } };

  const browse = async (what: "folder" | "file") => {
    try {
      const p = await pickPath(what);
      if (p) { setTarget(p); setKind("custom"); }
    } catch { toast("Couldn't open the file picker.", true); }
  };

  // ── Saving a scan report ───────────────────────────────────────────────
  const saveReport = async () => {
    if (!result?.report) return;
    const kindName = result.kind === "quick" ? "quick scan" : result.kind === "full" ? "full scan" : "custom scan";
    const stamp = `${result.at.getFullYear()}-${String(result.at.getMonth() + 1).padStart(2, "0")}-${String(result.at.getDate()).padStart(2, "0")} ${String(result.at.getHours()).padStart(2, "0")}.${String(result.at.getMinutes()).padStart(2, "0")}`;
    let lastFolder: string | undefined;
    try { lastFolder = localStorage.getItem("reportFolder") ?? undefined; } catch { /* none */ }
    try {
      const saved = await saveTextFile(`RustShield ${kindName} report ${stamp}.txt`, reportText(result.report, result.label, result.at), lastFolder);
      if (!saved) return; // cancelled
      if (inDesktopApp()) {
        const folder = saved.replace(/[\\/][^\\/]*$/, "");
        try { localStorage.setItem("reportFolder", folder); } catch { /* not remembered */ }
        toast(`Report saved to ${friendlyPlace(folder)}.`);
      } else toast("Report downloaded.");
    } catch { toast("The report couldn't be saved there. Try another folder.", true); }
  };

  // ── Quarantine & trusted files ─────────────────────────────────────────
  const [restoring, setRestoring] = useState<QuarantineItem | null>(null);
  const [trustAfterRestore, setTrustAfterRestore] = useState(false);
  const doRestore = async () => {
    const item = restoring; if (!item) return;
    setRestoring(null);
    try {
      const r = await api.restore(item.id, trustAfterRestore);
      if (r.success) {
        toast(`${fileName(item.original_path)} was put back where it was.`);
        refreshQuarantine(); refreshTrusted();
      } else toast(/exist/i.test(r.message ?? "") ? "A file with that name is already there, so it wasn't replaced." : "The file couldn't be restored.", true);
    } catch { toast("The file couldn't be restored.", true); }
  };

  const [deleting, setDeleting] = useState<QuarantineItem | null>(null);
  const doDelete = async () => {
    const item = deleting; if (!item) return;
    setDeleting(null);
    try {
      await api.remove(item.id);
      toast(`${fileName(item.original_path)} was deleted from your PC.`);
      refreshQuarantine();
    } catch { toast("The file couldn't be deleted. Try again.", true); }
  };

  const [trusting, setTrusting] = useState<Detection | null>(null);
  const doTrust = async () => {
    const d = trusting; if (!d) return;
    setTrusting(null);
    try {
      await api.allow({ sha256: d.sha256, file_path: d.file_path, file_name: fileName(d.file_path), reason: "Trusted from Activity" });
      toast(`RustShield will no longer flag ${fileName(d.file_path)}.`);
      refreshTrusted();
    } catch { toast("Couldn't trust that file. Try again.", true); }
  };
  const untrust = async (item: AllowedItem) => {
    try { await api.disallow(item.id); toast(`${item.file_name} will be checked again.`); refreshTrusted(); }
    catch { toast("Couldn't change that. Try again.", true); }
  };

  // ── Overall state ──────────────────────────────────────────────────────
  const tone: Tone = online === null ? "idle" : !online ? "bad" : !protectionOn ? "warn" : "good";
  const stateLabel = { idle: "Checking…", bad: "Not protected", warn: "Partly protected", good: "Protected" }[tone];

  const nav: { id: View; label: string; icon: string | string[]; count?: number; live?: boolean }[] = [
    { id: "home", label: "Home", icon: P.home },
    { id: "scan", label: "Scan", icon: P.search, live: scanning },
    { id: "activity", label: "Activity", icon: P.clock },
    { id: "quarantine", label: "Quarantine", icon: P.lock, count: quarantine.length },
    { id: "trusted", label: "Trusted files", icon: P.heart },
  ];

  return (
    <div className="app">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark"><Icon d={P.shield} size={18} stroke={2.2} /></div>
          <div className="brand-name">RustShield</div>
        </div>
        <nav className="nav" aria-label="Main">
          {nav.map((n) => (
            <button key={n.id} className={`nav-item${view === n.id ? " active" : ""}`} onClick={() => setView(n.id)} aria-current={view === n.id ? "page" : undefined}>
              <Icon d={n.icon} />
              {n.label}
              {n.live ? <span className="nav-live" title="Scan in progress" /> : n.count ? <span className="nav-count">{n.count}</span> : null}
            </button>
          ))}
        </nav>
        <div className="sidebar-foot">
          <div className="foot-state"><span className={`dot ${tone}`} />{stateLabel}</div>
          <div className="foot-version">
            Version {VERSION}
            {inDesktopApp() && (
              <button className="foot-update" onClick={() => checkForUpdates().catch(() => {})}>Check for updates</button>
            )}
          </div>
        </div>
      </aside>

      <main className="main">
        {view === "home" && (
          <HomeView
            tone={tone} online={online} protectionOn={protectionOn} starting={starting} status={status}
            lastScan={lastScan} scanning={scanning} activity={activity} quarantineCount={quarantine.length}
            onStart={startProtection} onProtection={setProtection} onQuickScan={() => runScan("quick")}
            go={setView}
          />
        )}
        {view === "scan" && (
          <ScanView
            kind={kind} setKind={setKind} target={target} setTarget={setTarget} online={!!online}
            scanning={scanning} progress={progress} result={result} status={status}
            onRun={() => runScan(kind)} onStop={stopScan} onBrowse={browse}
            onSaveReport={saveReport}
            go={setView}
          />
        )}
        {view === "activity" && (
          <ActivityView items={activity} total={activityTotal} onMore={loadMoreActivity} onTrust={setTrusting} trusted={trusted} />
        )}
        {view === "quarantine" && (
          <QuarantineView items={quarantine} onRestore={(q) => { setTrustAfterRestore(false); setRestoring(q); }} onDelete={setDeleting} />
        )}
        {view === "trusted" && <TrustedView items={trusted} onRemove={untrust} />}
      </main>

      {restoring && (
        <Dialog onClose={() => setRestoring(null)}>
          <div className="row-icon warn"><Icon d={P.alert} /></div>
          <h2>Restore {fileName(restoring.original_path)}?</h2>
          <p>
            RustShield blocked this file because it looks like a <b>{threatInfo(restoring.threat_name).name.toLowerCase()}</b>.{" "}
            {threatInfo(restoring.threat_name).about} Only restore it if you're sure it's safe.
          </p>
          <label className="check">
            <input type="checkbox" checked={trustAfterRestore} onChange={(e) => setTrustAfterRestore(e.target.checked)} />
            <span>Trust this file so RustShield doesn't block it again</span>
          </label>
          <div className="dialog-actions">
            <button className="btn" onClick={() => setRestoring(null)} autoFocus>Keep it blocked</button>
            <button className="btn danger" onClick={doRestore}>Restore file</button>
          </div>
        </Dialog>
      )}

      {deleting && (
        <Dialog onClose={() => setDeleting(null)}>
          <div className="row-icon bad"><Icon d={P.trash} /></div>
          <h2>Delete {fileName(deleting.original_path)}?</h2>
          <p>
            This permanently removes the file from your PC. You won't be able to get it back.
          </p>
          <div className="dialog-actions">
            <button className="btn" onClick={() => setDeleting(null)} autoFocus>Keep it</button>
            <button className="btn danger" onClick={doDelete}>Delete file</button>
          </div>
        </Dialog>
      )}

      {trusting && (
        <Dialog onClose={() => setTrusting(null)}>
          <div className="row-icon neutral"><Icon d={P.heart} /></div>
          <h2>Trust {fileName(trusting.file_path)}?</h2>
          <p>RustShield won't flag or block this file again. Only do this if you know where the file came from.</p>
          <div className="dialog-actions">
            <button className="btn" onClick={() => setTrusting(null)} autoFocus>Cancel</button>
            <button className="btn primary" onClick={doTrust}>Trust file</button>
          </div>
        </Dialog>
      )}

      <div className="toasts" aria-live="polite">
        {toasts.map((t) => (
          <div key={t.id} className={`toast${t.bad ? " bad" : ""}`}>
            <Icon d={t.bad ? P.alert : P.checkCircle} size={16} />{t.text}
          </div>
        ))}
      </div>
    </div>
  );
}

// ── Home ──────────────────────────────────────────────────────────────────
function HomeView(p: {
  tone: Tone; online: boolean | null; protectionOn: boolean; starting: boolean; status: Status | null;
  lastScan: LastScan | null; scanning: boolean; activity: Detection[]; quarantineCount: number;
  onStart: () => void; onProtection: (on: boolean) => void; onQuickScan: () => void; go: (v: View) => void;
}) {
  const [showPlaces, setShowPlaces] = useState(false);
  const places = (p.status?.watch_paths ?? []).map(placeLabel);
  const last = p.lastScan;
  const lastText = last
    ? last.cancelled ? `Last scan was stopped early, ${ago(new Date(last.at))}.`
      : last.threats ? `Last scan found ${plural(last.threats, "threat")}, ${ago(new Date(last.at))}.`
      : `Last scan found nothing harmful, ${ago(new Date(last.at))}.`
    : "You haven't run a scan yet.";

  const hero = {
    idle: { icon: P.shield, title: "Checking your protection…", text: "This only takes a moment.", action: null },
    bad: {
      icon: P.shieldOff, title: "Your PC isn't protected",
      text: inDesktopApp() ? "RustShield's protection isn't running, so files aren't being checked." : "RustShield's protection isn't running. Open the RustShield app to start it.",
      action: inDesktopApp() ? <button className="btn primary lg" onClick={p.onStart} disabled={p.starting}>{p.starting ? "Starting…" : "Start protection"}</button> : null,
    },
    warn: {
      icon: P.shieldAlert, title: "Real-time protection is off",
      text: "New files aren't checked as they arrive. Turn it back on to stay protected.",
      action: <button className="btn primary lg" onClick={() => p.onProtection(true)}>Turn on</button>,
    },
    good: {
      icon: P.shieldCheck, title: "You're protected",
      text: `RustShield is watching for threats. ${lastText}`,
      action: <button className="btn primary lg" onClick={p.onQuickScan} disabled={p.scanning}>{p.scanning ? "Scanning…" : "Quick scan"}</button>,
    },
  }[p.tone];

  const recent = p.activity.slice(0, 5);
  return (
    <div className="page">
      <section className={`hero ${p.tone}`}>
        <div className="hero-icon"><Icon d={hero.icon} size={36} stroke={1.7} /></div>
        <div className="hero-body">
          <div className="hero-title">{hero.title}</div>
          <div className="hero-text">{hero.text}</div>
        </div>
        {hero.action}
      </section>

      <div className="grid-3">
        <div className="card card-pad">
          <div className="card-title" style={{ justifyContent: "space-between" }}>
            <span style={{ display: "flex", gap: 9, alignItems: "center" }}><Icon d={P.zap} />Real-time protection</span>
            <Switch on={p.online === true && p.protectionOn} disabled={!p.online} label="Real-time protection" onChange={p.onProtection} />
          </div>
          <p className="card-text">Checks new files the moment they appear in your Downloads, Desktop and other places threats often arrive.</p>
          {places.length > 0 && (
            <>
              <button className="link" style={{ marginTop: 10 }} onClick={() => setShowPlaces((s) => !s)}>
                {showPlaces ? "Hide places" : `Watching ${plural(places.length, "place")}`}
              </button>
              {showPlaces && <p className="card-text">{places.join(" · ")}</p>}
            </>
          )}
        </div>

        <div className="card card-pad">
          <div className="card-title"><Icon d={P.search} />Last scan</div>
          {last ? (
            <>
              <p className="card-text">
                <span className={`pill ${last.cancelled ? "warn" : last.threats ? "bad" : "good"}`}>
                  {last.cancelled ? "Stopped early" : last.threats ? plural(last.threats, "threat") + " found" : "Nothing found"}
                </span>
              </p>
              <p className="card-text">{last.label}, {ago(new Date(last.at))}. {plural(last.files, "file")} checked.</p>
            </>
          ) : <p className="card-text">You haven't scanned yet. A quick scan takes a few minutes.</p>}
          <button className="link" style={{ marginTop: 10 }} onClick={() => p.go("scan")}>Scan options</button>
        </div>

        <div className="card card-pad">
          <div className="card-title"><Icon d={P.lock} />Quarantine</div>
          <p className="card-text">
            {p.quarantineCount
              ? `${plural(p.quarantineCount, "harmful file")} locked away where ${p.quarantineCount === 1 ? "it" : "they"} can't do any harm.`
              : "Nothing in quarantine. Harmful files RustShield finds are locked away here."}
          </p>
          <button className="link" style={{ marginTop: 10 }} onClick={() => p.go("quarantine")}>Open quarantine</button>
        </div>
      </div>

      <section className="card">
        <div className="section-head">
          <h2>Recent activity</h2>
          {recent.length > 0 && <button className="link" onClick={() => p.go("activity")}>See all</button>}
        </div>
        {recent.length === 0
          ? <Empty icon={P.shieldCheck} title="All clear" text="RustShield hasn't found anything harmful." />
          : <div className="list">{recent.map((d, i) => <ActivityRow key={i} d={d} />)}</div>}
      </section>
    </div>
  );
}

function ActivityRow({ d, action }: { d: Detection; action?: ReactNode }) {
  const v = verdictView(d.verdict);
  return (
    <div className="row">
      <div className={`row-icon ${v.tone}`}><Icon d={v.icon} /></div>
      <div className="row-main">
        <div className="row-title" title={d.file_path}>{fileName(d.file_path)}</div>
        <div className="row-sub">{v.tone === "bad" ? "Moved to quarantine" : "Looks unusual"} · {folderOf(d.file_path)}</div>
      </div>
      <div className="row-side">
        <span className={`pill ${v.tone}`}>{v.label}</span>
        {action}
        <span className="row-time">{when(d.timestamp)}</span>
      </div>
    </div>
  );
}

// ── Scan ──────────────────────────────────────────────────────────────────
function ScanView(p: {
  kind: ScanKind; setKind: (k: ScanKind) => void; target: string; setTarget: (t: string) => void; online: boolean;
  scanning: boolean; progress: Progress | null; result: { res: ScanResult; report: Report | null; label: string; at: Date; kind: ScanKind } | null;
  status: Status | null; onRun: () => void; onStop: () => void; onBrowse: (w: "folder" | "file") => void;
  onSaveReport: () => void; go: (v: View) => void;
}) {
  const drives = p.status?.drives ?? [];
  const options: { id: ScanKind; title: string; text: string; time: string; icon: string | string[] }[] = [
    { id: "quick", title: "Quick scan", icon: P.zap, text: "Checks the places threats usually hide, plus the apps running right now.", time: "Usually a few minutes" },
    { id: "full", title: "Full scan", icon: P.drive, text: `Checks every file on ${drives.length > 1 ? `all ${drives.length} drives` : "your PC"}. Best if you think something is wrong.`, time: "Can take an hour or more" },
    { id: "custom", title: "Custom scan", icon: P.folder, text: "Choose a folder, USB drive or single file to check.", time: "Depends on what you pick" },
  ];
  const cta = p.kind === "quick" ? "Start quick scan" : p.kind === "full" ? "Start full scan" : "Scan now";

  return (
    <div className="page">
      <div className="page-head">
        <h1>Scan</h1>
        <p>Check your PC for threats. You can keep using your PC while a scan runs.</p>
      </div>

      {p.scanning ? <LiveScan progress={p.progress} kind={p.kind} onStop={p.onStop} /> : (
        <>
          {p.result && <ScanResultCard {...p.result} onSave={p.onSaveReport} go={p.go} />}

          <div className="options" role="radiogroup" aria-label="Type of scan">
            {options.map((o) => (
              <button key={o.id} role="radio" aria-checked={p.kind === o.id} className={`option${p.kind === o.id ? " on" : ""}`} onClick={() => p.setKind(o.id)}>
                <div className="option-icon"><Icon d={o.icon} size={20} /></div>
                <div className="option-title">{o.title}</div>
                <div className="option-text">{o.text}</div>
                <div className="option-time">{o.time}</div>
              </button>
            ))}
          </div>

          {p.kind === "custom" && (
            <div className="card picker">
              <div className="row-icon neutral"><Icon d={p.target ? P.folder : P.search} /></div>
              <div className="picker-path">
                {inDesktopApp() ? (
                  p.target ? (
                    <>
                      <div className="row-title">{fileName(p.target)}</div>
                      <div className="row-sub">{p.target}</div>
                    </>
                  ) : <div className="row-sub" style={{ whiteSpace: "normal" }}>Nothing chosen yet. Pick a folder or a single file.</div>
                ) : (
                  <input className="text-input" placeholder="Paste the location of a folder or file, e.g. C:\Users\you\Downloads" value={p.target} onChange={(e) => p.setTarget(e.target.value)} aria-label="Folder or file to scan" />
                )}
              </div>
              {inDesktopApp() && (
                <div className="row-side">
                  <button className="btn sm" onClick={() => p.onBrowse("folder")}><Icon d={P.folder} size={16} />Choose folder</button>
                  <button className="btn sm" onClick={() => p.onBrowse("file")}><Icon d={P.file} size={16} />Choose file</button>
                </div>
              )}
            </div>
          )}

          <div className="scan-actions">
            <button className="btn primary lg" onClick={p.onRun} disabled={!p.online || (p.kind === "custom" && !p.target.trim())}>
              <Icon d={P.search} />{p.online ? cta : "Protection isn't running"}
            </button>
          </div>
        </>
      )}
    </div>
  );
}

function LiveScan({ progress, kind, onStop }: { progress: Progress | null; kind: ScanKind; onStop: () => void }) {
  const [stopping, setStopping] = useState(false);
  const pr = progress;
  const processes = pr?.phase === "processes";
  const multi = !!pr && pr.total_roots > 1 && !processes;
  const pct = multi ? Math.min(100, Math.max(4, ((pr!.current_root_index - 1) / pr!.total_roots) * 100)) : null;
  const where = !pr || !pr.active ? "Getting ready…"
    : processes ? "Checking apps that are running now"
    : pr.current_root ? `Checking ${placeLabel(pr.current_root)}${multi ? ` (${pr.current_root_index} of ${pr.total_roots})` : ""}`
    : "Checking files…";
  const now = pr?.current_file ? fileName(pr.current_file) : "";
  return (
    <section className="card live" aria-live="polite">
      <div className="live-head">
        <div className="spinner" />
        <div style={{ flex: 1 }}>
          <div className="live-title">{kind === "quick" ? "Quick scan" : kind === "full" ? "Full scan" : "Custom scan"} in progress</div>
          <div className="card-text" style={{ marginTop: 2 }}>{where}</div>
        </div>
        <button className="btn danger-ghost" onClick={() => { setStopping(true); onStop(); }} disabled={stopping}>
          <Icon d={P.x} size={16} />{stopping ? "Stopping…" : "Stop scan"}
        </button>
      </div>
      <div className="bar"><div className={`bar-fill${pct === null ? " indeterminate" : ""}`} style={pct === null ? undefined : { width: `${pct}%` }} /></div>
      <div className="stats">
        <div className="stat"><div className="stat-value">{(pr?.files_scanned ?? 0).toLocaleString()}</div><div className="stat-label">Files checked</div></div>
        <div className={`stat${pr?.threats_found ? " bad" : ""}`}><div className="stat-value">{pr?.threats_found ?? 0}</div><div className="stat-label">Threats found</div></div>
        <div className="stat"><div className="stat-value">{pr?.elapsed_secs ? duration(pr.elapsed_secs) : "0 sec"}</div><div className="stat-label">Time so far</div></div>
      </div>
      {now && <div className="now-file" title={pr?.current_file}>Now checking: {now}</div>}
    </section>
  );
}

function ScanResultCard({ res, report, label, onSave, go }: { res: ScanResult; report: Report | null; label: string; at: Date; onSave: () => void; go: (v: View) => void }) {
  const blocked = report?.detections.filter((d) => d.verdict === "malicious").length ?? res.threats_found;
  const review = report?.detections.filter((d) => d.verdict === "suspicious").length ?? 0;
  const checked = `${plural(res.files_scanned, "file")} checked${report && !res.cancelled ? ` in ${duration(report.duration_secs)}` : ""}`;
  const needs = (n: number) => `${plural(n, "file")} need${n === 1 ? "s" : ""} your review`;
  const found = [blocked && `${plural(blocked, "threat")} moved to quarantine`, review && needs(review)].filter(Boolean).join(" and ");
  const tone = res.cancelled || (!blocked && review) ? "warn" : blocked ? "bad" : "good";
  const title = res.cancelled ? "Scan stopped"
    : blocked ? `${plural(blocked, "threat")} found`
    : review ? needs(review)
    : "No threats found";
  const text = res.cancelled
    ? `${label} was stopped before it finished. ${checked}${found ? `, ${found}` : ", nothing harmful so far"}.`
    : blocked ? `${checked}. ${found[0].toUpperCase() + found.slice(1)}, so ${blocked === 1 ? "it" : "they"} can't harm your PC.`
    : review ? `${checked}. ${review === 1 ? "It looks" : "They look"} unusual but ${review === 1 ? "isn't a" : "aren't"} known threat${review === 1 ? "" : "s"}. Check ${review === 1 ? "it" : "them"} on the Activity page.`
    : `${checked}. Nothing harmful was found.`;
  return (
    <section className={`hero ${tone} result`}>
      <div className="hero-icon"><Icon d={tone === "good" ? P.shieldCheck : P.shieldAlert} size={32} /></div>
      <div className="hero-body">
        <div className="hero-title">{title}</div>
        <div className="hero-text">{text}</div>
      </div>
      <div className="result-actions">
        {blocked > 0 && <button className="btn" onClick={() => go("quarantine")}>View quarantine</button>}
        {review > 0 && <button className="btn" onClick={() => go("activity")}>Review files</button>}
        {report && <button className="btn" onClick={onSave}><Icon d={P.download} size={16} />Save report</button>}
      </div>
    </section>
  );
}

// ── Activity ──────────────────────────────────────────────────────────────
function ActivityView({ items, total, onMore, onTrust, trusted }: { items: Detection[]; total: number; onMore: () => void; onTrust: (d: Detection) => void; trusted: AllowedItem[] }) {
  const [filter, setFilter] = useState<"all" | "malicious" | "suspicious">("all");
  const shown = items.filter((d) => filter === "all" || d.verdict === filter);
  const isTrusted = (d: Detection) => trusted.some((t) => t.sha256?.toLowerCase() === d.sha256.toLowerCase() || t.file_path?.toLowerCase() === d.file_path.toLowerCase());
  return (
    <div className="page">
      <div className="page-head-row">
        <div className="page-head">
          <h1>Activity</h1>
          <p>Everything RustShield has found, newest first.</p>
        </div>
        <div className="chips" role="group" aria-label="Filter">
          {([["all", "All"], ["malicious", "Blocked"], ["suspicious", "Needs review"]] as const).map(([id, label]) => (
            <button key={id} className={`chip${filter === id ? " on" : ""}`} onClick={() => setFilter(id)}>{label}</button>
          ))}
        </div>
      </div>
      <div className="hint">
        <Icon d={P.info} size={18} />
        <span><b>Blocked</b> files were harmful and are now in quarantine. <b>Needs review</b> files look unusual but aren't known threats. If you don't recognise one, delete it. If you do, you can trust it.</span>
      </div>
      <section className="card">
        {shown.length === 0
          ? <Empty icon={P.shieldCheck} title="Nothing to show" text={filter === "all" ? "RustShield hasn't found anything harmful." : "Nothing matches this filter."} />
          : <div className="list">
              {shown.map((d, i) => (
                <ActivityRow key={i} d={d} action={d.verdict === "suspicious" && (
                  isTrusted(d) ? <span className="pill neutral">Trusted</span>
                    : <button className="btn sm" onClick={() => onTrust(d)}>Trust</button>
                )} />
              ))}
            </div>}
      </section>
      {items.length < total && (
        <div style={{ textAlign: "center" }}>
          <button className="btn" onClick={onMore}><Icon d={P.chevron} size={16} />Show more</button>
        </div>
      )}
    </div>
  );
}

// ── Quarantine ────────────────────────────────────────────────────────────
function QuarantineView({ items, onRestore, onDelete }: { items: QuarantineItem[]; onRestore: (q: QuarantineItem) => void; onDelete: (q: QuarantineItem) => void }) {
  return (
    <div className="page">
      <div className="page-head">
        <h1>Quarantine</h1>
        <p>Harmful files RustShield has locked away. They can't open or run while they're here, so they can't harm your PC. Restore a file you know is safe, or delete it for good.</p>
      </div>
      <section className="card">
        {items.length === 0
          ? <Empty icon={P.shieldCheck} title="Quarantine is empty" text="When RustShield finds a harmful file, it locks it away here." />
          : <div className="list">
              {items.map((q) => {
                const t = threatInfo(q.threat_name);
                return (
                  <div className="row" key={q.id}>
                    <div className="row-icon bad"><Icon d={P.lock} /></div>
                    <div className="row-main">
                      <div className="row-title" title={q.original_path}>{fileName(q.original_path)}</div>
                      <div className="row-sub">From {folderOf(q.original_path) || "an unknown folder"}</div>
                    </div>
                    <div className="row-side">
                      <span className="pill bad" title={t.about}>{t.name}</span>
                      <span className="row-time">{when(q.quarantined_at)}</span>
                      <button className="btn sm" onClick={() => onRestore(q)}><Icon d={P.undo} size={15} />Restore</button>
                      <button className="btn sm danger-ghost" onClick={() => onDelete(q)} aria-label={`Delete ${fileName(q.original_path)}`}><Icon d={P.trash} size={15} />Delete</button>
                    </div>
                  </div>
                );
              })}
            </div>}
      </section>
    </div>
  );
}

// ── Trusted files ─────────────────────────────────────────────────────────
function TrustedView({ items, onRemove }: { items: AllowedItem[]; onRemove: (i: AllowedItem) => void }) {
  return (
    <div className="page">
      <div className="page-head">
        <h1>Trusted files</h1>
        <p>Files you've chosen to trust. RustShield won't flag or block them. Remove a file here to have it checked again.</p>
      </div>
      <section className="card">
        {items.length === 0
          ? <Empty icon={P.heart} title="No trusted files" text="When you restore or trust a file, it appears here." />
          : <div className="list">
              {items.map((t) => (
                <div className="row" key={t.id}>
                  <div className="row-icon good"><Icon d={P.check} /></div>
                  <div className="row-main">
                    <div className="row-title" title={t.file_path}>{t.file_name || (t.file_path ? fileName(t.file_path) : "Unnamed file")}</div>
                    <div className="row-sub">{t.file_path ? folderOf(t.file_path) : "Trusted by its contents"}</div>
                  </div>
                  <div className="row-side">
                    <span className="row-time">Added {when(t.added_at)}</span>
                    <button className="btn sm danger-ghost" onClick={() => onRemove(t)}>Stop trusting</button>
                  </div>
                </div>
              ))}
            </div>}
      </section>
    </div>
  );
}
