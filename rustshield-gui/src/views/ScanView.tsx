import { useState } from "react";
import { inDesktopApp, type Progress, type Status } from "../api";
import { Icon, icons, type IconPath } from "../components/Icon";
import { PageHead } from "../components/ui";
import { SCAN_NAMES, type FinishedScan, type ScanKind, type View } from "../types";
import { duration, fileName, placeLabel, plural } from "../words";

interface Props {
  kind: ScanKind;
  setKind: (kind: ScanKind) => void;
  target: string;
  setTarget: (target: string) => void;
  online: boolean;
  scanning: boolean;
  progress: Progress | null;
  result: FinishedScan | null;
  status: Status | null;
  onRun: () => void;
  onStop: () => void;
  onBrowse: (what: "folder" | "file") => void;
  onSaveReport: () => void;
  go: (view: View) => void;
}

const START_LABELS: Record<ScanKind, string> = {
  quick: "Start quick scan",
  full: "Start full scan",
  custom: "Scan now",
};

function scanOptions(driveCount: number): { id: ScanKind; text: string; time: string; icon: IconPath }[] {
  const everywhere = driveCount > 1 ? `all ${driveCount} drives` : "your PC";
  return [
    {
      id: "quick",
      icon: icons.zap,
      text: "Checks the places threats usually hide, plus the apps running right now.",
      time: "Usually a few minutes",
    },
    {
      id: "full",
      icon: icons.drive,
      text: `Checks every file on ${everywhere}. Best if you think something is wrong.`,
      time: "Can take an hour or more",
    },
    {
      id: "custom",
      icon: icons.folder,
      text: "Choose a folder, USB drive or single file to check.",
      time: "Depends on what you pick",
    },
  ];
}

function TargetPicker({ target, setTarget, onBrowse }: Pick<Props, "target" | "setTarget" | "onBrowse">) {
  // The browser preview has no file picker, so the path is typed in instead.
  const chosen = inDesktopApp() ? (
    target ? (
      <>
        <div className="row-title">{fileName(target)}</div>
        <div className="row-sub">{target}</div>
      </>
    ) : (
      <div className="row-sub" style={{ whiteSpace: "normal" }}>
        Nothing chosen yet. Pick a folder or a single file.
      </div>
    )
  ) : (
    <input
      className="text-input"
      placeholder="Paste the location of a folder or file, e.g. C:\Users\you\Downloads"
      value={target}
      onChange={(e) => setTarget(e.target.value)}
      aria-label="Folder or file to scan"
    />
  );
  return (
    <div className="card picker">
      <div className="row-icon neutral">
        <Icon d={target ? icons.folder : icons.search} />
      </div>
      <div className="picker-path">{chosen}</div>
      {inDesktopApp() && (
        <div className="row-side">
          <button className="btn sm" onClick={() => onBrowse("folder")}>
            <Icon d={icons.folder} size={16} />
            Choose folder
          </button>
          <button className="btn sm" onClick={() => onBrowse("file")}>
            <Icon d={icons.file} size={16} />
            Choose file
          </button>
        </div>
      )}
    </div>
  );
}

export function ScanView(props: Props) {
  const { kind, online, target } = props;
  return (
    <div className="page">
      <PageHead title="Scan">Check your PC for threats. You can keep using your PC while a scan runs.</PageHead>

      {props.scanning ? (
        <LiveScan progress={props.progress} kind={kind} onStop={props.onStop} />
      ) : (
        <>
          {props.result && <ScanResultCard scan={props.result} onSave={props.onSaveReport} go={props.go} />}

          <div className="options" role="radiogroup" aria-label="Type of scan">
            {scanOptions(props.status?.drives.length ?? 0).map((option) => (
              <button
                key={option.id}
                role="radio"
                aria-checked={kind === option.id}
                className={`option${kind === option.id ? " on" : ""}`}
                onClick={() => props.setKind(option.id)}
              >
                <div className="option-icon">
                  <Icon d={option.icon} size={20} />
                </div>
                <div className="option-title">{SCAN_NAMES[option.id]}</div>
                <div className="option-text">{option.text}</div>
                <div className="option-time">{option.time}</div>
              </button>
            ))}
          </div>

          {kind === "custom" && <TargetPicker {...props} />}

          <div className="scan-actions">
            <button
              className="btn primary lg"
              onClick={props.onRun}
              disabled={!online || (kind === "custom" && !target.trim())}
            >
              <Icon d={icons.search} />
              {online ? START_LABELS[kind] : "Protection isn't running"}
            </button>
          </div>
        </>
      )}
    </div>
  );
}

function whereText(progress: Progress | null, checkingProcesses: boolean, multipleRoots: boolean): string {
  if (!progress || !progress.active) return "Getting ready…";
  if (checkingProcesses) return "Checking apps that are running now";
  if (!progress.current_root) return "Checking files…";
  const count = multipleRoots ? ` (${progress.current_root_index} of ${progress.total_roots})` : "";
  return `Checking ${placeLabel(progress.current_root)}${count}`;
}

function LiveScan({ progress, kind, onStop }: { progress: Progress | null; kind: ScanKind; onStop: () => void }) {
  const [stopping, setStopping] = useState(false);
  const checkingProcesses = progress?.phase === "processes";
  const multipleRoots = !!progress && progress.total_roots > 1 && !checkingProcesses;
  // Progress is only known per folder or drive; with one root the bar just moves.
  const percent = multipleRoots
    ? Math.min(100, Math.max(4, ((progress.current_root_index - 1) / progress.total_roots) * 100))
    : null;
  const currentFile = progress?.current_file ? fileName(progress.current_file) : "";
  const stop = () => {
    setStopping(true);
    onStop();
  };

  return (
    <section className="card live" aria-live="polite">
      <div className="live-head">
        <div className="spinner" />
        <div style={{ flex: 1 }}>
          <div className="live-title">{SCAN_NAMES[kind]} in progress</div>
          <div className="card-text" style={{ marginTop: 2 }}>
            {whereText(progress, checkingProcesses, multipleRoots)}
          </div>
        </div>
        <button className="btn danger-ghost" onClick={stop} disabled={stopping}>
          <Icon d={icons.x} size={16} />
          {stopping ? "Stopping…" : "Stop scan"}
        </button>
      </div>
      <div className="bar">
        <div
          className={`bar-fill${percent === null ? " indeterminate" : ""}`}
          style={percent === null ? undefined : { width: `${percent}%` }}
        />
      </div>
      <div className="stats">
        <div className="stat">
          <div className="stat-value">{(progress?.files_scanned ?? 0).toLocaleString()}</div>
          <div className="stat-label">Files checked</div>
        </div>
        <div className={`stat${progress?.threats_found ? " bad" : ""}`}>
          <div className="stat-value">{progress?.threats_found ?? 0}</div>
          <div className="stat-label">Threats found</div>
        </div>
        <div className="stat">
          <div className="stat-value">{progress?.elapsed_secs ? duration(progress.elapsed_secs) : "0 sec"}</div>
          <div className="stat-label">Time so far</div>
        </div>
      </div>
      {currentFile && (
        <div className="now-file" title={progress?.current_file}>
          Now checking: {currentFile}
        </div>
      )}
    </section>
  );
}

const capitalise = (text: string) => text.charAt(0).toUpperCase() + text.slice(1);
const needReview = (n: number) => `${plural(n, "file")} need${n === 1 ? "s" : ""} your review`;

function resultSummary({ res, report, label }: FinishedScan) {
  const blocked = report?.detections.filter((d) => d.verdict === "malicious").length ?? res.threats_found;
  const review = report?.detections.filter((d) => d.verdict === "suspicious").length ?? 0;
  const timeTaken = report && !res.cancelled ? ` in ${duration(report.duration_secs)}` : "";
  const checked = `${plural(res.files_scanned, "file")} checked${timeTaken}`;
  const found = [blocked && `${plural(blocked, "threat")} moved to quarantine`, review && needReview(review)]
    .filter(Boolean)
    .join(" and ");
  const one = review === 1;

  if (res.cancelled) {
    return {
      tone: "warn",
      blocked,
      review,
      title: "Scan stopped",
      text: `${label} was stopped before it finished. ${checked}${found ? `, ${found}` : ", nothing harmful so far"}.`,
    } as const;
  }
  if (blocked) {
    return {
      tone: "bad",
      blocked,
      review,
      title: `${plural(blocked, "threat")} found`,
      text: `${checked}. ${capitalise(found)}, so ${blocked === 1 ? "it" : "they"} can't harm your PC.`,
    } as const;
  }
  if (review) {
    return {
      tone: "warn",
      blocked,
      review,
      title: needReview(review),
      text:
        `${checked}. ${one ? "It looks" : "They look"} unusual but ${one ? "isn't a" : "aren't"} ` +
        `known threat${one ? "" : "s"}. Check ${one ? "it" : "them"} on the Activity page.`,
    } as const;
  }
  return {
    tone: "good",
    blocked,
    review,
    title: "No threats found",
    text: `${checked}. Nothing harmful was found.`,
  } as const;
}

function ScanResultCard({ scan, onSave, go }: { scan: FinishedScan; onSave: () => void; go: (view: View) => void }) {
  const summary = resultSummary(scan);
  return (
    <section className={`hero ${summary.tone} result`}>
      <div className="hero-icon">
        <Icon d={summary.tone === "good" ? icons.shieldCheck : icons.shieldAlert} size={32} />
      </div>
      <div className="hero-body">
        <div className="hero-title">{summary.title}</div>
        <div className="hero-text">{summary.text}</div>
      </div>
      <div className="result-actions">
        {summary.blocked > 0 && (
          <button className="btn" onClick={() => go("quarantine")}>
            View quarantine
          </button>
        )}
        {summary.review > 0 && (
          <button className="btn" onClick={() => go("activity")}>
            Review files
          </button>
        )}
        {scan.report && (
          <button className="btn" onClick={onSave}>
            <Icon d={icons.download} size={16} />
            Save report
          </button>
        )}
      </div>
    </section>
  );
}
