import { useEffect, type ReactNode } from "react";
import type { Detection } from "../api";
import { fileName, folderOf, when } from "../words";
import { Icon, icons, type IconPath } from "./Icon";

export function Switch({
  on,
  onChange,
  label,
  disabled,
}: {
  on: boolean;
  onChange: (on: boolean) => void;
  label: string;
  disabled?: boolean;
}) {
  return (
    <button
      className={`switch${on ? " on" : ""}`}
      role="switch"
      aria-checked={on}
      aria-label={label}
      disabled={disabled}
      onClick={() => onChange(!on)}
    />
  );
}

/** A modal that closes on Escape or a click outside it. */
export function Dialog({ children, onClose }: { children: ReactNode; onClose: () => void }) {
  useEffect(() => {
    const closeOnEscape = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", closeOnEscape);
    return () => window.removeEventListener("keydown", closeOnEscape);
  }, [onClose]);
  return (
    <div className="backdrop" onClick={onClose}>
      <div className="dialog" role="dialog" aria-modal="true" onClick={(e) => e.stopPropagation()}>
        {children}
      </div>
    </div>
  );
}

/** A dialog asking the user to confirm one action. */
export function ConfirmDialog({
  icon,
  tone,
  title,
  children,
  cancelLabel,
  confirmLabel,
  danger,
  onCancel,
  onConfirm,
}: {
  icon: IconPath;
  tone: "warn" | "bad" | "neutral";
  title: string;
  children: ReactNode;
  cancelLabel: string;
  confirmLabel: string;
  danger?: boolean;
  onCancel: () => void;
  onConfirm: () => void;
}) {
  return (
    <Dialog onClose={onCancel}>
      <div className={`row-icon ${tone}`}>
        <Icon d={icon} />
      </div>
      <h2>{title}</h2>
      {children}
      <div className="dialog-actions">
        <button className="btn" onClick={onCancel} autoFocus>
          {cancelLabel}
        </button>
        <button className={`btn ${danger ? "danger" : "primary"}`} onClick={onConfirm}>
          {confirmLabel}
        </button>
      </div>
    </Dialog>
  );
}

export function Empty({ icon, title, text }: { icon: IconPath; title: string; text: string }) {
  return (
    <div className="empty">
      <div className="empty-icon">
        <Icon d={icon} size={28} />
      </div>
      <h3>{title}</h3>
      <p>{text}</p>
    </div>
  );
}

export function PageHead({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="page-head">
      <h1>{title}</h1>
      <p>{children}</p>
    </div>
  );
}

function verdictView(verdict: string): { tone: "bad" | "warn"; label: string; icon: IconPath } {
  return verdict === "malicious"
    ? { tone: "bad", label: "Blocked", icon: icons.shieldAlert }
    : { tone: "warn", label: "Needs review", icon: icons.alert };
}

export function DetectionRow({ detection, action }: { detection: Detection; action?: ReactNode }) {
  const verdict = verdictView(detection.verdict);
  return (
    <div className="row">
      <div className={`row-icon ${verdict.tone}`}>
        <Icon d={verdict.icon} />
      </div>
      <div className="row-main">
        <div className="row-title" title={detection.file_path}>
          {fileName(detection.file_path)}
        </div>
        <div className="row-sub">
          {verdict.tone === "bad" ? "Moved to quarantine" : "Looks unusual"} · {folderOf(detection.file_path)}
        </div>
      </div>
      <div className="row-side">
        <span className={`pill ${verdict.tone}`}>{verdict.label}</span>
        {action}
        <span className="row-time">{when(detection.timestamp)}</span>
      </div>
    </div>
  );
}
