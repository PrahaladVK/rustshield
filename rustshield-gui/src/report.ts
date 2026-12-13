// The plain-text scan report the user can save from the Scan page.

import { version } from "../package.json";
import type { Report } from "./api";
import type { ScanKind } from "./types";
import { duration, fileName, plural } from "./words";

export const APP_VERSION = version;

const pad2 = (n: number) => String(n).padStart(2, "0");

/** e.g. "RustShield quick scan report 2026-12-14 09.05.txt". Dots, not colons,
 *  because Windows doesn't allow colons in file names. */
export function reportFileName(kind: ScanKind, at: Date): string {
  const date = `${at.getFullYear()}-${pad2(at.getMonth() + 1)}-${pad2(at.getDate())}`;
  const time = `${pad2(at.getHours())}.${pad2(at.getMinutes())}`;
  return `RustShield ${kind} scan report ${date} ${time}.txt`;
}

function outcome(report: Report): string {
  if (report.cancelled) return "Stopped before finishing";
  return report.threats_found ? `${plural(report.threats_found, "threat")} found` : "No threats found";
}

export function reportText(report: Report, label: string, finished: Date): string {
  const started = new Date(finished.getTime() - report.duration_secs * 1000);
  const field = (name: string, value: string) => `${(name + ":").padEnd(16)}${value}`;
  const lines = [
    "RustShield scan report",
    "======================",
    "",
    field("Scan", label),
    field("Started", started.toLocaleString()),
    field("Finished", finished.toLocaleString()),
    field("Time taken", duration(report.duration_secs)),
    field("Result", outcome(report)),
    field("Files checked", report.files_scanned.toLocaleString()),
    "",
  ];

  if (report.detections.length) {
    lines.push("What was found", "--------------");
    report.detections.forEach((detection, i) => {
      const status =
        detection.verdict === "malicious"
          ? "Moved to quarantine"
          : "Needs review (looks unusual, but isn't a known threat)";
      lines.push(
        `${i + 1}. ${fileName(detection.file_path)}`,
        `   Location: ${detection.file_path}`,
        `   Status:   ${status}`,
        `   Found:    ${new Date(detection.timestamp).toLocaleString()}`,
        "",
      );
    });
  } else {
    lines.push("Nothing harmful was found.", "");
  }

  lines.push(`RustShield ${APP_VERSION}`);
  // Windows line endings, so the file reads correctly in Notepad.
  return lines.join("\r\n");
}
