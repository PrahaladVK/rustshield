import type { Report, ScanResult } from "./api";

export type View = "home" | "scan" | "activity" | "quarantine" | "trusted";
export type ScanKind = "quick" | "full" | "custom";
/** The overall state shown in the sidebar and on Home. */
export type Tone = "good" | "warn" | "bad" | "idle";

/** Kept between sessions so Home can say when the last scan ran. */
export interface LastScan {
  at: string;
  label: string;
  files: number;
  threats: number;
  cancelled: boolean;
}

/** A finished scan, shown on the Scan page until the next one starts. */
export interface FinishedScan {
  res: ScanResult;
  report: Report | null;
  label: string;
  at: Date;
  kind: ScanKind;
}

export const SCAN_NAMES: Record<ScanKind, string> = {
  quick: "Quick scan",
  full: "Full scan",
  custom: "Custom scan",
};
