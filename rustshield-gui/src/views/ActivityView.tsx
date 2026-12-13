import { useState } from "react";
import type { AllowedItem, Detection } from "../api";
import { Icon, icons } from "../components/Icon";
import { DetectionRow, Empty, PageHead } from "../components/ui";

type Filter = "all" | "malicious" | "suspicious";

const FILTERS: [Filter, string][] = [
  ["all", "All"],
  ["malicious", "Blocked"],
  ["suspicious", "Needs review"],
];

/** Trusted by contents or by location; Windows paths ignore case. */
function isTrusted(detection: Detection, trusted: AllowedItem[]): boolean {
  const hash = detection.sha256.toLowerCase();
  const path = detection.file_path.toLowerCase();
  return trusted.some((item) => item.sha256?.toLowerCase() === hash || item.file_path?.toLowerCase() === path);
}

export function ActivityView({
  items,
  total,
  trusted,
  onMore,
  onTrust,
}: {
  items: Detection[];
  total: number;
  trusted: AllowedItem[];
  onMore: () => void;
  onTrust: (detection: Detection) => void;
}) {
  const [filter, setFilter] = useState<Filter>("all");
  const shown = items.filter((d) => filter === "all" || d.verdict === filter);

  const trustAction = (detection: Detection) => {
    if (detection.verdict !== "suspicious") return undefined;
    return isTrusted(detection, trusted) ? (
      <span className="pill neutral">Trusted</span>
    ) : (
      <button className="btn sm" onClick={() => onTrust(detection)}>
        Trust
      </button>
    );
  };

  return (
    <div className="page">
      <div className="page-head-row">
        <PageHead title="Activity">Everything RustShield has found, newest first.</PageHead>
        <div className="chips" role="group" aria-label="Filter">
          {FILTERS.map(([id, label]) => (
            <button key={id} className={`chip${filter === id ? " on" : ""}`} onClick={() => setFilter(id)}>
              {label}
            </button>
          ))}
        </div>
      </div>
      <div className="hint">
        <Icon d={icons.info} size={18} />
        <span>
          <b>Blocked</b> files were harmful and are now in quarantine. <b>Needs review</b> files look unusual but aren't
          known threats. If you don't recognise one, delete it. If you do, you can trust it.
        </span>
      </div>
      <section className="card">
        {shown.length === 0 ? (
          <Empty
            icon={icons.shieldCheck}
            title="Nothing to show"
            text={filter === "all" ? "RustShield hasn't found anything harmful." : "Nothing matches this filter."}
          />
        ) : (
          <div className="list">
            {shown.map((detection) => (
              <DetectionRow
                key={`${detection.timestamp}-${detection.file_path}`}
                detection={detection}
                action={trustAction(detection)}
              />
            ))}
          </div>
        )}
      </section>
      {items.length < total && (
        <div style={{ textAlign: "center" }}>
          <button className="btn" onClick={onMore}>
            <Icon d={icons.chevron} size={16} />
            Show more
          </button>
        </div>
      )}
    </div>
  );
}
