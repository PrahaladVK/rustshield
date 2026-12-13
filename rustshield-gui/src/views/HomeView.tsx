import { useState, type ReactNode } from "react";
import { inDesktopApp, type Detection, type Status } from "../api";
import { Icon, icons, type IconPath } from "../components/Icon";
import { DetectionRow, Empty, Switch } from "../components/ui";
import type { LastScan, Tone, View } from "../types";
import { ago, placeLabel, plural } from "../words";

interface Props {
  tone: Tone;
  online: boolean | null;
  protectionOn: boolean;
  starting: boolean;
  status: Status | null;
  lastScan: LastScan | null;
  scanning: boolean;
  activity: Detection[];
  quarantineCount: number;
  onStart: () => void;
  onProtection: (on: boolean) => void;
  onQuickScan: () => void;
  go: (view: View) => void;
}

function lastScanSentence(last: LastScan | null): string {
  if (!last) return "You haven't run a scan yet.";
  const at = ago(new Date(last.at));
  if (last.cancelled) return `Last scan was stopped early, ${at}.`;
  if (last.threats) return `Last scan found ${plural(last.threats, "threat")}, ${at}.`;
  return `Last scan found nothing harmful, ${at}.`;
}

function Hero({ props }: { props: Props }) {
  const content: Record<Tone, { icon: IconPath; title: string; text: string; action: ReactNode }> = {
    idle: { icon: icons.shield, title: "Checking your protection…", text: "This only takes a moment.", action: null },
    bad: {
      icon: icons.shieldOff,
      title: "Your PC isn't protected",
      text: inDesktopApp()
        ? "RustShield's protection isn't running, so files aren't being checked."
        : "RustShield's protection isn't running. Open the RustShield app to start it.",
      action: inDesktopApp() ? (
        <button className="btn primary lg" onClick={props.onStart} disabled={props.starting}>
          {props.starting ? "Starting…" : "Start protection"}
        </button>
      ) : null,
    },
    warn: {
      icon: icons.shieldAlert,
      title: "Real-time protection is off",
      text: "New files aren't checked as they arrive. Turn it back on to stay protected.",
      action: (
        <button className="btn primary lg" onClick={() => props.onProtection(true)}>
          Turn on
        </button>
      ),
    },
    good: {
      icon: icons.shieldCheck,
      title: "You're protected",
      text: `RustShield is watching for threats. ${lastScanSentence(props.lastScan)}`,
      action: (
        <button className="btn primary lg" onClick={props.onQuickScan} disabled={props.scanning}>
          {props.scanning ? "Scanning…" : "Quick scan"}
        </button>
      ),
    },
  };
  const hero = content[props.tone];
  return (
    <section className={`hero ${props.tone}`}>
      <div className="hero-icon">
        <Icon d={hero.icon} size={36} stroke={1.7} />
      </div>
      <div className="hero-body">
        <div className="hero-title">{hero.title}</div>
        <div className="hero-text">{hero.text}</div>
      </div>
      {hero.action}
    </section>
  );
}

function ProtectionCard({ online, protectionOn, status, onProtection }: Props) {
  const [showPlaces, setShowPlaces] = useState(false);
  const places = (status?.watch_paths ?? []).map(placeLabel);
  return (
    <div className="card card-pad">
      <div className="card-title" style={{ justifyContent: "space-between" }}>
        <span style={{ display: "flex", gap: 9, alignItems: "center" }}>
          <Icon d={icons.zap} />
          Real-time protection
        </span>
        <Switch
          on={online === true && protectionOn}
          disabled={!online}
          label="Real-time protection"
          onChange={onProtection}
        />
      </div>
      <p className="card-text">
        Checks new files the moment they appear in your Downloads, Desktop and other places threats often arrive.
      </p>
      {places.length > 0 && (
        <>
          <button className="link" style={{ marginTop: 10 }} onClick={() => setShowPlaces((shown) => !shown)}>
            {showPlaces ? "Hide places" : `Watching ${plural(places.length, "place")}`}
          </button>
          {showPlaces && <p className="card-text">{places.join(" · ")}</p>}
        </>
      )}
    </div>
  );
}

function LastScanCard({ lastScan: last, go }: Props) {
  const tone = last?.cancelled ? "warn" : last?.threats ? "bad" : "good";
  const summary = last?.cancelled
    ? "Stopped early"
    : last?.threats
      ? `${plural(last.threats, "threat")} found`
      : "Nothing found";
  return (
    <div className="card card-pad">
      <div className="card-title">
        <Icon d={icons.search} />
        Last scan
      </div>
      {last ? (
        <>
          <p className="card-text">
            <span className={`pill ${tone}`}>{summary}</span>
          </p>
          <p className="card-text">
            {last.label}, {ago(new Date(last.at))}. {plural(last.files, "file")} checked.
          </p>
        </>
      ) : (
        <p className="card-text">You haven't scanned yet. A quick scan takes a few minutes.</p>
      )}
      <button className="link" style={{ marginTop: 10 }} onClick={() => go("scan")}>
        Scan options
      </button>
    </div>
  );
}

function QuarantineCard({ quarantineCount: count, go }: Props) {
  return (
    <div className="card card-pad">
      <div className="card-title">
        <Icon d={icons.lock} />
        Quarantine
      </div>
      <p className="card-text">
        {count
          ? `${plural(count, "harmful file")} locked away where ${count === 1 ? "it" : "they"} can't do any harm.`
          : "Nothing in quarantine. Harmful files RustShield finds are locked away here."}
      </p>
      <button className="link" style={{ marginTop: 10 }} onClick={() => go("quarantine")}>
        Open quarantine
      </button>
    </div>
  );
}

export function HomeView(props: Props) {
  const recent = props.activity.slice(0, 5);
  return (
    <div className="page">
      <Hero props={props} />
      <div className="grid-3">
        <ProtectionCard {...props} />
        <LastScanCard {...props} />
        <QuarantineCard {...props} />
      </div>
      <section className="card">
        <div className="section-head">
          <h2>Recent activity</h2>
          {recent.length > 0 && (
            <button className="link" onClick={() => props.go("activity")}>
              See all
            </button>
          )}
        </div>
        {recent.length === 0 ? (
          <Empty icon={icons.shieldCheck} title="All clear" text="RustShield hasn't found anything harmful." />
        ) : (
          <div className="list">
            {recent.map((detection) => (
              <DetectionRow key={`${detection.timestamp}-${detection.file_path}`} detection={detection} />
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
