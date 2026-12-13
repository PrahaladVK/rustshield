// Turns what the protection service reports into plain language.

export const fileName = (p: string) => p.split(/[/\\]/).filter(Boolean).pop() ?? p;

export function folderOf(p: string): string {
  const parts = p.split(/[/\\]/).filter(Boolean);
  parts.pop();
  return parts.length ? friendlyPlace(parts.join("\\")) : "";
}

/** "C:\Users\Asha\Downloads\setup" → "Downloads › setup" */
export function friendlyPlace(path: string): string {
  const parts = path.replace(/\//g, "\\").split("\\").filter(Boolean);
  if (parts.length === 1 && /^[a-z]:$/i.test(parts[0])) return `Drive ${parts[0].toUpperCase()}`;
  const known = ["Downloads", "Desktop", "Documents", "Pictures", "Music", "Videos"];
  const i = parts.findIndex((x) => known.includes(x));
  if (i >= 0) return parts.slice(i).join(" › ");
  const t = parts.findIndex((x) => x.toLowerCase() === "temp");
  if (t >= 0) return ["Temporary files", ...parts.slice(t + 1)].join(" › ");
  if (parts.some((x) => x.toLowerCase() === "startup")) return "Startup apps";
  if (parts[1]?.toLowerCase() === "programdata") return ["Shared app data", ...parts.slice(2)].join(" › ");
  return parts.length > 3 ? `${parts[0]} › … › ${parts.slice(-2).join(" › ")}` : parts.join(" › ");
}

/** What a monitored or scanned location is, in a few words. */
export function placeLabel(path: string): string {
  const parts = path.replace(/\//g, "\\").split("\\").filter(Boolean);
  const last = parts[parts.length - 1] ?? path;
  if (parts.length === 1 && /^[a-z]:$/i.test(last)) return `Drive ${last.toUpperCase()}`;
  if (/^startup$/i.test(last)) return "Startup apps";
  if (/^temp$/i.test(last)) return "Temporary files";
  if (/^programdata$/i.test(last)) return "Shared app data";
  if (/^downloads$/i.test(last) && parts.some((x) => /^public$/i.test(x))) return "Shared downloads";
  return last;
}

const THREATS: [RegExp, string, string][] = [
  [/eicar/i, "Antivirus test file", "A harmless file used to check that antivirus software works."],
  [/ransom/i, "Ransomware", "Locks or scrambles your files and demands payment."],
  [/credential|lsass/i, "Password stealer", "Tries to read passwords saved on this PC."],
  [/injection/i, "App tamperer", "Tries to slip its code into other running apps."],
  [/antidebug/i, "Hidden program", "Uses tricks to hide what it really does."],
  [/powershell|downloader/i, "Malicious downloader", "Downloads and runs other programs without asking."],
];

export function threatInfo(raw: string): { name: string; about: string } {
  for (const [re, name, about] of THREATS) if (re.test(raw)) return { name, about };
  return { name: "Known threat", about: "Matches a program known to be harmful." };
}

export function when(ts: string): string {
  const d = new Date(ts);
  if (isNaN(d.getTime())) return "";
  const now = new Date();
  const time = d.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
  const days = Math.round((startOfDay(now) - startOfDay(d)) / 86_400_000);
  if (days === 0) return `Today, ${time}`;
  if (days === 1) return `Yesterday, ${time}`;
  return (
    d.toLocaleDateString([], {
      day: "numeric",
      month: "short",
      year: d.getFullYear() === now.getFullYear() ? undefined : "numeric",
    }) + `, ${time}`
  );
}
const startOfDay = (d: Date) => new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime();

export function ago(d: Date): string {
  const s = Math.round((Date.now() - d.getTime()) / 1000);
  if (s < 60) return "just now";
  const m = Math.round(s / 60);
  if (m < 60) return `${m} minute${m === 1 ? "" : "s"} ago`;
  const h = Math.round(m / 60);
  if (h < 24) return `${h} hour${h === 1 ? "" : "s"} ago`;
  return when(d.toISOString());
}

export function duration(secs: number): string {
  if (secs < 1) return "under a second";
  const s = Math.round(secs);
  if (s < 60) return `${s} sec`;
  const m = Math.floor(s / 60),
    r = s % 60;
  if (m < 60) return r ? `${m} min ${r} sec` : `${m} min`;
  const h = Math.floor(m / 60);
  return `${h} hr ${m % 60} min`;
}

export const plural = (n: number, one: string, many = one + "s") => `${n.toLocaleString()} ${n === 1 ? one : many}`;
