// Adds the in-app updater to an older version's desktop app, so its download
// can update itself to the latest release. Used by the Backfill release
// workflow on a checkout of an old tag; changes nothing else in the app.
//
//   node add-updater.mjs <path to the latest updater.rs> <path to the latest tauri.conf.json>
//
// Run from the repository root of the old checkout.
import fs from "node:fs";

const [updaterSrc, latestConf] = process.argv.slice(2);
if (!updaterSrc || !latestConf) {
  console.error("usage: node add-updater.mjs <updater.rs> <tauri.conf.json>");
  process.exit(2);
}

const app = "rustshield-gui/src-tauri";
const libPath = `${app}/src/lib.rs`;
let lib = fs.readFileSync(libPath, "utf8");
if (lib.includes("mod updater;")) {
  console.log("This version already has the updater.");
  process.exit(0);
}

function replaceOnce(text, find, replacement, what) {
  const at = text.indexOf(find);
  if (at < 0 || text.indexOf(find, at + 1) >= 0) {
    throw new Error(`Expected exactly one ${what} in ${libPath}`);
  }
  return text.slice(0, at) + replacement + text.slice(at + find.length);
}

// 1. The updater module itself.
fs.copyFileSync(updaterSrc, `${app}/src/updater.rs`);

// 2. Register its plugins and check for an update when the app opens.
lib = "mod updater;\n\n" + lib;
let builder = "updater::plugins(tauri::Builder::default())";
if (!lib.includes("tauri_plugin_dialog::init()")) {
  builder += "\n        .plugin(tauri_plugin_dialog::init())";
}
lib = replaceOnce(lib, "tauri::Builder::default()", builder, "tauri::Builder::default()");
lib = replaceOnce(
  lib,
  ".run(tauri::generate_context!())",
  ".setup(|app| {\n            updater::check_on_start(app.handle());\n            Ok(())\n        })\n        .run(tauri::generate_context!())",
  ".run(tauri::generate_context!())",
);
fs.writeFileSync(libPath, lib);

// 3. Dependencies.
const cargoPath = `${app}/Cargo.toml`;
let cargo = fs.readFileSync(cargoPath, "utf8");
const deps = ['tauri-plugin-updater = "2"'];
if (!/^tauri-plugin-dialog\s*=/m.test(cargo)) deps.push('tauri-plugin-dialog = "2"');
cargo = cargo.replace(/^tauri\s*=.*$/m, (line) => [line, ...deps].join("\n"));
if (!cargo.includes("tauri-plugin-updater")) throw new Error(`No tauri dependency found in ${cargoPath}`);
fs.writeFileSync(cargoPath, cargo);

// 4. Where to look for updates and the key that signs them, from the latest app.
const confPath = `${app}/tauri.conf.json`;
const conf = JSON.parse(fs.readFileSync(confPath, "utf8"));
const latest = JSON.parse(fs.readFileSync(latestConf, "utf8"));
conf.plugins = { ...(conf.plugins ?? {}), updater: latest.plugins.updater };
fs.writeFileSync(confPath, JSON.stringify(conf, null, 2) + "\n");

console.log("Added the updater:", deps.join(", "));
