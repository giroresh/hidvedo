// SPDX-License-Identifier: MPL-2.0
// The program for the terminal, used in a real terminal (tmux) with its own settings and socket.
//   SCRIPT=e2e-tui.mjs TLS=generated test/e2e.sh
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import { T, setupCode, base, count, check, t, texts, until, sleep, inside, totp, connect, ping, shots } from "./common.mjs";

const tmux = (...a) => execFileSync("tmux", ["-L", `hidvedo-test-${process.pid}`, "-f", "/dev/null", ...a], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] });
const end = (code) => { try { tmux("kill-server"); } catch { /* already gone */ } process.exit(code); };
for (const x of ["unhandledRejection", "uncaughtException"]) process.on(x, (e) => { console.log("FAIL ", e.message); end(1); });
setTimeout(() => { console.log("FAIL  took too long"); end(1); }, 70_000);

const screen = () => { try { return tmux("capture-pane", "-p", "-t", "tui"); } catch { return ""; } };
const flat = (s) => s.replace(/\s+/g, " ");
let n = 0;
const sees = async (s, name = s, ms) => {
  const ok = await until(async () => flat(screen()).includes(flat(s)), ms);
  check(ok, name.slice(0, 90), "\n" + (ok ? "" : screen()));
  if (shots) fs.writeFileSync(`${shots}/tui-${String(++n).padStart(2, "0")}.txt`, tmux("capture-pane", "-p", "-e", "-t", "tui"));
  if (!ok) end(1);
};
const keys = async (...k) => { for (const x of k) { tmux("send-keys", "-t", "tui", x); await sleep(x === "Escape" ? 200 : 40); } }; // Escape and a letter at once would be Alt and the letter
const type = async (s) => { tmux("send-keys", "-t", "tui", "-l", s); await sleep(80); };
const start = (command) => tmux("new-session", "-d", "-s", "tui", "-x", "100", "-y", "46", "-c", T, "-e", `XDG_CONFIG_HOME=${T}/config`, "-e", "LANG=en_US.UTF-8", command);

// ---- what is done in the web page before
let cookie = "";
const api = async (method, path, body, headers = {}) => {
  const r = await fetch(`${base}/api/v1${path}`, { method, headers: { "X-Hidvedo-Request": "1", "Content-Type": "application/json", cookie, ...headers }, body: body && JSON.stringify(body) });
  cookie = r.headers.getSetCookie()[0]?.split(";")[0] ?? cookie;
  const text = await r.text();
  if (!r.ok) throw new Error(`${method} ${path}: ${r.status} ${text}`);
  return text && JSON.parse(text);
};
await api("POST", "/setup/admin", { setup_code: setupCode, name: "anna", password: "correct horse battery" });
const f = await api("POST", "/me/second-factors", { type: "totp", name: "app" });
const secret = new URL(f.totp_uri).searchParams.get("secret");
await api("POST", `/me/second-factors/${f.id}`, { totp_code: totp(secret, Date.now() - 30_000) });
await api("PUT", "/settings/secret-store", { mode: "database", master_key: "file", backup_confirmed: true });
const [host] = await api("GET", "/hosts");
await api("POST", "/interfaces/import", { host_id: host.id, name: "wgt0", endpoint: "vpn.example.com:51999" });
await api("POST", "/services", { name: "CRM", address: "10.0.0.1", protocol: "tcp", port: 443 });
const token = await api("POST", "/tokens", { name: "terminal", scopes: ["peers:read"], expires_at: new Date(Date.now() + 86_400_000).toISOString() });

// ---- certificate and login
start(`${T}/hidvedo-tui ${base}; echo ended; sleep 99`);
await sees(t("tu_how"));
await keys("Down", "Down"); await type("anna"); await keys("Down"); await type("correct horse battery"); await keys("Enter", "Enter");
if (base.startsWith("https")) {
  await sees(t("tu_cert"), "asks about the certificate made by the server");
  const known = /([0-9A-F]{2}:){31}[0-9A-F]{2}/.exec(fs.readFileSync(`${T}/server.log`, "utf8"))[0];
  check(screen().replace(/\s+/g, "").includes(known.replaceAll(":", "")), "with the fingerprint from the log of the server");
  await keys("Right", "Enter"); await sees(t("password"), "back at the login"); await keys("Down", "Down", "Down", "Down", "Enter");
}
await sees(t("f2_code"), "asks for the second factor"); await type("000000"); await keys("Enter"); await sees(t("e_code_wrong"));
await type(totp(secret)); await keys("Enter"); await sees("old laptop", "the list shows the existing device");

// ---- a new device, connected for real
await keys("n"); await sees(t("q1")); await keys("Enter"); await type("Éva phone"); await keys("Enter", "Enter", "Enter", "Enter");
await sees(t("q2")); await keys("Down", "Down", "Down", "Down", "Enter"); await sees(t("e_nothing_chosen"), "one service is needed");
await keys("Down", "Down", "Space", "Down", "Down", "Enter"); await sees(t("q3")); await keys("Enter", "Enter");
await sees("▄▄▄▄▄", "QR code"); await sees(t("wait")); const code = screen();
await keys("t"); await sees("PrivateKey ="); const profile = screen().split("\n").filter((l) => /^(\[|\w+ = )/.test(l)).join("\n").replace("\n[Peer]", "\n\n[Peer]") + "\n";
check(/^AllowedIPs = 10\.0\.0\.1\/32$/m.test(profile), "the profile only covers the service", profile.replace(/Key = .*/g, "Key = …"));
await keys("f"); await sees("Eva-phone.conf"); const file = `${T}/Eva-phone.conf`;
check(fs.readFileSync(file, "utf8") === profile && (fs.statSync(file).mode & 0o777) === 0o600, "the file has the same text, and only its owner can read it");
connect(profile); check(ping(), "real WireGuard connects with it"); await sees("Connected. First contact at", "and the screen says so by itself", 9000);
tmux("resize-window", "-t", "tui", "-x", "60", "-y", "20"); await keys("c"); await sees("The window is too small", "a small window is explained");
tmux("resize-window", "-t", "tui", "-x", "100", "-y", "46"); await sees("▄▄▄▄▄", "and fills again when it grows"); check(code.includes(screen().split("\n")[8]), "with the same code");

// ---- pause, resume, remove
await keys("Escape"); await sees("● Éva phone", "the list shows it as connected"); await type("/"); await type("éva"); await keys("Enter", "Enter"); await sees("CRM", "details");
await keys("p"); await sees(t("pause_h")); await keys("Right", "Enter"); await sees(t("st_paused")); check(!ping(), "a paused device is really out");
await keys("r"); await sees(t("resume_h")); connect(profile); check(ping(), "back after resuming");
await keys("l"); await sees(t("ln_valid")); await keys("Enter", "Enter"); await sees("/share#", "a one-time link"); await keys("Escape");
await keys("d"); await sees(t("remove_h")); await keys("Right", "Enter"); await sees(t("none_yet"), "removed"); await keys("Escape"); await sees("old laptop");
check(!inside("wg show wgt0 allowed-ips").includes("10.0.0.6"), "also in WireGuard", inside("wg show wgt0 allowed-ips"));
await keys("s"); await sees(t("p_agent"), "state of all parts"); await keys("Escape");
await keys("q"); await sees("ended", "q ends the program");
check(!screen().includes("old laptop"), "nothing stays on the screen");
check(!/battery|hv_/.test(fs.readFileSync(`${T}/config/hidvedo/servers.json`, "utf8")), "the settings hold no password");
tmux("kill-server");

// ---- with an API token, in Hungarian, with the remembered address and certificate
fs.writeFileSync(`${T}/token`, token.value + "\n", { mode: 0o600 });
start(`${T}/hidvedo-tui -language hu -token-file ${T}/token; echo ended; sleep 99`);
await sees("old laptop", "an API token needs no login"); check(screen().includes(texts.hu.tu_h_quit), "Hungarian");
await keys("s"); await sees(texts.hu.e_scope_missing, "what the token may not do is explained");

console.log(count.bad ? `${count.bad} failed` : "all fine");
end(count.bad ? 1 : 0);
