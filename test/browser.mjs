// SPDX-License-Identifier: MPL-2.0
// Drives a real browser for e2e.mjs and pictures.mjs. Uses the DevTools protocol of Chrome directly, no extra library.
import { spawn } from "node:child_process";
import fs from "node:fs";
import { J, T, check, shots, sleep, until } from "./common.mjs";

export * from "./common.mjs";

const port = process.env.CHROME_PORT ?? 9334;
const chrome = spawn(process.env.CHROME ?? "google-chrome-stable", ["--headless=new", `--remote-debugging-port=${port}`, `--user-data-dir=${T}/chrome`, "--no-first-run", "--window-size=1000,1000", "--lang=en", "--ignore-certificate-errors", "about:blank"], { stdio: "ignore" });
export const end = (code) => { chrome.kill(); process.exit(code); };
for (const x of ["unhandledRejection", "uncaughtException"]) process.on(x, (e) => { console.log("FAIL ", e.message); end(1); });
setTimeout(() => { console.log("FAIL  took too long"); end(1); }, 70_000);
let ws;
for (let i = 0; i < 60 && !ws; i++) {
  await sleep(250);
  const p = await fetch(`http://127.0.0.1:${port}/json`).then((r) => r.json()).then((j) => j.find((x) => x.type === "page"), () => null);
  if (p) ws = new WebSocket(p.webSocketDebuggerUrl);
}
await new Promise((r) => (ws.onopen = r));
let id = 0;
const waiting = {};
export const errors = [], foreign = [];
export const dialogs = { yes: true, seen: [] }; // questions of the browser, and our answer
ws.onmessage = (m) => {
  m = JSON.parse(m.data);
  if (m.id) waiting[m.id](m.result ?? m.error);
  if (m.method === "Page.javascriptDialogOpening") { dialogs.seen.push(m.params.message || m.params.type); cd("Page.handleJavaScriptDialog", { accept: dialogs.yes }); }
  if (m.method === "Runtime.exceptionThrown") errors.push(m.params.exceptionDetails.exception?.description ?? m.params.exceptionDetails.text);
  if (m.method === "Runtime.consoleAPICalled" && m.params.type === "error") errors.push(m.params.args.map((a) => a.value ?? a.description).join(" "));
  if (m.method === "Log.entryAdded" && m.params.entry.source === "security") errors.push(m.params.entry.text);
  if (m.method === "Network.requestWillBeSent" && !/^(https?:\/\/localhost:87[89]9|https:\/\/localhost:87[89]8|blob:|data:|about:)/.test(m.params.request.url)) foreign.push(m.params.request.url);
};
export const cd = (method, params = {}) => new Promise((r) => { waiting[++id] = r; ws.send(JSON.stringify({ id, method, params })); });
for (const x of ["Runtime", "Network", "Page", "Log", "WebAuthn"]) await cd(x + ".enable");
export const ev = async (e) => { const r = await cd("Runtime.evaluate", { expression: e, awaitPromise: true, returnByValue: true }); if (r.exceptionDetails) throw new Error(e + " -> " + r.exceptionDetails.exception?.description); return r.result?.value; };
export const body = () => ev(`document.body?.innerText ?? ""`) // none while a page loads
export const sees = async (s, name = s, ms) => { const ok = await until(async () => (await body()).includes(s), ms); check(ok, name.slice(0, 90), "\n" + (ok ? "" : (await body()).slice(0, 900))); if (!ok) { await shot("failed"); } };
export const find = (sel, s) => `[...document.querySelectorAll(${J(sel)})].find((x) => x.innerText.trim() === ${J(s)})`;
export const press = async (s, sel = "button, a") => { if (!(await until(() => ev(`(() => { const b = ${find(sel, s)}; return !!b && !b.disabled; })()`)))) { await shot("failed"); throw new Error(`no button "${s}"\n` + (await body())); } await ev(`${find(sel, s)}.click()`); await sleep(60); };
export const field = (l) => `document.getElementById(${find("label.f", l)}?.htmlFor)`;
export const fill = async (l, v) => { if (!(await until(() => ev(`!!${field(l)}`)))) throw new Error(`no field "${l}"\n` + (await body())); await ev(`(() => { const x = ${field(l)}; const P = x.tagName === "SELECT" ? HTMLSelectElement : x.tagName === "TEXTAREA" ? HTMLTextAreaElement : HTMLInputElement; Object.getOwnPropertyDescriptor(P.prototype, "value").set.call(x, ${J(v)}); x.dispatchEvent(new Event(x.tagName === "SELECT" ? "change" : "input", { bubbles: true })); })()`); };
export const choose = async (s) => { if (!(await until(() => ev(`!!${find(".opt b", s)}`)))) throw new Error(`no choice "${s}"\n` + (await body())); await ev(`${find(".opt b", s)}.closest("label").querySelector("input").click()`); };
// Opens a card that is closed. Says whether it was closed.
export const unfold = async (title) => { const c = `[...document.querySelectorAll("details.fold")].find((x) => x.querySelector("h2").innerText === ${J(title)})`; if (!(await until(() => ev(`!!${c}`)))) throw new Error(`no card "${title}"`); return ev(`(() => { const c = ${c}, was = !c.open; c.open = true; return was; })()`); };
export const go = async (h) => { await ev(`location.hash = ${J(h)}`); await sleep(250); };
export const shot = async (n) => { if (shots) fs.writeFileSync(`${shots}/${n}.png`, Buffer.from((await cd("Page.captureScreenshot", { captureBeyondViewport: true })).data, "base64")); };
