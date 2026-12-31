// SPDX-License-Identifier: MPL-2.0
// Two WireGuard servers in one page: SCRIPT=e2e-servers.mjs test/e2e.sh
import { execFileSync, spawn } from "node:child_process";
import fs from "node:fs";
import { T, setupCode, base, count, check, errors, foreign, t, sleep, end, cd, ev, body, until, sees, find, press, field, fill, choose, go, shot, unfold, inside, totp } from "./browser.mjs";

const calls = process.env.HIDVEDO_AGENTS_ADDRESS;
await cd("Emulation.setUserAgentOverride", { userAgent: await ev("navigator.userAgent"), acceptLanguage: "en" });
await cd("Page.navigate", { url: base }); await sees(t("setup_title"));
await fill(t("setup_code"), setupCode); await fill(t("setup_name"), "anna"); await fill(t("password"), "correct horse battery"); await press(t("next"));
await sees(t("f2_must")); await press(t("next")); await until(async () => (await body()).includes(t("f2_scan")));
await fill(t("f2_code"), totp(/[A-Z2-7]{32}/.exec(await body())?.[0])); await press(t("done")); await sees(t("open_title"));
await go("#/settings"); await choose(t("s_db")); await choose(t("s_backup")); await press(t("save"), "button"); await sees(t("s_saved"));
await go("#/import"); check(!(await ev(`!!${field(t("srv"))}`)), "with one server, nobody is asked which one"); await press("wgt0"); await fill(t("endpoint"), "vpn.example.com:51999"); await press(t("take_over")); await sees("old laptop");

// ---- a second server: its agent calls
await go("#/agent"); await sees(t("srv_title")); check(!(await body()).includes(t("srv_on") + "\nThis server\n"), "only one server so far"); await press(t("srv_add")); await fill(t("name"), "Vienna"); await press(t("srv_make")); await sees(`hidvedo-agent join ${calls}`, "how to join is explained");
const joinCode = await ev(`[...document.querySelectorAll(".cmd code")].map((x) => x.innerText).find((x) => /^[\\w-]{43}$/.test(x))`); await shot("join");
fs.mkdirSync(`${T}/link`, { mode: 0o700 }); const joined = execFileSync(`${T}/hidvedo-agent`, ["join", "-dir", `${T}/link`, calls], { input: joinCode + "\n", encoding: "utf8" }); check(joined.includes('"Vienna"'), "the agent joined");
let farLink = spawn(`${T}/hidvedo-agent`, ["link", "-dir", `${T}/link`, "-socket", `${T}/far.sock`], { stdio: "ignore" }); process.on("exit", () => farLink.kill());
await sees(t("srv_done", { name: "Vienna" }), "the page notices it by itself", 20000); await shot("joined"); await press(t("imp_title"), ".note a"); await sees(t("srv")); await press("wgt0"); await sees(t("imp_found", { name: "wgt0", n: 1 }));
await fill(t("endpoint"), "vienna.example.com:51999"); await press(t("take_over")); await sees("far laptop", "its devices are in the list too"); await sees("old laptop");
await go("#/new"); await choose(t("phone")); await fill(t("name"), "Phone in Vienna"); const farIface = await ev(`fetch("/api/v1/interfaces").then((r) => r.json()).then((j) => j.find((i) => i.endpoint.startsWith("vienna")).id)`);
check(await until(() => ev(`[...document.querySelectorAll("option")].some((x) => x.innerText === "wgt0 (Vienna)")`)), "interfaces with the same name can be told apart"); await fill(t("iface"), farIface); await press(t("next")); await sees(t("no_services"), "services of the other server aren't offered"); await choose(t("all")); await press(t("next")); await sees(t("q3")); await press(t("next")); await sees(t("wait"));
const far = (c) => execFileSync("nsenter", ["-t", process.env.FAR, "-U", "-n", "--preserve-credentials", "sh", "-c", c], { encoding: "utf8" });
check(far("wg show wgt0 allowed-ips").trim().split("\n").length === 2 && fs.readFileSync(`${T}/far/wgt0.conf`, "utf8").includes("Phone in Vienna"), "the device is on the second server"); check(!inside("cat " + T + "/conf/wgt0.conf").includes("Phone in Vienna"), "and not on the first");
await press(t("to_list")); await press("Phone in Vienna", "a"); await sees("wgt0 (Vienna)"); farLink.kill(); await sleep(1500); await press(t("pause")); await press(t("pause"), ".note button"); await sees(t("e_agent_offline"), "without the connection, a change is refused"); check(far("wg show wgt0").includes("listening port: 51999"), "but its tunnels keep running");
await go("#/agent"); await press("Vienna", ".list a"); await sees(t("ag_offline"), "and the page says so"); await shot("far-away"); await go("#/status"); await sees(t("p_agent") + " · Vienna"); await shot("status-two");
farLink = spawn(`${T}/hidvedo-agent`, ["link", "-dir", `${T}/link`, "-socket", `${T}/far.sock`], { stdio: "ignore" }); await go("#/"); await go("#/agent"); check(await until(() => ev(`document.querySelectorAll(".list .badge.on").length >= 2`), 20000), "it comes back by itself"); await press("Vienna", ".list a"); await shot("servers");

// ---- on a phone, in every language
const id = await ev(`fetch("/api/v1/hosts").then((r) => r.json()).then((j) => j.find((h) => h.remote).id)`);
await cd("Emulation.setDeviceMetricsOverride", { width: 360, height: 740, deviceScaleFactor: 1, mobile: true });
for (const l of ["de", "hu", "en"]) {
  await go("#/me"); await fill(await ev(`document.querySelector("main select").labels[0].innerText`), l); await until(async () => (await ev("document.documentElement.lang")) === l); await sleep(300);
  const wide = [];
  for (const v of ["agent/" + id, "import/" + id, "create/" + id, "reach", "status"]) { await go("#/" + v); await ev(`document.querySelectorAll("details").forEach((d) => d.open = true)`); await sleep(150); const w = await ev("document.documentElement.scrollWidth"); if (w > 360) wide.push(`${v}: ${w}`); if (v.startsWith("agent")) await shot("servers-" + l); }
  check(!wide.length, `fits on a phone: ${l}`, wide.join(", "));
}
await cd("Emulation.clearDeviceMetricsOverride");

// ---- the end: another code replaces the agent, then the server is forgotten
await go("#/agent/" + id); await unfold(t("srv_entry")); await press(t("srv_make")); await sees(`hidvedo-agent join ${calls}`);
const again = await ev(`[...document.querySelectorAll(".cmd code")].map((x) => x.innerText).find((x) => /^[\\w-]{43}$/.test(x))`); fs.mkdirSync(`${T}/link2`, { mode: 0o700 });
execFileSync(`${T}/hidvedo-agent`, ["join", "-dir", `${T}/link2`, calls], { input: again + "\n" }); await sees(t("srv_off"), "a new agent joined, the old one is out", 12000);
await press(t("srv_forget")); await press(t("srv_forget"), ".note button"); await sees(t("e_host_has_interfaces"), "a server that is still managed isn't forgotten"); 
await go("#/interface/" + farIface); await press(t("release")); await press(t("release"), ".note button"); await sleep(400); await go("#/agent/" + id); await unfold(t("srv_entry")); await press(t("srv_forget")); await press(t("srv_forget"), ".note button");
check(await until(async () => !(await body()).includes("Vienna")), "the server is forgotten"); check(far("wg show wgt0").includes("listening port: 51999"), "its tunnels keep running to the end");
check(!fs.readFileSync(`${T}/server.log`, "utf8").includes(joinCode) && !fs.readFileSync(`${T}/data/hidvedo.db`).includes(joinCode), "no code in log or database");
check(!foreign.length, "nothing is loaded from the internet", foreign.join(" ")); check(!errors.length, "no errors in the browser", errors.slice(0, 4).join("\n"));
end(count.bad ? 1 : 0);
