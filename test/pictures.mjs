// SPDX-License-Identifier: MPL-2.0
// Pictures for the README, see test/pictures.sh. All names and addresses are made up.
import fs from "node:fs";
import { T, setupCode, base, t, sleep, end, cd, ev, body, until, sees, J, find, press, fill, choose, go, shot, totp, connect, ping } from "./browser.mjs";

const size = (width, height, mobile = false) => cd("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: 1.5, mobile });
const api = async (method, path, data) => {
  const r = await ev(`fetch("/api/v1${path}", { method: ${J(method)}, headers: { Accept: "application/json", "Content-Type": "application/json", "X-Hidvedo-Request": "1" }, body: ${data ? `JSON.stringify(${J(data)})` : "undefined"} }).then(async (r) => ({ ok: r.ok, data: await r.json().catch(() => null) }))`);
  if (!r.ok) throw new Error(`${method} ${path}: ${J(r.data)}`);
  return r.data;
};
const join = async (profile) => { connect(profile); for (let i = 0; i < 5 && !ping(); i++); };

await cd("Emulation.setUserAgentOverride", { userAgent: await ev("navigator.userAgent"), acceptLanguage: "en" });
await cd("Emulation.setScrollbarsHidden", { hidden: true });
await size(1000, 700);
await cd("Page.navigate", { url: base });
await sees(t("setup_title"));
await fill(t("setup_code"), setupCode); await fill(t("setup_name"), "anna"); await fill(t("password"), "correct horse battery"); await press(t("next"));
await sees(t("f2_must")); await press(t("next")); await until(async () => (await body()).includes(t("f2_scan")));
await fill(t("f2_code"), totp(/[A-Z2-7]{32}/.exec(await body())[0])); await press(t("done")); await sees(t("open_title"));
await go("#/settings"); await choose(t("s_db")); await choose(t("k_file")); await choose(t("s_backup")); await press(t("save"), "button"); await sees(t("s_saved"));

await go("#/import"); await press("wgt0"); await sees("PostUp = load-keys %i"); await fill(t("endpoint"), "vpn.example.com:51999"); await shot("import");
await press(t("take_over")); await sees("Backup computer");

const iface = (await api("GET", "/interfaces"))[0];
await api("POST", "/networks", { name: "Office", range: "10.10.0.0/24" });
const services = {};
for (const [name, address, port] of [["Wiki", "10.10.0.5", 443], ["Files", "10.10.0.6", 445], ["Printer", "10.10.0.20", 631], ["Git", "10.10.0.7", 22]])
  services[name] = (await api("POST", "/services", { name, address, protocol: "tcp", port })).id;
const bela = (await api("POST", "/users", { name: "béla", role: "member" }));
const owner = { type: "user", id: bela.id ?? bela.user.id };
const add = async (kind, name, access) => {
  const { peer } = await api("POST", "/peers", { interface_id: iface.id, kind, name, owner, access, key: { origin: "server" } });
  return (await api("GET", `/peers/${peer.id}/profile`)).profile + "\n";
};

// Three devices from before and one new one are connected, one was never seen again.
for (const n of [2, 3, 4]) await join(`[Interface]\nPrivateKey = ${fs.readFileSync(`${T}/demo-${n}.key`, "utf8").trim()}\nAddress = 10.0.0.${n}/32\n\n[Peer]\nPublicKey = ${iface.public_key}\nAllowedIPs = 10.0.0.1/32\nEndpoint = x\nPersistentKeepalive = 25\n`);
await join((await add("phone", "Béla's phone", { mode: "everything" })).replace(/^AllowedIPs = /m, "AllowedIPs = 10.0.0.1/32, "));
await add("guest", "Auditor, until Friday", { mode: "selected", service_ids: [services.Files] });

// The wizard.
await go("#/new"); await sees(t("phone")); await choose(t("phone")); await fill(t("name"), "Éva's phone"); await shot("wizard-kind"); await press(t("next"));
await until(() => ev(`!!${find(".opt b", "Wiki")}`)); await choose("Wiki"); await choose("Files"); await shot("wizard-reach"); await press(t("next"));
await sees(t("q3")); await press(t("next")); await sees(t("wait"));
await press(t("show_text")); await until(() => ev(`!!document.querySelector("pre")`)); const text = await ev(`document.querySelector("pre").innerText + "\\n"`); await press(t("show_qr"));
await until(() => ev(`document.querySelector(".qr img")?.naturalWidth > 0`));
await join(text.replace(/^AllowedIPs = /m, "AllowedIPs = 10.0.0.1/32, ")); await sees("Connected. First contact at", "connected", 9000); await shot("wizard-connected");

await go("#/"); await sees("Béla's phone"); await until(() => ev(`document.querySelectorAll(".list li.live").length === 5`), 12000); await shot("devices");

// What a guest sees on the phone.
await press("Auditor, until Friday", "a"); await press(t("ln_make")); await sees(t("ln_code"));
const link = await ev(`[...document.querySelectorAll(".cmd code")].find((x) => x.innerText.includes("/share#")).innerText`), code = await ev(`document.querySelector(".note .big").innerText`);
await size(390, 700, true); await cd("Page.navigate", { url: link }); await sees(t("g_intro")); await fill(t("g_code"), code); await shot("guest-code");
await press(t("g_show")); await sees(t("g_only")); await until(() => ev(`document.querySelector(".qr img")?.naturalWidth > 0`)); await shot("guest-profile");

await size(1000, 700); await cd("Page.navigate", { url: base }); await sees("Béla's phone");
await go("#/me"); await fill(t("theme"), "dark"); await until(() => ev(`document.documentElement.dataset.theme === "dark"`)); await go("#/"); await sees("Béla's phone"); await sleep(400); await shot("devices-dark");
end(0);
