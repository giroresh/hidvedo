// SPDX-License-Identifier: MPL-2.0
// The clicks of test/e2e.sh.
import fs from "node:fs";
import { T, setupCode, base, count, check, errors, foreign, dialogs, t, sleep, end, cd, ev, body, until, sees, J, find, press, field, fill, choose, go, shot, unfold, inside, totp, connect, ping } from "./browser.mjs";

await cd("Emulation.setUserAgentOverride", { userAgent: await ev("navigator.userAgent"), acceptLanguage: "en" });

// Nobody wants to wait a minute here.
await cd("Page.addScriptToEvaluateOnNewDocument", { source: "const st = setTimeout; window.setTimeout = (f, ms, ...a) => st(f, ms === 60000 ? 1500 : ms, ...a);" });

// ---- first start
await cd("Page.navigate", { url: base });
await sees(t("setup_title"), "first start asks for the setup code");
await fill(t("setup_code"), "WRONG-CODE-1234"); await fill(t("setup_name"), "anna"); await fill(t("password"), "short"); await press(t("next"));
check(await until(() => ev(`!!document.querySelector(".err")?.innerText`)), "wrong setup code is refused");
await fill(t("setup_code"), setupCode); await press(t("next")); await sees(t("e_too_short"), "short password is explained");
await fill(t("password"), "correct horse battery"); await press(t("next"));
await sees(t("f2_must"), "admins need a second factor"); await shot("factor");
await press(t("next")); await until(async () => (await body()).includes(t("f2_scan")));
const secret = /[A-Z2-7]{32}/.exec(await body())?.[0];
await fill(t("f2_code"), "000000"); await press(t("done")); check(await until(() => ev(`!!document.querySelector(".err")`)), "wrong one-time code is refused");
await fill(t("f2_code"), totp(secret)); await press(t("done"));
await sees(t("open_title"), "logged in, open steps are listed"); await shot("start");

// ---- where the keys go
await go("#/settings"); check(!(await unfold(t("s_card"))) && !(await unfold(t("l_title"))), "settings are open at the first visit"); await choose(t("s_db")); await press(t("save"), "button"); check(await until(() => ev(`!!document.querySelector("form .err")`)), "database only after the backup question");
await choose(t("k_manager")); await fill(t("s_address"), "http://bao.example.com"); await press(t("s_check"), "button"); await sees(t("e_store_address_invalid"), "master key in OpenBao: a wrong address is explained"); await shot("masterkey");
await choose(t("k_file"));
await choose(t("s_backup")); await press(t("save"), "button"); await sees(t("s_saved")); await shot("settings");

// ---- login service
await go("#/"); await go("#/settings"); await sleep(300); await shot("settings-closed"); check((await unfold(t("l_title"))) && (await unfold(t("s_card"))), "and closed later"); await unfold("LDAP"); await fill(t("d_address"), "ldap://127.0.0.1:1"); await fill(t("d_bind"), "cn=reader,dc=example"); await fill(t("d_base"), "dc=example"); await fill(t("password"), "x"); await sees(t("d_tls"), "StartTLS is only offered for ldap://"); await ev(`${field(t("d_address"))}.closest("form").requestSubmit()`); await sees(t("e_ldap_unreachable"), "LDAP is tried before it is stored"); await shot("ldap"); await unfold("LDAP"); await fill(t("l_issuer"), "https://127.0.0.1:1"); await fill(t("l_client"), "hidvedo"); await fill(t("l_secret"), "x");
await press(t("l_save"), "button");
await sees(t("e_issuer_unreachable"), "login service: an unreachable address is explained"); await shot("login-service");

// ---- import
await go("#/import"); await press("wgt0"); await sees(t("imp_found", { name: "wgt0", n: 1 })); await sees("PostUp = load-keys %i", "commands are shown, not editable");
await fill(t("endpoint"), "vpn.example.com:51999"); await shot("import"); await press(t("take_over")); await sees("old laptop", "the existing device is in the list");
check(!(await body()).includes(t("open_title")), "no open steps left");

// ---- help for networks and services
await go("#/reach"); await sees(t("h_when_1"), "help is open at the first visit"); await shot("reach"); check(!(await unfold(t("services"))) && !(await unfold(t("networks"))), "services and networks too"); await go("#/"); await go("#/reach"); await sleep(300); await shot("reach-closed"); check((await unfold(t("services"))) && (await unfold(t("networks"))), "and closed later"); await go("#/");

// ---- a new device, connected for real
await press(t("connect_new")); await press(t("next")); check(await until(() => ev(`!!document.querySelector(".err")`)), "a kind is needed");
await choose(t("phone")); await fill(t("name"), "<b>Éva</b> phone"); await shot("wizard1"); await press(t("next"));
await sees(t("q2")); check(await ev(`document.querySelector(".opts input").checked && document.querySelector(".opts b").innerText === ${J(t("selected"))}`), "only selected services comes first");
await press(t("next")); await sees(t("e_nothing_chosen"));
await press(t("add_service")); await fill(t("name"), "CRM"); await fill(t("address"), "8.8.8.8"); await fill(t("port"), "443"); await press(t("save")); check(await until(() => ev(`!!document.querySelector(".sub .err")`)), "a service outside our networks is refused");
await fill(t("address"), "10.0.0.1"); await press(t("save")); await until(() => ev(`!!document.querySelector(".opts input[type=checkbox]:checked")`)); await shot("wizard2");
await press(t("next")); await sees(t("q3")); await press(t("next"));
await sees(t("wait"), "waits for the device"); await sees("<b>Éva</b>", "HTML in a name stays text");
await press(t("show_qr")); check(await until(() => ev(`document.querySelector(".qr img")?.naturalWidth > 0`)), "QR code is shown"); await shot("wizard4");
await press(t("show_text")); await until(() => ev(`!!document.querySelector("pre")`));
const profile = await ev(`document.querySelector("pre").innerText + "\\n"`);
check(/^AllowedIPs = 10\.0\.0\.1\/32$/m.test(profile) && !profile.includes("0.0.0.0/0"), "the profile only covers the service", profile.replace(/Key = .*/g, "Key = …"));
await sees(t("no_contact"), "likely reasons after a while"); await press(t("se_ask")); await sees(t("se_all"), "asks before switching on messages"); await shot("search");
await press(t("se_run")); await sees(t("e_debug_not_possible"), "a system that forbids them is explained");
connect(profile); check(ping(), "real WireGuard connects with the profile");
await sees("Connected. First contact at", "the page turns green by itself", 9000); await shot("connected");

// ---- details, pause, resume
await press(t("to_list")); await sees(t("st_on"), "list shows connected", 12000); check(await ev(`document.querySelectorAll(".list li.live").length === 1`), "exactly its row is green"); await shot("list"); await press("<b>Éva</b> phone", "a");
await sees("AllowedIPs = 10.0.0.1/32", "details show the profile"); check(!(await body()).includes(/PrivateKey = (.*)/.exec(profile)[1]), "without its key"); await shot("detail");
await press(t("pause")); await sees(t("pause_h"), "asks before pausing"); await press(t("pause"), ".note button"); await sees(t("st_paused")); check(!ping(), "a paused device is really out");
await press(t("resume")); await sees(t("resume_h")); connect(profile); check(ping(), "back after resuming");

// ---- a new interface
await go("#/create"); await sees(t("new_intro")); await fill(t("new_server"), "vpn.example.com"); await fill(t("new_port"), "51998"); await fill(t("range"), "10.8.0.0/24"); await press(t("new_go")); await sees(t("e_range_outside_limits"), "the limit of the host also holds for a new interface");
await fill(t("range"), "10.9.0.0/24"); await shot("create"); await press(t("new_go")); await sees(t("new_done", { name: "wgt5" }), "a new interface runs", 9000); await shot("created");
check(inside("wg show wgt5 listen-port").trim() === "51998", "with its port"); check(inside(`cat ${T}/conf/wgt5.conf`).startsWith("[Interface]\nAddress = 10.9.0.1/24\n"), "and with its own file");
await go("#/agent"); await go("#/create"); await sees(t("new_none"), "nothing else can be created"); await go("#/import"); await sees(t("imp_none"), "and there is nothing left to take over");

// ---- limits of the agent
await go("#/"); await press("old laptop", "a"); await press(t("pause")); await press(t("pause"), ".note button"); await sees(t("e_limited_on_host"), "a device outside the limits can't be paused");
check(inside("wg show wgt0 allowed-ips").includes("10.0.0.2/32"), "it is still connected"); await go("#/agent"); await sees("10.0.0.64/26", "the page of the agent shows the limit"); await shot("agent"); await go("#/status"); await sees(t("p_agent"), "state of all parts"); await ev(`document.querySelectorAll("details.facts").forEach((d) => d.open = true)`); await sees(t("d_engine"), "which database it is"); await shot("status");
// The same page behind a reverse proxy: only the answers are replaced, the page is the real one.
await go("#/agent"); await ev(`(() => { window.realFetch = window.fetch; window.fetch = async (u, o) => {
  if (String(u).endsWith("/health")) return new Response("", { headers: { Server: "nginx" } });
  const r = await window.realFetch(u, o); if (!String(u).endsWith("/status")) return r;
  const j = await r.json(); Object.assign(j.parts.find((p) => p.name === "certificate"), { state: "ok", notice: { code: "https_by_proxy" }, details: [{ name: "encrypted_by", value: "proxy" }, { name: "address", value: "https://vpn.example.com" }] });
  return new Response(JSON.stringify(j), { headers: { "Content-Type": "application/json" } }); }; })()`);
await go("#/status"); await sees(t("e_https_by_proxy"), "the page knows about the proxy"); await ev(`document.querySelectorAll("details.facts").forEach((d) => d.open = true)`); await sees("nginx", "name of the proxy"); await shot("status-proxy"); await ev(`void (window.fetch = window.realFetch)`);

// ---- somebody changes the server by hand
inside(`wg set wgt0 peer "$(wg genkey | wg pubkey)" allowed-ips 10.0.0.77/32`); await go("#/"); await sees(t("drift_note", { name: "wgt0" }), "a change by hand is noticed", 15000);
await press(t("drift_look")); await sees(t("d_peer_added")); await shot("drift"); await press(t("remove")); await sees(t("drift_none"), "and can be undone");
check(!inside("wg show wgt0 allowed-ips").includes("10.0.0.77"), "it is really gone");

// ---- another person
await go("#/users"); await press(t("u_new")); await fill(t("name"), "béla"); await press(t("add")); await sees(t("u_code", { name: "béla" })); const start = await ev(`document.querySelector(".big").innerText`); await shot("users");
await go("#/"); await press("<b>Éva</b> phone", "a"); await press(t("edit")); await until(() => ev(`[...(${field(t("owner"))}?.options ?? [])].some((o) => o.text === "béla")`));
await fill(t("owner"), await ev(`[...${field(t("owner"))}.options].find((o) => o.text === "béla").value`)); await press(t("save")); await until(async () => !(await ev(`!!${field(t("owner"))}`)));

// ---- a group
await go("#/users"); await press(t("g_new")); await until(() => ev(`!!${field(t("name"))}`)); await fill(t("name"), "Web team"); await choose("béla"); await press(t("save")); await sees("Web team"); await sees("béla", "a group with a member"); await shot("groups");

// ---- the interface: protected devices, copy of the key
await go("#/agent"); await press("wgt0", ".list a"); await press(t("edit")); await sees(t("i_guarded"), "port and key can't change while devices are protected"); await shot("interface");
await fill(t("dns"), "dns.example.com"); await press(t("save")); await sees(t("e_dns_invalid"), "a DNS server needs an IP address");
await fill(t("dns"), "10.0.0.1"); await press(t("save")); await press(t("i_really")); await until(async () => !(await body()).includes(t("i_really")));
check((await ev(`fetch("/api/v1/peers").then((r) => r.json()).then(async (j) => (await fetch("/api/v1/peers/" + j.items.find((p) => p.name.includes("Éva")).id + "/profile?hide_keys=true")).text())`)).includes("\nDNS = 10.0.0.1\n"), "the DNS server is in the profile"); await shot("dns");
await press(t("c_make")); await sees(t("c_have", { at: "" }).split("{")[0].trim().slice(0, 20), "copy of the server key"); await press(t("c_show")); await until(() => ev(`document.body.innerText.includes("PrivateKey = ")`));
const serverKey = fs.readFileSync(`${T}/server.key`, "utf8").trim(); check((await body()).includes(serverKey), "it is the right one"); check(!fs.readFileSync(`${T}/data/hidvedo.db`).includes(serverKey), "and encrypted in the database");

// ---- a one-time link, opened by somebody outside
await go("#/new"); await choose(t("guest")); await fill(t("name"), "Guest"); await press(t("next")); await until(() => ev(`!!${find(".opt b", "CRM")}`)); await choose("CRM"); await press(t("next")); await sees(t("q3")); await press(t("next")); await sees(t("wait"));
await press(t("to_list")); await press("Guest", "a"); await press(t("ln_make")); await sees(t("ln_code"), "link and code");
const link = await ev(`[...document.querySelectorAll(".cmd code")].find((x) => x.innerText.includes("/share#")).innerText`), code = await ev(`document.querySelector(".note .big").innerText`); await shot("link");
check(link.startsWith("https://localhost:8798/share#"), "the link leads to the guest portal", link.split("#")[0]);
check((await fetch(base + "/api/v1/peers")).status === 401, "the server itself still wants a login");
await cd("Page.navigate", { url: link }); await sees(t("g_intro"), "the guest portal shows the page"); await fill(t("g_code"), "AAAA-AAAA"); await press(t("g_show")); await sees(t("e_link_code_wrong", { left: 4 }), "a wrong code costs an attempt"); await shot("guest1");
await fill(t("g_code"), code.toLowerCase()); await press(t("g_show")); await sees(t("g_only"), "the right code opens the profile"); check(await until(() => ev(`document.querySelector(".qr img")?.naturalWidth > 0`)), "with a QR code"); await shot("guest2");
const guest = await ev(`document.querySelector("details").open = true, document.querySelector("details pre").innerText + "\\n"`); connect(guest); check(ping(), "real WireGuard connects with the profile of the link"); await sees(t("g_connected"), "the guest sees it", 9000);
check(await ev(`fetch("/api/v1/peers").then((r) => r.status)`) === 404 && await ev(`fetch("/").then((r) => r.status)`) === 404, "nothing else is behind the portal");
await cd("Page.navigate", { url: "about:blank" }); await sleep(200); await cd("Page.navigate", { url: link }); await sees(t("e_link_used"), "the link doesn't work twice");
await cd("Page.navigate", { url: base }); await sees("Guest"); 

// ---- the firewall for any device, and what the owner has to open
await go("#/new"); await choose(t("phone")); await fill(t("name"), "Limited"); await press(t("next")); await choose("CRM"); await choose(t("enforce")); await shot("enforce"); await press(t("next")); await sees(t("q3")); await press(t("next"));
await sees(t("e_guests_not_permitted"), "the firewall isn't promised without the permission");
await go("#/interface/" + await ev(`fetch("/api/v1/interfaces").then((r) => r.json()).then((j) => (j.items ?? j)[0].id)`)); await press(t("fw_show")); await sees("udp dport", "rules for the firewall of the owner"); await shot("firewall");
const rules = await ev(`[...document.querySelectorAll(".cmd code")].find((x) => x.innerText.includes("# chain input")).innerText`), [inp, fwd] = rules.split("# chain forward");
inside("nft -c -f -", `table inet t { chain input { ${inp.replace("# chain input", "")}\n}\nchain forward { ${fwd}\n}\n}\n`); check(true, "nft accepts them");

// ---- another network
await go("#/new"); await choose(t("network")); await fill(t("name"), "Office"); await press(t("next")); await sees(t("e_required"), "a network needs its range");
await fill(t("behind"), "192.168.60.0/24"); await press(t("next")); await choose(t("one_way")); await choose("CRM"); await shot("network2"); await press(t("next")); await sees(t("q3")); await press(t("next"));
await sees(t("e_guests_not_permitted"), "one way isn't promised without the firewall"); await choose(t("one_way")); await press(t("next")); await press(t("next"));
await sees(t("e_network_not_permitted"), "a network that root didn't allow leads back to the field"); await shot("network1"); await fill(t("behind"), "192.168.50.0/24"); await press(t("next")); await press(t("next")); await press(t("next"));
await sees(t("os_title"), "the page says what is to do on the other side"); await sees("10.0.0.0/24"); await shot("network4"); check(inside("ip route show 192.168.50.0/24").includes("dev wgt0"), "the route is there");
await go("#/reach"); await unfold(t("networks")); await sees("192.168.50.0/24", "the network is in the list to choose from");
await go("#/"); await press("Office", "a"); await sees(t("not_held_net")); await shot("network-details"); 

// ---- nothing stored: the browser makes the key
await go("#/settings"); await unfold(t("s_card")); await until(() => ev(`!!${find(".opt b", t("s_none"))}`)); await choose(t("s_none")); await press(t("save"), "button"); await sees(t("s_saved"));
await go("#/new"); await choose(t("computer")); await fill(t("name"), "Laptop"); await press(t("next")); await choose(t("all")); await press(t("next")); await sees(t("k_browser")); await sleep(300); await press(t("next"));
await sees(t("once"), "profile is shown only once"); const own = await ev(`document.querySelector("pre").innerText + "\\n"`); await shot("once");
dialogs.yes = false; dialogs.seen.length = 0; await go("#/"); await sees(t("once"), "leaving asks first, and the only copy stays"); await ev(`${find("button", t("logout"))}.click()`); await sleep(200);
check(dialogs.seen.length === 2 && dialogs.seen.every((x) => x === t("once_leave")) && (await ev("location.hash")) === "#/new", "logging out asks too", J(dialogs.seen)); dialogs.yes = true;
connect(own); check(ping(), "real WireGuard connects with the key from the browser");
await sees("Connected. First contact at", "the page sees it", 9000); dialogs.seen.length = 0; await go("#/"); check(!dialogs.seen.length, "once it is connected, nobody asks");
check(!fs.readFileSync(`${T}/data/hidvedo.db`).includes(/PrivateKey = (.*)/.exec(own)[1]), "that key is nowhere in the database");

// ---- access to a whole network
const nets = await ev(`fetch("/api/v1/networks").then((r) => r.json())`), office = nets.find((n) => n.range === "192.168.50.0/24");
await press("Laptop", "a"); await press(t("edit")); await choose(t("selected")); await sees(t("reach_nets")); await choose(office.name); await choose(t("all")); await choose(t("selected")); await shot("reach-network"); await press(t("save"));
check(await until(() => ev(`fetch("/api/v1/peers").then((r) => r.json()).then((j) => j.items.find((p) => p.name === "Laptop").access.network_ids?.[0] === ${J(office.id)})`)), "a device gets access to another network");

// ---- every view in every language on a phone
const views = ["", "new", "import", "reach", "users", "agent", "status", "settings", "log", "me", "device/" + (await ev(`fetch("/api/v1/peers").then((r) => r.json()).then((j) => j.items[0].id)`)), "interface/" + (await ev(`fetch("/api/v1/interfaces").then((r) => r.json()).then((j) => j[0].id)`))];
await cd("Emulation.setDeviceMetricsOverride", { width: 360, height: 740, deviceScaleFactor: 1, mobile: true });
for (const l of ["de", "hu", "en"]) {
  await go("#/me"); const label = await ev(`document.querySelector("main select").labels[0].innerText`); await fill(label, l); await until(async () => (await ev("document.documentElement.lang")) === l); await sleep(400);
  const wide = [];
  for (const v of views) { await go("#/" + v); await sleep(250); const w = await ev("document.documentElement.scrollWidth"); if (w > 360) wide.push(`${v}: ${w}`); if (l !== "en" && !v) await shot("list-" + l); }
  check(!wide.length, `fits on a phone: ${l}`, wide.join(", "));
}
await cd("Emulation.clearDeviceMetricsOverride");
await go("#/settings"); await unfold(t("b_title")); await fill(t("b_name"), "Példa Kft."); await fill(t("b_color"), "#ffcc00");
check(await until(() => ev(`document.querySelector(".logo").innerText.includes("Példa")`)), "the own name shows at once"); await shot("brand");
await press(t("save")); await until(() => ev(`fetch("/api/v1/brand").then((r) => r.json()).then((j) => j.color === "#ffcc00")`)); await cd("Page.reload"); await sees("Példa Kft.", "and stays after loading again");
check((await ev(`getComputedStyle(document.documentElement).getPropertyValue("--main")`)).startsWith("light-dark("), "with its colour");
await unfold(t("b_title")); await fill(t("b_name"), ""); await press(t("b_color_off")); await press(t("save")); await until(() => ev(`fetch("/api/v1/brand").then((r) => r.json()).then((j) => j.color === "")`));
const themed = (x) => until(() => ev(`document.documentElement.dataset.theme === "${x}"`));
await go("#/me"); await fill(t("theme"), "light"); await themed("light"); await ev(`document.querySelector("header button.icon").click()`); check(await themed("dark"), "the button makes it dark"); await sleep(300);
check((await ev(`fetch("/api/v1/me").then((r) => r.json()).then((j) => j.user.theme)`)) === "dark", "and that is remembered"); await fill(t("theme"), "dark"); await until(() => ev(`document.documentElement.dataset.theme === "dark"`)); await go("#/"); await sleep(400); await shot("dark"); await go("#/log"); await sleep(300); await shot("log");

// ---- a token for another program
await go("#/users"); await unfold(t("tk_title")); await press(t("tk_new")); await fill(t("name"), "Ansible"); await choose(t("sc_peers:read")); await shot("token"); await press(t("tk_make")); await until(async () => /hv_[\w-]{43}/.test(await body()));
const apiToken = /hv_[\w-]{43}/.exec(await body())[0];
const bare = (path, token) => fetch(base + "/api/v1" + path, { headers: { Authorization: "Bearer " + token } }).then((r) => r.status);
check((await bare("/peers", apiToken)) === 200 && (await bare("/users", apiToken)) === 403 && (await bare("/settings/secret-store", apiToken)) === 403, "the token opens only what it may"); await shot("token-made");
await press(t("tk_withdraw")); await sees(t("tk_withdraw_h")); await press(t("tk_withdraw")); check(await until(async () => (await bare("/peers", apiToken)) === 401), "and nothing once it is withdrawn");
// ---- the other person: passkey, only their own
await press(t("logout")); await sees(t("have_code")); await press(t("have_code")); await fill(t("name"), "béla"); await fill(t("start_code"), start); await fill(t("password"), "another long password"); await press(t("save"));
await sees(t("f2_must"), "members need a second factor too"); await press(t("next")); await sees(t("f2_scan")); await fill(t("f2_code"), totp(/[A-Z2-7]{32}/.exec(await body())[0])); await press(t("done"));
await sees(t("mine"), "start code works"); await sees("<b>Éva</b> phone", "sees the own device"); check(!(await body()).includes("Laptop") && !(await body()).includes("old laptop"), "and no other"); await shot("member");
await go("#/users"); check(!(await body()).includes("anna"), "no way to the users"); check((await ev(`fetch("/api/v1/users").then((r) => r.status)`)) === 403, "also not through the API"); check(/Secure|httpOnly/i.test(JSON.stringify((await cd("Network.getCookies")).cookies)) && !(await ev("document.cookie")), "scripts can't read the login cookie");
const { authenticatorId } = await cd("WebAuthn.addVirtualAuthenticator", { options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true } });
await go("#/me"); await press(t("add")); await sleep(300); await choose(t("f2_wa")); await press(t("next")); await until(() => ev(`document.querySelectorAll(".list li").length === 2`)); check((await cd("WebAuthn.getCredentials", { authenticatorId })).credentials?.length === 1, "passkey added");
await fill(t("pw_now"), "wrong"); await fill(t("pw_new"), "a third long password"); await press(t("save")); await sees(t("e_password_wrong")); await fill(t("pw_now"), "another long password"); await press(t("save")); await sees(t("pw_done"), "own password changed"); await shot("password");
await ev(`window.realFetch = fetch; window.fetch = (u, ...a) => String(u).endsWith("/auth/logout") ? Promise.reject(new TypeError("offline")) : realFetch(u, ...a)`); await press(t("logout")); await sees(t("logout_failed"), "a failed logout is told"); await ev(`window.fetch = realFetch`);
await press(t("logout")); await fill(t("name"), "béla"); await fill(t("password"), "a third long password"); await press(t("login")); await press(t("f2_key")); await sees(t("mine"), "login with the passkey");

// ---- the description for other programs
await cd("Page.navigate", { url: base + "/api/docs" }); await sees("/peers/{peer_id}/pause", "Swagger page", 15000); await shot("swagger");

const logs = fs.readFileSync(`${T}/server.log`, "utf8") + fs.readFileSync(`${T}/agent.log`, "utf8") + fs.readFileSync(`${T}/portal.log`, "utf8");
const keys = [profile, own, guest].flatMap((p) => [...p.matchAll(/^(?:PrivateKey|PresharedKey) = (.*)$/gm)].map((m) => m[1]));
check(keys.length === 6 && ![...keys, apiToken, serverKey, link.split("#")[1]].some((k) => logs.includes(k)), "no key and no link in any log");
check(!keys.some((k) => fs.readFileSync(`${T}/data/hidvedo.db`).includes(k)), "no readable key in the database");
check(!foreign.length, "nothing is loaded from the internet", foreign.join(" "));
check(!errors.length, "no errors in the browser", errors.slice(0, 4).join("\n"));
end(count.bad ? 1 : 0);
