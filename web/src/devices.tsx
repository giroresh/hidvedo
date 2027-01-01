// SPDX-License-Identifier: MPL-2.0

import { useCallback, useEffect, useState } from "react";
import { type ApiError, all, del, patch, post, put, request } from "./api.ts";
import { byName, date, localDay, t, when } from "./i18n.ts";
import { fileName, looksLikeKey, makeKeys, withPrivateKey } from "./keys.ts";
import type { Access, ByHand, Change, Connection, Group, Iface, Net, Page, Peer, PeerResult, Service, StoreInfo, User, Link, NewLink, Diagnosis, Host } from "./types.ts";
import { Check, Cmd, Copy, Err, Field, Form, type Opt, Options, Picture, Qr, saveFile, Select, Sure, Title, mayLeave, useAll, useDo, useKeep, useLoad, HostPick, onHost } from "./ui.tsx";

const alive = (p: Peer) => !!p.last_handshake && Date.now() - new Date(p.last_handshake).getTime() < 180_000;

export function Badge({ p }: { p: Peer }) {
  if (p.state === "paused") return <span className="badge none">{t("st_paused")}</span>;
  if (p.state === "expired") return <span className="badge none">{t("st_expired")}</span>;
  if (p.state === "waiting") return <span className="badge w">{t("st_waiting")}</span>;
  return (
    <>
      {p.profile.needs_import && <span className="badge w">{t("st_import")}</span>}{" "}
      {alive(p) ? <span className="badge on">{t("st_on")}</span> : <span className="badge none">{p.last_handshake ? t("st_seen", { when: when(p.last_handshake) }) : t("st_never")}</span>}
    </>
  );
}

/** useOwners lists everybody a device can belong to. */
function useOwners(on: boolean, me: User, now = "") {
  const users = useAll<User>(on ? "/users" : null);
  const groups = useLoad<Group[]>(on ? "/groups" : null);
  const list: [string, string][] = [
    ...byName(users.data ?? [me]).filter((u) => u.state === "active" || "user:" + u.id === now).map((u): [string, string] => ["user:" + u.id, u.name]),
    ...byName(groups.data ?? []).map((g): [string, string] => ["group:" + g.id, t("group_of", { name: g.name })])];
  return list;
}
const toOwner = (v: string) => { const [type, id] = v.split(":"); return { type: type!, id: id! }; };
const ownerKey = (p: Peer) => (p.owner ? `${p.owner.type}:${p.owner.id}` : "");

export function Devices({ me }: { me: User }) {
  const admin = me.role === "admin";
  const [q, setQ] = useState("");
  const [peers, setPeers] = useState<Peer[]>();
  const first = useLoad<Page<Peer>>("/peers?limit=200&q=" + encodeURIComponent(q), 10_000);
  const setup = useLoad<{ open_steps?: string[] }>(admin ? "/setup" : null, 10_000);
  const ifaces = useLoad<Iface[]>(admin ? "/interfaces" : null, 10_000);
  const hosts = useLoad<Host[]>(admin ? "/hosts" : null, 10_000);
  const names = Object.fromEntries(useOwners(admin, me));
  useEffect(() => {
    if (!first.data) return;
    if (!first.data.next_cursor) return setPeers(first.data.items);
    let old = false; // somebody typed on
    all<Peer>("/peers?q=" + encodeURIComponent(q)).then((l) => { if (!old) setPeers(l); }, () => {});
    return () => { old = true; };
  }, [first.data, q]);
  const steps = setup.data?.open_steps ?? [];
  const where: Record<string, string> = { secret_store: "#/settings", agent: "#/agent", interface: "#/import" };
  return (
    <main>
      <div className="row"><Title>{admin ? t("nav_devices") : t("mine")}</Title>
        {admin && !!ifaces.data?.length && <button className="main right" onClick={() => { location.hash = "#/new"; }}>{t("connect_new")}</button>}
      </div>
      {admin && <p className="soft">{t("peers_h")}</p>}
      {steps.length > 0 && <div className="note w"><b>{t("open_title")}</b><ul>{steps.map((s) => <li key={s}><a href={where[s]}>{t("open_" + s)}</a></li>)}</ul></div>}
      {!steps.includes("agent") && ifaces.data?.filter((i) => !i.in_sync).map((i) => <div className="note w" key={i.id}>{t("drift_note", { name: onHost(i, hosts.data) })} <a href={"#/interface/" + i.id}>{t("drift_look")}</a></div>)}
      <div className="card">
        {(q || (peers?.length ?? 0) > 8) && <Field label={t("search")} value={q} set={setQ} type="search" />}
        <Err e={first.error} />
        {!peers ? !first.error && <p>{t("load")}</p> : !peers.length ? <p>{t("none_yet")}</p> : (
          <ul className="list">{byName(peers).map((p) => (
            <li key={p.id} className={p.state === "active" && alive(p) ? "live" : ""}>
              <span><a href={"#/device/" + p.id}><b>{p.name}</b></a><br /><span className="soft small">{t(p.kind)}{p.owner && admin ? " · " + (names[ownerKey(p)] ?? "…") : ""} · {p.addresses.join(", ").replaceAll(/\/(32|128)\b/g, "")}</span></span>
              <span><Badge p={p} /></span>
            </li>))}
          </ul>)}
        {!admin && <p className="soft">{t("ask")}</p>}
      </div>
    </main>
  );
}

// ---- profile

type Shown = { qr?: string; text?: string };

/** ProfileView shows a stored profile. Each button opens it with its keys. */
function ProfileView({ p, big }: { p: Peer; big?: boolean }) {
  const [shown, setShown] = useState<Shown>({});
  const { error, busy, run } = useDo();
  const path = `/peers/${p.id}/profile`;
  const text = async () => (await request("GET", path, undefined, "text/plain")).text();
  const noQr = p.key_origin === "device" && !p.profile.stored;
  return (
    <>
      <div className="row">
        {!noQr && <button className={big ? "main" : ""} disabled={busy} onClick={() => run(async () => setShown({ qr: await (await request("GET", path, undefined, "image/svg+xml")).text() }))}>{t("show_qr")}</button>}
        <button disabled={busy} onClick={() => run(async () => saveFile(fileName(p.name), await text()))}>{t("save_file")}</button>
        <button disabled={busy} onClick={() => run(async () => setShown({ text: await text() }))}>{t("show_text")}</button>
      </div>
      <Err e={error} />
      {shown.qr && <Picture svg={shown.qr} alt={t("show_qr")} />}
      {shown.text && <><pre>{shown.text}</pre><Copy text={shown.text} /></>}
      {(shown.qr || shown.text) && <p className="soft small">{t("logged")}</p>}
    </>
  );
}

function Once({ text, name, qr, saved }: { text: string; name: string; qr: boolean; saved: () => void }) {
  return (
    <>
      <p className="note w">{t("once")}</p>
      {qr && <Qr text={text} alt={t("show_qr")} />}
      <pre>{text}</pre>
      <div className="row"><button onClick={() => { saveFile(fileName(name), text); saved(); }}>{t("save_file")}</button><Copy text={text} done={saved} /></div>
    </>
  );
}

const ByHandView = ({ b }: { b: ByHand }) => (
  <div className="note w">
    <p><b>{t("by_hand_t")}</b></p>
    <p>{t("by_hand_1", { file: b.file })}</p><Cmd text={b.section} />
    <p>{t("by_hand_2")}</p><Cmd text={b.command} />
  </div>
);

/** Live waits for the first handshake. */
function Live({ p, iface, connected }: { p: Peer; iface?: Iface; connected: () => void }) {
  const c = useLoad<Connection>(`/peers/${p.id}/connection`, 2000);
  const [slow, setSlow] = useState(false);
  useEffect(() => {
    const x = setTimeout(() => setSlow(true), 60_000);
    return () => clearTimeout(x);
  }, []);
  const on = c.data?.connected;
  useEffect(() => { if (on) connected(); }, [on, connected]);
  return (
    <>
      <div className={"state " + (on ? "ok" : "wait")} role="status"><span className="dot" />{on ? t("connected_at", { time: new Date(c.data!.last_handshake!).toLocaleTimeString() }) : t("wait")}</div>
      <Err e={c.error} />
      {!on && slow && iface && (
        <div className="note w"><p><b>{t("no_contact")}</b></p><ul>
          <li>{t("cause1")}</li><li>{t("cause5")}</li><li>{t("cause2", { port: iface.listen_port })}</li><li>{t("cause3", { endpoint: iface.endpoint })}</li><li>{t("cause4")}</li>
        </ul><Search p={p} /></div>
      )}
    </>
  );
}

const searchCommands = `echo 'module wireguard +p' | sudo tee /proc/dynamic_debug/control
sudo journalctl -kf | grep wireguard
echo 'module wireguard -p' | sudo tee /proc/dynamic_debug/control`;

/** Search looks for the reason in the messages of WireGuard, after asking. */
function Search({ p }: { p: Peer }) {
  const hosts = useLoad<Host[]>("/hosts");
  const [asked, setAsked] = useState(false);
  const [id, setId] = useState("");
  const { error, busy, run } = useDo();
  const d = useLoad<Diagnosis>(id && `/diagnoses/${id}`, 3000);
  const over = d.data && d.data.state !== "running";
  useEffect(() => () => { if (id) del("/diagnoses/" + id).catch(() => {}); }, [id]); // the page is closed
  const ifaces = useLoad<Iface[]>("/interfaces");
  const host = ifaces.data?.find((i) => i.id === p.interface_id)?.host_id;
  const may = hosts.data?.find((h) => h.id === host)?.permissions;
  if (!hosts.data || !ifaces.data) return null;
  if (id) return (
    <div role="status">
      <p><b>{t(over ? "se_over" : "se_on")}</b></p><Err e={d.error} />
      {d.data?.already_on && <p className="small">{t("se_already")}</p>}
      {d.data?.findings.map((f) => <div key={f.code}><p>{t("fi_" + f.code, { from: f.from ?? "" })}</p>{f.log_lines.length > 0 && <pre className="small">{f.log_lines.join("\n")}</pre>}</div>)}
      {over ? <button onClick={() => setId("")}>{t("se_again")}</button> : <button onClick={() => setId("")}>{t("se_stop")}</button>}
    </div>
  );
  if (!asked) return <button onClick={() => setAsked(true)}>{t("se_ask")}</button>;
  return (
    <div className="sub">
      <p>{t("se_what")}</p>
      <ol><li>{t("se_1")}</li><li>{t("se_2")}</li><li>{t("se_3")}</li></ol>
      <p className="small">{t("se_all")}</p>
      <Err e={error} />
      {may?.["logs"] && may["debug"] ? <button className="main" disabled={busy} onClick={() => run(async () => { setId((await post<Diagnosis>(`/peers/${p.id}/diagnoses`, { debug_logging: true, duration_seconds: 300 })).id); setAsked(false); })}>{t("se_run")}</button>
        : <p>{t("se_not_allowed")}</p>}
      <details><summary>{t("se_self")}</summary><Cmd text={searchCommands} /></details>
    </div>
  );
}

// ---- what a device may reach

export function ServiceForm({ done, old, cancel, host }: { done: (s: Service) => void; old?: Service; cancel: () => void; host?: string }) {
  const hosts = useLoad<Host[]>(old || host ? null : "/hosts");
  const [server, setServer] = useState("");
  const [name, setName] = useState(old?.name ?? "");
  const [address, setAddress] = useState(old?.address ?? "");
  const [protocol, setProtocol] = useState<string>(old?.protocol ?? "tcp");
  const [port, setPort] = useState(String(old?.port ?? ""));
  const { error, busy, run } = useDo();
  const save = () => run(async () => done(await (old ? put<Service>(`/services/${old.id}`, body()) : post<Service>("/services", body()))));
  const at = host ?? (server || hosts.data?.[0]?.id);
  const body = () => ({ ...(old || !at ? {} : { host_id: at }), name, address, protocol, port: Number(port) || 0 });
  return (
    // Not a form: it can be inside the one of the wizard.
    <div className="sub" onKeyDown={(e) => { if (e.key === "Enter" && e.target instanceof HTMLInputElement) { e.preventDefault(); if (!busy) save(); } }}>
      <h2>{old ? t("edit") : t("add_service")}</h2>
      <HostPick hosts={hosts.data ?? []} value={at ?? ""} set={setServer} />
      <div className="grid2">
        <div><Field label={t("name")} value={name} set={setName} error={error} field="name" focus /></div>
        <div><Field label={t("address")} value={address} set={setAddress} error={error} field="address" /></div>
        <div><Select label={t("protocol")} value={protocol} set={setProtocol} options={[["tcp", "TCP"], ["udp", "UDP"]]} /></div>
        <div><Field label={t("port")} value={port} set={setPort} type="number" error={error} field="port" /></div>
      </div>
      <Err e={error} not={["name", "address", "port"]} />
      <div className="row"><button type="button" className="main" disabled={busy} onClick={save}>{t("save")}</button><button type="button" onClick={cancel}>{t("cancel")}</button></div>
    </div>
  );
}

function Reach({ value, set, host, own = [] }: { value: Access; set: (a: Access) => void; host?: string; own?: string[] }) {
  const all = useLoad<Service[]>("/services");
  const services = { ...all, data: all.data?.filter((s) => s.host_id === host) };
  const nets = useLoad<Net[]>("/networks");
  const here = nets.data?.filter((n) => n.host_id === host && !own.includes(n.range)); // not what is behind the device itself
  const [adding, setAdding] = useState(false);
  const ids = value.service_ids ?? [];
  const netIds = value.network_ids ?? [];
  const toggleNet = (id: string, on: boolean) => set({ ...value, network_ids: on ? [...netIds, id] : netIds.filter((x) => x !== id) });
  const toggle = (id: string, on: boolean) => set({ ...value, service_ids: on ? [...ids, id] : ids.filter((x) => x !== id) });
  return (
    <>
      <Options legend={t("q2")} value={value.mode} set={(m) => set({ ...value, mode: m as Access["mode"], service_ids: ids })} options={[{ id: "selected", title: t("selected"), text: t("selected_d") }, { id: "everything", title: t("all"), text: t("all_d") }]} />
      {value.mode === "selected" && (
        <div className="sub">
          {services.data && !services.data.length && !adding && <p>{t("no_services")}</p>}
          <div className="opts">{byName(services.data ?? []).map((s) => <Check key={s.id} value={ids.includes(s.id)} set={(on) => toggle(s.id, on)} title={s.name} text={`${s.address}, ${s.protocol.toUpperCase()} ${s.port}`} />)}</div>
          {!!here?.length && <><p><b>{t("reach_nets")}</b></p><div className="opts">{byName(here).map((n) => <Check key={n.id} value={netIds.includes(n.id)} set={(on) => toggleNet(n.id, on)} title={n.name} text={n.range} />)}</div></>}
          <Err e={services.error ?? nets.error} />
          {!adding && <button type="button" onClick={() => setAdding(true)}>{t("add_service")}</button>}
        </div>
      )}
      {value.mode === "selected" && adding && <ServiceForm host={host} cancel={() => setAdding(false)} done={(s) => { setAdding(false); services.reload(); toggle(s.id, true); }} />}
      <p className="soft small">{t("reach_note")}</p>
    </>
  );
}

const nothing = (a: Access) => a.mode === "selected" && !a.service_ids?.length && !a.network_ids?.length;
const cleanAccess = (a: Access): Access => (a.mode === "everything" ? { mode: "everything" } : a);

// ---- who makes the key

type KeyChoice = { origin: string; pub: string; store: boolean; priv: string };
const firstKey: KeyChoice = { origin: "server", pub: "", store: false, priv: "" };

function KeyStep({ k, set, store, bad }: { k: KeyChoice; set: (k: KeyChoice) => void; store?: StoreInfo; bad?: boolean }) {
  const none = store?.mode === "none";
  const opts: Opt[] = [none ? { id: "browser", title: t("k_browser"), text: t("k_browser_d") } : { id: "server", title: t("k_server"), text: t("k_server_d") }, { id: "device", title: t("k_device"), text: t("k_device_d") }];
  useEffect(() => {
    if (none && k.origin === "server") set({ ...k, origin: "browser" });
  }, [none, k, set]);
  return (
    <>
      <Options legend={t("q3")} value={k.origin} set={(origin) => set({ ...k, origin })} options={opts} />
      {k.origin === "device" && (
        <div className="sub">
          <Field label={t("pubkey")} value={k.pub} set={(pub) => set({ ...k, pub })} hint={t("pubkey_h")} />
          {bad && !looksLikeKey(k.pub) && <p className="err" role="alert">{t("e_not_a_key")}</p>}
          {!none && <Check value={k.store} set={(v) => set({ ...k, store: v, priv: "" })} title={t("also_priv")} text={t("also_priv_d")} />}
          {k.store && <Field label={t("privkey")} type="password" value={k.priv} set={(priv) => set({ ...k, priv })} />}
        </div>
      )}
    </>
  );
}

/** useKey turns the choice into what the server needs. */
function useKey() {
  const [k, setK] = useState(firstKey);
  const [bad, setBad] = useState("");
  const make = async () => {
    setBad("");
    if (k.origin === "server") return { body: { origin: "server" }, priv: "" };
    if (k.origin === "browser") {
      const x = await makeKeys();
      if (x) return { body: { origin: "browser", public_key: x.publicKey }, priv: x.privateKey };
      setBad("no_webcrypto");
      return null;
    }
    if (!looksLikeKey(k.pub)) {
      setBad("e_not_a_key");
      return null;
    }
    return { body: { origin: "device", public_key: k.pub.trim(), ...(k.store && k.priv ? { private_key: k.priv.trim() } : {}) }, priv: "" };
  };
  return { k, setK, bad, make };
}

/** Result is the last screen: the profile and the live connection. */
function Result({ r, priv, iface }: { r: PeerResult; priv: string; iface?: Iface }) {
  const p = r.peer;
  const own = p.key_origin === "device";
  const once = r.profile_once && (priv ? withPrivateKey(r.profile_once, priv) : r.profile_once);
  const phone = p.kind === "phone" || p.kind === "guest";
  const [here, setHere] = useState(false);
  const [safe, setSafe] = useState(false);
  const done = useCallback(() => setSafe(true), []);
  useKeep(!!once && !safe);
  return (
    <>
      {r.by_hand && <ByHandView b={r.by_hand} />}
      <p>{own ? t("how_own") : p.kind === "network" ? t("how_network") : phone && !here ? t("how_phone") : t("how_file")}</p>
      {phone && !own && !here && <p><button className="link" onClick={() => setHere(true)}>{t("on_phone")}</button></p>}
      {p.kind === "server" && p.profile.secret_path && <><p>{t("how_server", { field: "profile" })}</p><Cmd text={p.profile.secret_path} /></>}
      {once ? <Once text={once} name={p.name} qr={!!priv && !here} saved={done} /> : <ProfileView p={p} big />}
      {p.kind === "network" && <OtherSide p={p} iface={iface} />}
      <Live p={p} iface={iface} connected={done} />
    </>
  );
}

/** OtherSide says what has to be done where HídVédő can't. */
function OtherSide({ p, iface }: { p: Peer; iface?: Iface }) {
  const ours = iface?.ranges.join(", ") ?? "…", nets = (p.routed_networks ?? []).join(", ");
  const on = ["net.ipv4.ip_forward=1", ...((ours + nets).includes(":") ? ["net.ipv6.conf.all.forwarding=1"] : [])].join("\\n");
  return (
    <div className="note"><p><b>{t("os_title")}</b></p>
      <ol>
        <li>{t("os_forward")}<Cmd text={`printf '${on}\\n' > /etc/sysctl.d/90-wireguard.conf\nsysctl -p /etc/sysctl.d/90-wireguard.conf`} /></li>
        <li>{t("os_route", { ours, nets })}</li>
        <li>{t("os_here")}</li>
      </ol></div>
  );
}

export function Wizard({ me }: { me: User }) {
  const [step, setStep] = useState(1);
  const [kind, setKind] = useState("");
  const [name, setName] = useState("");
  const [owner, setOwner] = useState("user:" + me.id);
  const [iface, setIface] = useState("");
  const [access, setAccess] = useState<Access>({ mode: "selected", service_ids: [] });
  const [until, setUntil] = useState("");
  const [behind, setBehind] = useState("");
  const [oneWay, setOneWay] = useState(false);
  const [enforce, setEnforce] = useState(false);
  const [bad, setBad] = useState("");
  const [result, setResult] = useState<{ r: PeerResult; priv: string }>();
  const key = useKey();
  const ifaces = useLoad<Iface[]>("/interfaces");
  const hosts = useLoad<Host[]>("/hosts");
  const owners = useOwners(true, me);
  const store = useLoad<StoreInfo>("/settings/secret-store");
  const { error, setError, busy, run } = useDo();
  const i = ifaces.data?.find((x) => x.id === iface) ?? ifaces.data?.[0];
  const day = (n: number) => localDay(new Date(), n);
  const choose = (k: string) => { setKind(k); setUntil(k === "guest" ? day(7) : ""); };

  const next = async () => {
    setBad("");
    setError(undefined);
    if (step === 1) {
      if (!kind) return setBad("kind");
      if (!name.trim()) return setBad("name");
      if (kind === "network" && !behind.trim()) return setBad("behind");
      return setStep(2);
    }
    if (step === 2) return nothing(access) ? setBad("access") : setStep(3);
    const k = await key.make();
    if (!k || !i) return;
    await run(async () => {
      const r = await post<PeerResult>("/peers", {
        interface_id: i.id, kind, name: name.trim(), owner: toOwner(owner), access: cleanAccess(access), key: k.body,
        ...(kind === "network" ? { routed_networks: behind.split(/[\s,]+/).filter(Boolean), one_way: oneWay } : {}),
        ...(enforce && !always(kind) ? { enforce } : {}),
        expires_at: until ? new Date(until + "T23:59:59").toISOString() : null,
      });
      setResult({ r, priv: k.priv });
      setStep(4);
    }, (e) => { if (["routed_networks", "name", "owner", "expires_at"].some((f) => e.fields[f])) setStep(1); else if (e.fields["one_way"] || e.fields["enforce"] || e.fields["access"]) setStep(2); });
  };
  const kinds: Opt[] = ["phone", "computer", "server", "guest", "network"].map((x) => ({ id: x, title: t(x), text: t(x + "_d") }));
  return (
    <main className="narrow">
      <ol className="steps">{[1, 2, 3, 4].map((n) => <li key={n} className={n === step ? "on" : n < step ? "past" : ""} aria-current={n === step ? "step" : undefined}>{t("s" + n)}</li>)}</ol>
      <div className="card" key={step}>
        {result ? (
          <>
            <Title>{t("q4", { name: result.r.peer.name })}</Title>
            <Result r={result.r} priv={result.priv} iface={i} />
            <p className="soft small">{t("later_h")}</p>
            <div className="row nav"><button onClick={() => { location.hash = "#/"; }}>{t("to_list")}</button><button className="main" onClick={() => location.reload()}>{t("another")}</button></div>
          </>
        ) : (
          <Form go={next}>
            {step === 1 && <>
              <Title>{t("q1")}</Title>
              <Options legend={t("q1")} value={kind} set={choose} options={kinds} wide />
              {bad === "kind" && <p className="err" role="alert">{t("e_required")}</p>}
              <Field label={t("name")} value={name} set={setName} hint={t("name_h")} />
              {bad === "name" && <p className="err" role="alert">{t("e_required")}</p>}
              {kind === "network" && <>
                <Field label={t("behind")} value={behind} set={setBehind} hint={t("behind_h")} error={error} field="routed_networks" />
                {bad === "behind" && <p className="err" role="alert">{t("e_required")}</p>}
              </>}
              <Select label={t("owner")} value={owner} set={setOwner} options={owners} />
              {(ifaces.data?.length ?? 0) > 1 && <Select label={t("iface")} value={i?.id ?? ""} set={(x) => { setIface(x); setAccess({ ...access, service_ids: [], network_ids: [] }); }} options={ifaces.data!.map((x) => [x.id, onHost(x, hosts.data)])} />}
              {kind && <Field label={t("expires")} type="date" value={until} set={setUntil} min={day(1)} />}
            </>}
            {step === 2 && <>
              <Title>{t(kind === "network" ? "q2_net" : "q2")}</Title>
              {kind === "network" && <Check value={oneWay} set={setOneWay} title={t("one_way")} text={t("one_way_d")} />}
              <Reach value={access} set={(a) => { setAccess(a); setBad(""); }} host={i?.host_id} />
              {!always(kind) && <Check value={enforce} set={setEnforce} title={t("enforce")} text={t("enforce_d")} />}
              {bad === "access" && <p className="err" role="alert">{t("e_nothing_chosen")}</p>}
            </>}
            {step === 3 && <>
              <Title>{t("q3")}</Title>
              <KeyStep k={key.k} set={key.setK} store={store.data} bad={!!key.bad} />
              {key.bad === "no_webcrypto" && <p className="err" role="alert">{t("no_webcrypto")}</p>}
            </>}
            <Err e={error} />
            <Err e={ifaces.error} />
            <div className="row nav">
              <button type="button" onClick={() => (step === 1 ? (location.hash = "#/") : (setStep(step - 1), setError(undefined), setBad("")))}>{step === 1 ? t("cancel") : t("back")}</button>
              <button className="main" disabled={busy}>{t("next")}</button>
            </div>
          </Form>
        )}
      </div>
    </main>
  );
}

// ---- details

export function Device({ id, me }: { id: string; me: User }) {
  const admin = me.role === "admin";
  const peer = useLoad<Peer>("/peers/" + id, 5000);
  const p = peer.data;
  const log = useLoad<Page<Change>>(`/changes?record_id=${id}&limit=20`);
  const services = useLoad<Service[]>(admin ? "/services" : null);
  const networks = useLoad<Net[]>(admin ? "/networks" : null);
  const ifaces = useLoad<Iface[]>(admin ? "/interfaces" : null);
  const hosts = useLoad<Host[]>(admin ? "/hosts" : null);
  const [hidden, setHidden] = useState("");
  const [mode, setMode] = useState("");
  const [note, setNote] = useState("");
  const [result, setResult] = useState<{ r: PeerResult; priv: string }>();
  const { error, setError, busy, run } = useDo();
  const version = p?.profile.version;
  useEffect(() => {
    if (version) request("GET", `/peers/${id}/profile?hide_keys=true`, undefined, "text/plain").then((r) => r.text()).then(setHidden, () => setHidden(""));
  }, [id, version]);
  if (!p) return <main className="narrow"><Err e={peer.error} />{!peer.error && <p>{t("load")}</p>}</main>;
  const act = (f: () => Promise<unknown>, after = "") => run(async () => { await f(); setNote(after); setMode(""); peer.reload(); log.reload(); });
  const name = (x: string) => services.data?.find((s) => s.id === x)?.name ?? networks.data?.find((n) => n.id === x)?.name ?? "…";
  const reach = !p.access ? t("unknown_reach") : p.access.mode === "everything" ? t("all") : [...(p.access.service_ids ?? []), ...(p.access.network_ids ?? [])].map(name).join(", ");
  const off = p.state === "paused" || p.state === "expired";
  const iface = ifaces.data?.find((i) => i.id === p.interface_id);
  const guarded = hosts.data?.some((h) => h.id === iface?.host_id && h.limits.protected.includes(p.public_key));
  if (result) return (
    <main className="narrow"><div className="card"><Title>{t("q4", { name: p.name })}</Title><Result r={result.r} priv={result.priv} iface={iface} />
      <div className="row nav"><span /><button className="main" onClick={() => { if (!mayLeave()) return; setResult(undefined); peer.reload(); log.reload(); }}>{t("done")}</button></div></div></main>
  );
  return (
    <main className="narrow">
      <p><a href="#/">← {admin ? t("nav_devices") : t("mine")}</a></p>
      <div className="card">
        <div className="row"><Title>{p.name}</Title><span className="right"><Badge p={p} /></span></div>
        {p.profile.needs_import && (
          <div className="note w"><p>{t("need_new", { reasons: p.profile.reasons.map((r) => t("r_" + r)).join(", ") })}</p>
            {version ? <button disabled={busy} onClick={() => act(() => post(`/peers/${id}/profile/confirm`, { version }))}>{t("imported_it")}</button>
              : <><p>{t("need_old")}</p>{iface && <pre>{`PublicKey = ${iface.public_key}\nEndpoint = ${iface.endpoint}`}</pre>}</>}</div>
        )}
        <table><tbody>
          <tr><th>{t("kind")}</th><td>{t(p.kind)}</td></tr>
          {iface && (ifaces.data?.length ?? 0) > 1 && <tr><th>{t("iface")}</th><td>{onHost(iface, hosts.data)}</td></tr>}
          {guarded && <tr><th>{t("guarded")}</th><td>{t("guarded_h")} <a href={"#/agent/" + (iface?.host_id ?? "")}>{t("nav_agent")}</a></td></tr>}
          {admin && <tr><th>{t("reach")}</th><td>{reach}{p.held_back !== undefined && <><br /><span className={"small" + (p.held_back ? " soft" : " err")}>{t((p.held_back ? "held" : "not_held") + (p.kind === "network" ? "_net" : p.kind === "guest" ? "" : "_dev"))}</span></>}</td></tr>}
          <tr><th>{t("address")}</th><td>{p.addresses.join(", ")}</td></tr>
          {!!p.routed_networks?.length && <tr><th>{t("behind")}</th><td>{p.routed_networks.join(", ")}{p.one_way && <><br /><span className="small">{t("one_way")}</span></>}</td></tr>}
          <tr><th>{t("key_at")}</th><td>{!p.profile.stored || p.key_origin === "device" ? t("at_device") : p.profile.secret_path ? t("at_manager", { path: p.profile.secret_path }) : t("at_db")}</td></tr>
          <tr><th>{t("pubkey")}</th><td className="key">{p.public_key}</td></tr>
          {version ? <tr><th>{t("version")}</th><td>{version}</td></tr> : null}
          <tr><th>{t("expires")}</th><td>{p.expires_at ? date(p.expires_at) : t("never")}</td></tr>
        </tbody></table>
        <Err e={peer.error} />
        <Err e={error} not={["name", "expires_at"]} />
        {note && <p className="note">{note}</p>}
        <div className="row">
          {off ? <button disabled={busy} onClick={() => act(() => post(`/peers/${id}/resume`), t("resume_h"))}>{t("resume")}</button>
            : <Sure label={t("pause")} hint={t("pause_h")} busy={busy} go={() => act(() => post(`/peers/${id}/pause`))} />}
          {admin && <>
            <button onClick={() => { setMode(mode === "edit" ? "" : "edit"); setError(undefined); }}>{t("edit")}</button>
            {!off && <button onClick={() => { setMode(mode === "key" ? "" : "key"); setError(undefined); }}>{t("new_key")}</button>}
            <Sure label={t("remove")} hint={t("remove_h")} busy={busy} go={() => run(async () => { await del("/peers/" + id); location.hash = "#/"; })} />
          </>}
        </div>
        {mode === "edit" && <Edit p={p} me={me} host={iface?.host_id} busy={busy} error={error} save={(b) => act(() => patch(`/peers/${id}`, b))} />}
        {mode === "key" && <NewKey p={p} host={iface?.host_id} busy={busy} save={(b, priv) => run(async () => { const r = await post<Peer & { profile_once?: string }>(`/peers/${id}/replace-key`, b); setMode(""); setResult({ r: { changed: true, peer: r, profile_once: r.profile_once }, priv }); })} />}
      </div>
      <div className="card">
        <h2>{t("prof")}</h2>
        {p.kind === "network" && version ? <details><summary>{t("os_title")}</summary><OtherSide p={p} iface={iface} /></details> : null}
        {version ? <><p className="soft">{t("prof_d")}</p><pre>{hidden}</pre>{p.profile.stored ? <ProfileView p={p} /> : <p>{t("e_profile_not_stored")}</p>}</> : <p>{t("prof_imported")}</p>}
      </div>
      {admin && version && p.profile.stored && !off ? <Links p={p} again={() => setMode("key")} /> : null}
      <div className="card"><h2>{t("history")}</h2><LogList items={log.data?.items ?? []} plain /></div>
    </main>
  );
}

/** Links lets an admin hand over the profile to somebody without an account. */
function Links({ p, again }: { p: Peer; again: () => void }) {
  const links = useLoad<Link[]>(`/peers/${p.id}/share-links`, 5000);
  const [made, setMade] = useState<NewLink>();
  const [days, setDays] = useState("1");
  const { error, busy, run } = useDo();
  const list = links.data ?? [];
  const cls = { open: "w", used: "on", expired: "none", withdrawn: "none", blocked: "bad" };
  // The state of the new link comes from the list: it changes when somebody opens it.
  const now = made && (list.find((l) => l.id === made.link.id)?.state ?? "open");
  return (
    <div className="card"><h2>{t("ln_title")}</h2>
      <p className="soft">{t("ln_intro")}</p>
      {made && now === "open" ? <div className="note">
        <p>{t("ln_made", { at: date(made.link.expires_at) })}</p><Cmd text={made.url} />
        <p>{t("ln_code")}</p><p className="big">{made.code}</p>
        {!made.outside && <p className="small">{t("ln_inside")}</p>}
      </div> : <Form go={() => run(async () => { setMade(await post<NewLink>(`/peers/${p.id}/share-links`, { valid_for_seconds: Number(days) * 86_400 })); links.reload(); })}>
        <Select label={t("ln_valid")} value={days} set={setDays} options={["1", "3", "7"].map((n) => [n, t(n === "1" ? "ln_day" : "ln_days", { n })])} />
        <p><button className="main" disabled={busy}>{t("ln_make")}</button></p>
      </Form>}
      <Err e={error ?? links.error} />
      <ul className="list">{list.slice(0, 5).map((l) => (
        <li key={l.id}><span><span className={"badge " + cls[l.state]}>{t("ln_" + l.state)}</span><br /><span className="soft small">{l.used_at ? date(l.used_at) : t("ln_until", { at: date(l.expires_at) })}</span></span>
          {l.state === "open" && <button disabled={busy} onClick={() => run(async () => { await del("/share-links/" + l.id); links.reload(); })}>{t("ln_withdraw")}</button>}
          {l.state === "used" && l === list[0] && <button className="link" onClick={again}>{t("ln_stranger")}</button>}</li>))}
      </ul>
    </div>
  );
}

/** For these, the firewall is always on. */
const always = (kind: string) => kind === "guest" || kind === "network";

function Edit({ p, me, host, save, busy, error }: { p: Peer; me: User; host?: string; save: (b: unknown) => void; busy: boolean; error?: ApiError }) {
  const [name, setName] = useState(p.name);
  const [owner, setOwner] = useState(ownerKey(p));
  const end = p.expires_at ? localDay(p.expires_at) : "";
  const [until, setUntil] = useState(end);
  const [access, setAccess] = useState<Access | undefined>(p.access);
  const [oneWay, setOneWay] = useState(!!p.one_way);
  const [enforce, setEnforce] = useState(!!p.enforce);
  const list = useOwners(true, me, owner);
  return (
    <div className="sub"><Form go={() => save({
      name, ...(owner && owner !== ownerKey(p) ? { owner: toOwner(owner) } : {}), ...(access && JSON.stringify(access) !== JSON.stringify(p.access) ? { access: cleanAccess(access) } : {}),
      ...(until !== end ? { expires_at: until ? new Date(until + "T23:59:59").toISOString() : null } : {}), ...(oneWay !== !!p.one_way ? { one_way: oneWay } : {}), ...(enforce !== !!p.enforce ? { enforce } : {}),
    })}>
      <Field label={t("name")} value={name} set={setName} error={error} field="name" />
      <Select label={t("owner")} value={owner} set={setOwner} options={owner ? list : [["", "–"], ...list]} />
      <Field label={t("expires")} type="date" value={until} set={setUntil} error={error} field="expires_at" />
      {p.kind === "network" && access && <Check value={oneWay} set={setOneWay} title={t("one_way")} text={t("one_way_d")} />}
      {access && <><h2>{t(p.kind === "network" ? "q2_net" : "q2")}</h2><Reach value={access} set={setAccess} host={host} own={p.routed_networks} />{!always(p.kind) && <Check value={enforce} set={setEnforce} title={t("enforce")} text={t("enforce_d")} />}</>}
      <button className="main" disabled={busy}>{t("save")}</button>
    </Form></div>
  );
}

function NewKey({ p, host, save, busy }: { p: Peer; host?: string; save: (b: unknown, priv: string) => void; busy: boolean }) {
  const key = useKey();
  const store = useLoad<StoreInfo>("/settings/secret-store");
  const [access, setAccess] = useState<Access>({ mode: "selected", service_ids: [] });
  return (
    <div className="sub"><Form go={async () => { const k = await key.make(); if (k) save({ ...k.body, ...(p.access ? {} : { access: cleanAccess(access) }) }, k.priv); }}>
      <p>{t("new_key_h")}</p>
      {!p.access && <><h2>{t("q2")}</h2><Reach value={access} set={setAccess} host={host} /></>}
      <h2>{t("q3")}</h2>
      <KeyStep k={key.k} set={key.setK} store={store.data} bad={!!key.bad} />
      {key.bad === "no_webcrypto" && <p className="err" role="alert">{t("no_webcrypto")}</p>}
      <button className="main" disabled={busy}>{t("new_key")}</button>
    </Form></div>
  );
}

export function LogList({ items, plain }: { items: Change[]; plain?: boolean }) {
  return (
    <ul className="list">{items.map((c) => {
      const what = typeof c.after?.["name"] === "string" ? (c.after["name"] as string) : "";
      return (
        <li key={c.id}><span><b>{explainAction(c.action)}</b>{!plain && what ? ` · ${what}` : ""}<br /><span className="soft small">{t("by", { name: c.actor.name })}{c.actor.address ? ` · ${c.actor.address}` : ""}</span></span><span className="soft small">{date(c.at)}</span></li>
      );
    })}</ul>
  );
}
const explainAction = (a: string) => { const s = t("a_" + a); return s === "a_" + a ? a : s; };
