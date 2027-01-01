// SPDX-License-Identifier: MPL-2.0

import { useEffect, useState, type ReactNode } from "react";
import { del, get, patch, post, put, request } from "./api.ts";
import { brand, show } from "./brand.ts";
import { byName, date, explain, has, localDay, t } from "./i18n.ts";
import { LogList, ServiceForm } from "./devices.tsx";
import type { Brand, Change, Drift, Group, Host, Iface, JoinCode, LdapInfo, LoginInfo, Net, Notice, Page, Part, Peer, Service, StoreInfo, Token, User } from "./types.ts";
import { Check, Cmd, Err, Field, Fold, Form, HostPick, Options, Sure, Title, firstVisit, useAll, useDo, useLoad } from "./ui.tsx";

// ---- import

const words = (s: string) => s.split(/[\s,]+/).filter(Boolean);

type Found = { interface: Iface; peers: Peer[]; warnings: Notice[] };

export function Import({ host }: { host: string }) {
  const hosts = useLoad<Host[]>("/hosts");
  const ifaces = useLoad<Iface[]>("/interfaces");
  const [found, setFound] = useState<Found>();
  const [names, setNames] = useState<Record<string, string>>({});
  const [endpoint, setEndpoint] = useState("");
  const [dns, setDns] = useState("");
  const [at, setAt] = useState(host);
  const { error, busy, run } = useDo();
  const h = hosts.data?.find((x) => x.id === at) ?? hosts.data?.[0];
  const open = (h?.interface_names ?? []).filter((n) => !ifaces.data?.some((i) => i.name === n && i.host_id === h?.id));
  const look = (name: string) => run(async () => {
    const f = await post<Found>("/interfaces/import?dry_run=true", { host_id: h!.id, name, endpoint: "" });
    setFound(f);
    setEndpoint(h!.remote ? "" : `${location.hostname}:${f.interface.listen_port}`);
  });
  const take = () => run(async () => {
    await post("/interfaces/import", { host_id: h!.id, name: found!.interface.name, endpoint, dns: words(dns), peer_names: names });
    location.hash = "#/";
  });
  return (
    <main className="narrow"><div className="card">
      <Title>{t("imp_title")}</Title>
      <Err e={hosts.error} />
      {!found && <HostPick hosts={hosts.data ?? []} value={h?.id ?? ""} set={setAt} />}
      {h && !h.online && <p className="err">{t("e_agent_offline")}</p>}
      {h?.online && ifaces.data && !open.length && <p>{t("imp_none")} <a href={"#/create/" + h.id}>{t("new_title")}</a></p>}
      {!found && <div className="row">{open.map((n) => <button key={n} className="main" disabled={busy} onClick={() => look(n)}>{n}</button>)}</div>}
      {found && (
        <Form go={take}>
          <p>{t("imp_found", { name: found.interface.name, n: found.peers.length })}</p>
          {found.interface.commands.length > 0 && <div className="note w"><p>{t("imp_cmds")}</p><pre>{found.interface.commands.join("\n")}</pre></div>}
          <Field label={t("endpoint")} value={endpoint} set={setEndpoint} hint={t("endpoint_h")} error={error} field="endpoint" />
          <Field label={t("dns")} value={dns} set={setDns} hint={t("dns_h")} error={error} field="dns" />
          <h2>{t("nav_devices")}</h2>
          {found.peers.map((p) => <Field key={p.public_key} label={p.addresses.join(", ") || p.public_key} value={names[p.public_key] ?? p.name} set={(v) => setNames({ ...names, [p.public_key]: v })} />)}
          {found.warnings.length > 0 && <><h2>{t("imp_notes")}</h2><ul>{found.warnings.map((w, n) => <li key={n}>{has("e_" + w.code) ? explain(w.code, w.detail, w.params) : w.detail}</li>)}</ul></>}
          <Err e={error} not={["endpoint", "dns"]} />
          <div className="row nav"><button type="button" onClick={() => { location.hash = "#/"; }}>{t("cancel")}</button><button className="main" disabled={busy}>{t("take_over")}</button></div>
        </Form>
      )}
      {!found && <Err e={error} />}
    </div></main>
  );
}

// ---- one interface

type Affected = { affected_peers: { name: string; reason: string }[]; warnings: Notice[] };

export function Interface({ id }: { id: string }) {
  const i = useLoad<Iface>("/interfaces/" + id, 10_000);
  const drift = useLoad<Drift[]>(`/interfaces/${id}/drift`, 10_000);
  const hosts = useLoad<Host[]>("/hosts");
  const { error, busy, run } = useDo();
  if (!i.data) return <main className="narrow"><Err e={i.error} /></main>;
  const x = i.data;
  const h = hosts.data?.find((h) => h.id === x.host_id);
  const decide = (d: Drift, action: string) => run(async () => { await post(`/interfaces/${id}/drift`, { decisions: [{ drift_id: d.id, action }] }); drift.reload(); i.reload(); });
  return (
    <main className="narrow">
      <div className="card">
        <Title>{x.name}</Title>
        <table><tbody>
          {(hosts.data?.length ?? 0) > 1 && <tr><th>{t("srv")}</th><td><a href={"#/agent/" + x.host_id}>{h?.name}</a></td></tr>}
          <tr><th>{t("range")}</th><td>{x.ranges.join(", ")}</td></tr>
          <tr><th>{t("port")}</th><td>UDP {x.listen_port}</td></tr>
          <tr><th>{t("endpoint")}</th><td>{x.endpoint}</td></tr>
          <tr><th>{t("dns")}</th><td>{x.dns.join(", ") || t("dns_none")}</td></tr>
          <tr><th>{t("i_pubkey")}</th><td className="key">{x.public_key}</td></tr>
        </tbody></table>
        <IfaceForm key={x.endpoint + x.dns + x.listen_port + x.ranges + x.public_key} x={x} h={h} done={() => { i.reload(); drift.reload(); }} />
        {x.commands.length > 0 && <div className="note"><p>{t("imp_cmds")}</p><pre>{x.commands.join("\n")}</pre></div>}
      </div>
      <div className="card">
        <h2>{t("drift_title")}</h2>
        <Err e={drift.error} /><Err e={error} />
        {drift.data && !drift.data.length && <p>{t("drift_none")}</p>}
        {!!drift.data?.length && <p className="note w">{t("drift_hint")}</p>}
        <ul className="list">{drift.data?.map((d) => (
          <li key={d.id}><span><b>{t("d_" + d.type)}</b> {d.name}<br /><span className="key soft">{d.public_key}</span>{d.type === "file_and_running_state_differ" && <><br />{d.detail}</>}</span>
            <span className="row">{d.actions.includes("restore") && <button disabled={busy} onClick={() => decide(d, "restore")}>{t(d.type === "peer_added" ? "remove" : "restore")}</button>}
              {d.actions.includes("take_over") && <button disabled={busy} onClick={() => decide(d, "take_over")}>{t("take_over")}</button>}
              {!d.actions.length && <span className="soft small">{t("on_host")}</span>}</span></li>))}
        </ul>
      </div>
      <KeyCopyCard x={x} h={h} done={i.reload} />
      <FirewallCard id={id} />
      <div className="card"><Sure label={t("release")} hint={t("release_h")} busy={busy} go={() => run(async () => { await del("/interfaces/" + id); location.hash = "#/"; })} /></div>
    </main>
  );
}

function IfaceForm({ x, h, done }: { x: Iface; h?: Host; done: () => void }) {
  const [open, setOpen] = useState(false);
  const [v, setV] = useState({ endpoint: x.endpoint, port: String(x.listen_port), ranges: x.ranges.join(", "), dns: x.dns.join(", ") });
  const [renew, setRenew] = useState(false);
  const [preview, setPreview] = useState<Affected>();
  const { error, busy, run } = useDo();
  const guarded = !!h && h.limits.ranges.length + h.limits.protected.length > 0;
  const may = !!h?.permissions["interface"] && !guarded;
  const set = (k: keyof typeof v) => (n: string) => { setV({ ...v, [k]: n }); setPreview(undefined); };
  const body = {
    ...(v.endpoint !== x.endpoint ? { endpoint: v.endpoint } : {}), ...(v.port !== String(x.listen_port) ? { listen_port: Number(v.port) || 0 } : {}),
    ...(v.ranges !== x.ranges.join(", ") ? { ranges: words(v.ranges) } : {}), ...(v.dns !== x.dns.join(", ") ? { dns: words(v.dns) } : {}), ...(renew ? { replace_key: true } : {}),
  };
  const save = () => run(async () => {
    if (!preview) {
      const r = await patch<Affected>(`/interfaces/${x.id}?dry_run=true`, body);
      if (r.affected_peers.length || r.warnings.length) return setPreview(r);
    }
    await patch("/interfaces/" + x.id, body);
    done();
  });
  if (!open) return <p><button onClick={() => setOpen(true)}>{t("edit")}</button></p>;
  return (
    <div className="sub"><Form go={save}>
      <Field label={t("endpoint")} value={v.endpoint} set={set("endpoint")} hint={t("endpoint_h")} error={error} field="endpoint" />
      <Field label={t("dns")} value={v.dns} set={set("dns")} hint={t("dns_h")} error={error} field="dns" />
      {may ? <>
        <Field label={t("port")} value={v.port} set={set("port")} hint={t("i_port_h")} error={error} field="listen_port" />
        <Field label={t("range")} value={v.ranges} set={set("ranges")} hint={t("i_range_h")} error={error} field="ranges" />
        <Check value={renew} set={(on) => { setRenew(on); setPreview(undefined); }} title={t("i_key")} text={t("i_key_h")} />
      </> : h?.online && (guarded ? <p className="soft">{t("i_guarded")}</p> : <><p className="soft">{t("i_allow")}</p><Cmd text={allow("interface")} /></>)}
      {preview && <div className="note w" role="alert">
        {preview.affected_peers.length > 0 && <><p>{t("affected", { n: preview.affected_peers.length })}</p><p className="small">{preview.affected_peers.map((p) => p.name).join(", ")}</p></>}
        {preview.warnings.map((n) => <p key={n.code}>{explain(n.code, n.detail, n.params)}</p>)}
      </div>}
      <Err e={error} not={["endpoint", "dns", "listen_port", "ranges"]} />
      <div className="row"><button className="main" disabled={busy || !Object.keys(body).length}>{t(preview ? "i_really" : "save")}</button><button type="button" onClick={() => setOpen(false)}>{t("cancel")}</button></div>
    </Form></div>
  );
}

/** FirewallCard shows what HídVédő never does itself: open something. */
function FirewallCard({ id }: { id: string }) {
  const [text, setText] = useState("");
  const { error, busy, run } = useDo();
  return (
    <div className="card"><h2>{t("fw_title")}</h2>
      <p>{t("fw_intro")}</p>
      <Err e={error} />
      {!text ? <button disabled={busy} onClick={() => run(async () => setText(await (await request("GET", `/interfaces/${id}/firewall-suggestion`, undefined, "text/plain")).text()))}>{t("fw_show")}</button> : <>
        <p>{t("fw_rules")}</p><Cmd text={text.trimEnd()} />
        <p>{t("fw_forward")}</p><Cmd text={"printf 'net.ipv4.ip_forward=1\\n' > /etc/sysctl.d/90-wireguard.conf\nsysctl -p /etc/sysctl.d/90-wireguard.conf"} />
        <p className="soft">{t("fw_note")}</p></>}
    </div>
  );
}

function KeyCopyCard({ x, h, done }: { x: Iface; h?: Host; done: () => void }) {
  const [key, setKey] = useState("");
  const { error, busy, run } = useDo();
  const path = `/interfaces/${x.id}/key-copy`;
  const k = x.key_copy;
  return (
    <div className="card"><h2>{t("c_title")}</h2>
      <p>{t("c_intro")}</p>
      {k && <p>{t("c_have", { at: date(k.copied_at) })}{k.secret_path && <><br /><span className="key">{k.secret_path}</span></>}</p>}
      {k && !k.current && <p className="err">{t("e_key_copy_outdated")}</p>}
      <Err e={error} />
      {key && <div className="note w"><p>{t("c_shown")}</p><pre>PrivateKey = {key}</pre></div>}
      <div className="row">
        {h?.permissions["key_copy"] && <button disabled={busy} onClick={() => run(async () => { await post(path); done(); })}>{t(k ? "c_again" : "c_make")}</button>}
        {k && !key && <button disabled={busy} onClick={() => run(async () => setKey((await get<{ private_key: string }>(path)).private_key))}>{t("c_show")}</button>}
        {k && <Sure label={t("c_delete")} hint={t("c_delete_h")} busy={busy} go={() => run(async () => { await del(path); setKey(""); done(); })} />}
      </div>
      {h?.online && !h.permissions["key_copy"] && <><p className="soft">{t("c_allow")}</p><Cmd text={allow("key-copy")} /></>}
    </div>
  );
}

// ---- networks and services

function NetForm({ old, hosts, done, cancel }: { old?: Net; hosts: Host[]; done: () => void; cancel: () => void }) {
  const [name, setName] = useState(old?.name ?? "");
  const [range, setRange] = useState(old?.range ?? "");
  const [at, setAt] = useState(hosts[0]?.id ?? "");
  const { error, busy, run } = useDo();
  return (
    <div className="sub"><Form go={() => run(async () => { await (old ? put("/networks/" + old.id, { name, range }) : post("/networks", { host_id: at, name, range })); done(); })}>
      {!old && <HostPick hosts={hosts} value={at} set={setAt} />}
      <div className="grid2"><div><Field label={t("name")} value={name} set={setName} error={error} field="name" focus /></div><div><Field label={t("range")} value={range} set={setRange} error={error} field="range" /></div></div>
      <Err e={error} not={["name", "range"]} />
      <div className="row"><button className="main" disabled={busy}>{t("save")}</button><button type="button" onClick={cancel}>{t("cancel")}</button></div>
    </Form></div>
  );
}

export function Catalog() {
  const [first] = useState(() => firstVisit("reach"));
  const nets = useLoad<Net[]>("/networks");
  const services = useLoad<Service[]>("/services");
  const hosts = useLoad<Host[]>("/hosts");
  const by = (x: { host_id: string }) => ((hosts.data?.length ?? 0) > 1 ? " · " + (hosts.data!.find((h) => h.id === x.host_id)?.name ?? "") : "");
  const [open, setOpen] = useState("");
  const { error, busy, run } = useDo();
  const close = () => { setOpen(""); nets.reload(); services.reload(); };
  const rm = (path: string) => run(async () => { await del(path); close(); });
  return (
    <main className="narrow">
      <Title>{t("nav_reach")}</Title>
      <Err e={error ?? nets.error ?? services.error} />
      <p>{t("h_intro")}</p>
      <details className="card fold" open={first}><summary><h2>{t("h_when")}</h2></summary>
        <ul>{[1, 2, 3].map((n) => <li key={n}>{t("h_when_" + n)}</li>)}</ul>
        <p>{t("h_not")}</p>
        <p className="soft">{t("reach_note")}</p>
      </details>
      <Fold title={t("services")} state={String(services.data?.length ?? "…")} badge="" open={first}><p className="soft">{t("services_h")}</p>
        <ul className="list">{byName(services.data ?? []).map((s) => <li key={s.id}>{open === s.id ? <ServiceForm old={s} done={close} cancel={() => setOpen("")} /> : <><span><b>{s.name}</b><br /><span className="soft small">{s.address}, {s.protocol.toUpperCase()} {s.port}{by(s)}</span></span>
          <span className="row"><button onClick={() => setOpen(s.id)}>{t("edit")}</button><button className="bad" disabled={busy} onClick={() => rm("/services/" + s.id)}>{t("remove")}</button></span></>}</li>)}</ul>
        {open === "s" ? <ServiceForm done={close} cancel={() => setOpen("")} /> : <button onClick={() => setOpen("s")}>{t("add_service")}</button>}
      </Fold>
      <Fold title={t("networks")} state={String(nets.data?.length ?? "…")} badge="" open={first}><p className="soft">{t("networks_h")}</p>
        {nets.data && !nets.data.length && <p>{t("no_nets")}</p>}
        <ul className="list">{nets.data?.map((n) => <li key={n.id}>{open === n.id ? <NetForm old={n} hosts={hosts.data ?? []} done={close} cancel={() => setOpen("")} /> : <><span><b>{n.name}</b><br /><span className="soft small">{n.range}{by(n)}</span></span>
          <span className="row"><button onClick={() => setOpen(n.id)}>{t("edit")}</button><button className="bad" disabled={busy} onClick={() => rm("/networks/" + n.id)}>{t("remove")}</button></span></>}</li>)}</ul>
        {open === "n" ? <NetForm hosts={hosts.data ?? []} done={close} cancel={() => setOpen("")} /> : <button onClick={() => setOpen("n")}>{t("add")}</button>}
      </Fold>
    </main>
  );
}

// ---- users

export function Users({ me }: { me: User }) {
  const users = useAll<User>("/users");
  const [adding, setAdding] = useState(false);
  const [name, setName] = useState("");
  const [role, setRole] = useState("member");
  const [code, setCode] = useState<{ name: string; code: string }>();
  const [removing, setRemoving] = useState("");
  const [area, setArea] = useState<{ id: string; value: string }>();
  const store = useLoad<StoreInfo>("/settings/secret-store");
  const { error, busy, run } = useDo();
  const act = (f: () => Promise<unknown>) => run(async () => { try { await f(); } finally { users.reload(); } });
  const add = () => act(async () => {
    const r = await post<{ user: User; start_code: string }>("/users", { name, role });
    setCode({ name: r.user.name, code: r.start_code });
    setAdding(false);
    setName("");
  });
  return (
    <main className="narrow">
      <div className="row"><Title>{t("nav_users")}</Title>{!adding && <button className="main right" onClick={() => setAdding(true)}>{t("u_new")}</button>}</div>
      {code && <div className="note"><p>{t("u_code", { name: code.name })}</p><p className="big">{code.code}</p></div>}
      {adding && <div className="card"><Form go={add}>
        <Field label={t("name")} value={name} set={setName} error={error} field="name" focus />
        <Options legend={t("u_role")} value={role} set={setRole} options={[{ id: "member", title: t("member"), text: t("u_member_h") }, { id: "admin", title: t("admin"), text: t("u_admin_h") }]} />
        <div className="row"><button className="main" disabled={busy}>{t("add")}</button><button type="button" onClick={() => setAdding(false)}>{t("cancel")}</button></div>
      </Form></div>}
      <Err e={error ?? users.error} not={["name", "area_id"]} />
      <div className="card"><ul className="list">{byName(users.data ?? []).map((u) => (
        <li key={u.id}><span><b>{u.name}</b> {u.state === "locked" && <span className="badge bad">{t("u_locked")}</span>}<br /><span className="soft small">{t(u.role)} · {u.sources.join(", ")}</span></span>
          {u.id !== me.id && <span className="row">
            {u.sources.includes("local") && <button disabled={busy} onClick={() => act(async () => setCode({ name: u.name, code: (await post<{ start_code: string }>(`/users/${u.id}/start-code`)).start_code }))}>{t("u_reset")}</button>}
            {u.sources.includes("ldap") && <Sure label={t("u_factors")} hint={t("u_factors_h")} busy={busy} go={() => act(() => del(`/users/${u.id}/second-factors`))} />}
            <button disabled={busy} onClick={() => act(() => patch("/users/" + u.id, { role: u.role === "admin" ? "member" : "admin" }))}>{t(u.role === "admin" ? "u_make_member" : "u_make_admin")}</button>
            {u.state === "active" ? <Sure label={t("u_lock")} hint={t("u_lock_h")} go={() => act(() => patch("/users/" + u.id, { state: "locked" }))} /> : <button disabled={busy} onClick={() => act(() => patch("/users/" + u.id, { state: "active" }))}>{t("u_unlock")}</button>}
            {store.data?.mode === "secret_manager" && <button onClick={() => setArea(area?.id === u.id ? undefined : { id: u.id, value: u.area_id })}>{t("u_area")}</button>}
            <button className="bad" onClick={() => setRemoving(removing === u.id ? "" : u.id)}>{t("remove")}</button>
          </span>}
          {area?.id === u.id && <div className="sub"><Form go={() => act(async () => { await patch("/users/" + u.id, { area_id: area.value.trim() }); setArea(undefined); })}>
            <Field label={t("u_area")} value={area.value} set={(value) => setArea({ id: u.id, value })} hint={t("u_area_h")} error={error} field="area_id" />
            <div className="row"><button className="main" disabled={busy}>{t("save")}</button><button type="button" onClick={() => setArea(undefined)}>{t("cancel")}</button></div></Form></div>}
          {removing === u.id && <div className="note w"><p>{t("u_remove_h")}</p><div className="row">
            <button className="bad" disabled={busy} onClick={() => act(() => del(`/users/${u.id}?peers=delete`))}>{t("u_rm_devices")}</button>
            <button disabled={busy} onClick={() => act(() => del(`/users/${u.id}?peers=transfer&transfer_to=${me.id}`))}>{t("u_give", { name: me.name })}</button>
            <button onClick={() => setRemoving("")}>{t("cancel")}</button></div></div>}
        </li>))}</ul></div>
      <Groups users={users.data ?? []} />
      <Tokens />
    </main>
  );
}

const allScopes = ["peers:read", "peers:write", "profiles:read", "share:write", "diagnoses:write", "services:read", "services:write", "interfaces:read", "interfaces:write", "users:read", "users:write", "changes:read"];
const inDays = (n: number) => localDay(new Date(), n);

/** Tokens lets other programs in, for example Ansible. */
function Tokens() {
  const [first] = useState(() => firstVisit("tokens"));
  const tokens = useLoad<Token[]>("/tokens");
  const [adding, setAdding] = useState(false);
  const [name, setName] = useState("");
  const [scopes, setScopes] = useState<string[]>([]);
  const [until, setUntil] = useState(inDays(90));
  const [made, setMade] = useState<{ token: Token; value: string }>();
  const { error, busy, run } = useDo();
  const add = () => run(async () => {
    setMade(await post("/tokens", { name, scopes, expires_at: new Date(until + "T23:59:59").toISOString() }));
    setAdding(false); setName(""); setScopes([]);
    tokens.reload();
  });
  return (
    <Fold title={t("tk_title")} state={String(tokens.data?.length ?? "…")} badge="" open={first}><p className="soft">{t("tk_h")}</p>
      <Err e={error ?? tokens.error} not={["name", "scopes", "expires_at"]} />
      {made && <div className="note w"><p>{t("tk_made", { name: made.token.name })}</p><Cmd text={made.value} /></div>}
      <ul className="list">{tokens.data?.map((x) => <li key={x.id}><span><b>{x.name}</b> {new Date(x.expires_at) < new Date() && <span className="badge bad">{t("ln_expired")}</span>}<br />
        <span className="soft small">{x.scopes.join(", ")}<br />{t("tk_line", { by: x.created_by, until: date(x.expires_at), used: x.last_used_at ? date(x.last_used_at) : t("never") })}</span></span>
        <Sure label={t("tk_withdraw")} hint={t("tk_withdraw_h")} busy={busy} go={() => run(async () => { await del("/tokens/" + x.id); setMade(undefined); tokens.reload(); })} /></li>)}</ul>
      {!adding ? <button onClick={() => { setAdding(true); setMade(undefined); }}>{t("tk_new")}</button>
        : <div className="sub"><Form go={add}>
          <Field label={t("name")} value={name} set={setName} hint={t("tk_name_h")} error={error} field="name" focus />
          <p><b>{t("tk_scopes")}</b></p>
          <div className="opts">{allScopes.map((s) => <Check key={s} value={scopes.includes(s)} set={(on) => setScopes(on ? [...scopes, s] : scopes.filter((x) => x !== s))} title={t("sc_" + s)} text={s} />)}</div>
          {!scopes.includes("profiles:read") && ["share:write", "users:write", "peers:write"].some((s) => scopes.includes(s)) && <p className="soft small">{t("tk_profiles")}</p>}
          <Field label={t("expires")} type="date" value={until} set={setUntil} min={inDays(1)} hint={t("tk_until_h")} error={error} field="expires_at" />
          <div className="row"><button className="main" disabled={busy || !scopes.length || !until}>{t("tk_make")}</button><button type="button" onClick={() => setAdding(false)}>{t("cancel")}</button></div>
        </Form></div>}
    </Fold>
  );
}

function Groups({ users }: { users: User[] }) {
  const groups = useLoad<Group[]>("/groups");
  const [open, setOpen] = useState("");
  const { error, busy, run } = useDo();
  const close = () => { setOpen(""); groups.reload(); };
  const names = (g: Group) => g.member_ids.map((id) => users.find((u) => u.id === id)?.name ?? "…").join(", ") || t("g_none");
  return (
    <div className="card"><h2>{t("groups")}</h2><p className="soft">{t("groups_h")}</p>
      <Err e={groups.error ?? error} />
      <ul className="list">{byName(groups.data ?? []).map((g) => <li key={g.id}>{open === g.id ? <GroupForm old={g} users={users} done={close} cancel={() => setOpen("")} /> : <><span><b>{g.name}</b><br /><span className="soft small">{names(g)}{g.external && ` · ${t("g_link")} (${g.external_name})`}</span></span>
        <span className="row"><button onClick={() => setOpen(g.id)}>{t("edit")}</button><button className="bad" disabled={busy} onClick={() => run(async () => { await del("/groups/" + g.id); close(); })}>{t("remove")}</button></span></>}</li>)}</ul>
      {open === "new" ? <GroupForm users={users} done={close} cancel={() => setOpen("")} /> : <button onClick={() => setOpen("new")}>{t("g_new")}</button>}
    </div>
  );
}

function GroupForm({ old, users, done, cancel }: { old?: Group; users: User[]; done: () => void; cancel: () => void }) {
  const [name, setName] = useState(old?.name ?? "");
  const [ids, setIds] = useState(old?.member_ids ?? []);
  const [linked, setLinked] = useState(!!old?.external);
  const [ext, setExt] = useState(old?.external_name ?? "");
  const { error, busy, run } = useDo();
  const body = () => ({ name, member_ids: linked ? [] : ids, ...(linked ? { external_name: ext } : {}) });
  return (
    <div className="sub"><Form go={() => run(async () => { await (old ? put("/groups/" + old.id, body()) : post("/groups", body())); done(); })}>
      <Field label={t("name")} value={name} set={setName} error={error} field="name" focus />
      <Check value={linked} set={setLinked} title={t("g_link")} text={t("g_link_h")} />
      {linked ? <Field label={t("g_ext")} value={ext} set={setExt} error={error} field="external_name" />
        : <><p><b>{t("g_members")}</b></p><div className="opts">{users.map((u) => <Check key={u.id} value={ids.includes(u.id)} set={(on) => setIds(on ? [...ids, u.id] : ids.filter((x) => x !== u.id))} title={u.name} />)}</div></>}
      <Err e={error} not={["name", "external_name"]} />
      <div className="row"><button className="main" disabled={busy || (linked && !ext.trim())}>{t("save")}</button><button type="button" onClick={cancel}>{t("cancel")}</button></div>
    </Form></div>
  );
}

// ---- settings

// The rules for guests must also be there after a restart of the server.
/** Create makes a new interface. Which names are possible is decided on the host. */
export function Create({ host }: { host: string }) {
  const hosts = useLoad<Host[]>("/hosts");
  const ifaces = useLoad<Iface[]>("/interfaces");
  const [at, setAt] = useState(host);
  const h = hosts.data?.find((x) => x.id === at) ?? hosts.data?.[0];
  if (hosts.error || !h || !ifaces.data) return <main className="narrow"><Err e={hosts.error ?? ifaces.error} /></main>;
  return (
    <main className="narrow"><div className="card">
      <Title>{t("new_title")}</Title>
      <HostPick hosts={hosts.data!} value={h.id} set={setAt} />
      {!h.online ? <p className="err">{t("e_agent_offline")}</p>
        : h.creatable_interfaces.length ? <CreateForm key={h.id} h={h} others={ifaces.data.filter((i) => i.host_id === h.id)} />
        : <><p>{t("new_none")}</p><ol><li><p>{t("new_none_1")}</p><Cmd text="HIDVEDO_AGENT_CREATE=wg1" /></li><li><p>{t("ag_allow_h")}</p><Cmd text={allow("create")} /></li></ol></>}
    </div></main>
  );
}

function CreateForm({ h, others }: { h: Host; others: Iface[] }) {
  const names = h.creatable_interfaces;
  const [name, setName] = useState(names[0]!);
  const [port, setPort] = useState(String(Math.max(51819, ...others.map((i) => i.listen_port)) + 1));
  // The same server as before is the best guess, then the address of this page.
  const [server, setServer] = useState(others[0]?.endpoint.replace(/:\d+$/, "") ?? (h.remote ? "" : location.hostname));
  const [range, setRange] = useState(() => `10.${20 + Math.floor(Math.random() * 200)}.${Math.floor(Math.random() * 256)}.0/24`);
  const [dns, setDns] = useState("");
  const [made, setMade] = useState<Iface>();
  const { error, busy, run } = useDo();
  const go = () => run(async () => setMade(await post<Iface>("/interfaces", { host_id: h.id, name, listen_port: Number(port) || 0, endpoint: `${server.trim()}:${port}`, ranges: words(range), dns: words(dns) })));
  if (made) return (
    <>
      <p className="note ok">{t("new_done", { name: made.name })}</p>
      <h2>{t("new_todo")}</h2>
      <ul><li>{t("new_todo_port", { port: made.listen_port })}</li><li>{t("new_todo_forward")}</li></ul>
      <div className="row nav"><a href={"#/interface/" + made.id}>{t("new_look")}</a><button className="main" onClick={() => { location.hash = "#/new"; }}>{t("connect_new")}</button></div>
    </>
  );
  return (
    <Form go={go}>
      <p>{t("new_intro")}</p>
      {names.length > 1 ? <Options legend={t("name")} value={name} set={setName} options={names.map((n) => ({ id: n, title: n, text: "" }))} /> : <p><b>{t("name")}:</b> {name}</p>}
      <Field label={t("new_server")} value={server} set={setServer} hint={t("new_server_h")} error={error} field="endpoint" />
      <Field label={t("new_port")} value={port} set={setPort} type="number" hint={t("new_port_h")} error={error} field="listen_port" />
      <Field label={t("range")} value={range} set={setRange} hint={t("new_range_h")} error={error} field="ranges" />
      <Field label={t("dns")} value={dns} set={setDns} hint={t("dns_h")} error={error} field="dns" />
      <Err e={error} not={["endpoint", "listen_port", "ranges", "dns"]} />
      <div className="row nav"><button type="button" onClick={() => { location.hash = "#/agent/" + h.id; }}>{t("cancel")}</button><button className="main" disabled={busy}>{t(busy ? "new_busy" : "new_go")}</button></div>
    </Form>
  );
}

const allow = (name: string) => `install -D -m 644 systemd/agent-permissions/${name}.conf /etc/systemd/system/hidvedo-agent.service.d/${name}.conf
${name === "guests" ? "install -m 644 systemd/hidvedo-agent-guests.service /etc/systemd/system/\n" : name === "create" ? "install -m 644 systemd/hidvedo-agent-start@.{path,service} /etc/systemd/system/\n" : ""}systemctl daemon-reload
${name === "guests" ? "systemctl enable --now hidvedo-agent-guests.service\n" : name === "create" ? "systemctl enable --now hidvedo-agent-start@wg1.path\n" : ""}systemctl try-restart hidvedo-agent.service`;

/** Status shows whether each part works. */
export function Status() {
  const status = useLoad<{ version: string; parts: Part[] }>("/status", 15_000);
  const cls = { ok: "on", warning: "w", error: "bad", off: "none" };
  const where: Record<string, string> = { agent: "#/agent", secret_store: "#/settings", login_service: "#/settings" };
  return (
    <main className="narrow">
      <Title>{t("nav_status")}</Title>
      <div className="card"><h2>{t("s_status")}</h2><Err e={status.error} />
        <ul className="list">{status.data?.parts.map((p) => <li key={p.name + (p.server ?? "")}><span><b>{where[p.name] ? <a href={where[p.name]}>{t("p_" + p.name)}</a> : t("p_" + p.name)}</b>{p.server && ` · ${p.server}`}{p.notice && <><br /><span className="small">{p.notice.code === "change_not_permitted" ? t("by_hand_t").replace(/[.].*/, ".") : explain(p.notice.code, p.notice.detail)}</span></>}<Facts part={p} /></span><span className={"badge " + cls[p.state]}>{t(p.state)}</span></li>)}</ul>
        <p className="soft small">{status.data?.version} · <a href="/licences.txt">MPL-2.0, …</a></p>
      </div>
    </main>
  );
}

/** Facts is a small expand with more about one part. */
function Facts({ part }: { part: Part }) {
  const byProxy = part.details?.some((d) => d.name === "encrypted_by" && d.value === "proxy") ?? false;
  const [proxy, setProxy] = useState("");
  useEffect(() => {
    // Only the browser sees who really answered: HídVédő itself never sends this header.
    if (byProxy) request("GET", "/health").then((r) => setProxy(r.headers.get("Server") ?? ""), () => {});
  }, [byProxy]);
  if (!part.details) return null;
  const shown = (name: string, value: string) => name === "encrypted_by" ? t("by_" + value) : name === "valid_until" ? date(value) : value;
  const rows = part.details.map((d) => [t("d_" + d.name), shown(d.name, d.value)]);
  if (byProxy) rows.splice(1, 0, [t("d_proxy"), proxy || t("proxy_unnamed")]);
  return <details className="facts small"><summary>{t("details")}</summary><dl>{rows.map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}</dl></details>;
}

/** AgentPage shows what the agent may do, and how an admin of the server changes that. */
export function AgentPage({ id }: { id: string }) {
  const hosts = useLoad<Host[]>("/hosts", 4000);
  const ifaces = useLoad<Iface[]>("/interfaces");
  const peers = useAll<Peer>("/peers");
  const h = hosts.data?.find((x) => x.id === id) ?? hosts.data?.[0];
  const several = (hosts.data?.length ?? 0) > 1;
  const name = (k: string) => { const p = peers.data?.find((x) => x.public_key === k); return p ? <a href={"#/device/" + p.id}>{p.name}</a> : <span className="key">{k}</span>; };
  return (
    <main className="narrow">
      <Title>{t("nav_agent")}</Title>
      <p>{t("ag_intro")}</p>
      <Err e={hosts.error} />
      {hosts.data && h && <Servers hosts={hosts.data} h={h} reload={hosts.reload} />}
      {several && <h2>{h?.name}</h2>}
      <div className="card"><h2>{t("iface")}</h2><ul className="list">{ifaces.data?.filter((i) => i.host_id === h?.id).map((i) => <li key={i.id}><a href={"#/interface/" + i.id}><b>{i.name}</b></a><span>{i.endpoint}</span></li>)}</ul>{h?.online && <p><a href={"#/import/" + h.id}>{t("imp_title")}</a> · <a href={"#/create/" + h.id}>{t("new_title")}</a></p>}</div>
      {h && !h.online && h.joined && <div className="card"><p className="err">{t("ag_offline")}</p><Cmd text={(h.remote ? "journalctl -u hidvedo-agent-link -n 20\n" : "") + "journalctl -u hidvedo-agent -n 20"} />{h.last_seen && <p className="soft">{t("srv_seen", { at: date(h.last_seen) })}</p>}</div>}
      {h && (h.remote || several) && <HostCard key={h.id} h={h} reload={hosts.reload} />}
      {h?.online && <>
        <div className="card"><h2>{t("perm_title")}</h2>
          <ul className="list">{["read", "change", "guests", "interface", "key_copy", "create", "logs", "debug"].map((p) => {
            const on = p === "read" || !!h.permissions[p];
            return <li key={p}><span><b>{t("perm_" + p)}</b>{!on && <details><summary>{t("ag_allow")}</summary>{p === "create" && <><p>{t("new_none_1")}</p><Cmd text="HIDVEDO_AGENT_CREATE=wg1" /></>}<p>{t("ag_allow_h")}</p><Cmd text={allow(p.replace("_", "-"))} /></details>}</span><span className={"badge " + (on ? "on" : "none")}>{t(on ? "yes" : "no")}</span></li>;
          })}</ul></div>
        <div className="card"><h2>{t("ag_limits")}</h2>
          <table><tbody>
            <tr><th>{t("lim_range")}</th><td>{h.limits.ranges.join(", ") || t("ag_no_range")}</td></tr>
            <tr><th>{t("lim_networks")}</th><td>{h.limits.networks.join(", ") || t("ag_none")}</td></tr>
            <tr><th>{t("lim_protected")}</th><td>{h.limits.protected.length ? h.limits.protected.map((k) => <div key={k}>{name(k)}</div>) : t("ag_none")}</td></tr>
          </tbody></table>
          <details><summary>{t("ag_change")}</summary>
            <p>{t("ag_change_1")}</p><Cmd text={`HIDVEDO_AGENT_RANGE=${h.limits.ranges.join(",")}\nHIDVEDO_AGENT_PROTECTED=${h.limits.protected.join(",")}\nHIDVEDO_AGENT_NETWORKS=${h.limits.networks.join(",")}`} />
            <p>{t("ag_change_2")}</p><Cmd text="systemctl try-restart hidvedo-agent.service" />
            <p className="soft">{t("ag_ansible")}</p>
          </details></div>
      </>}
    </main>
  );
}

/** Servers lists the WireGuard servers and connects another one. */
function Servers({ hosts, h, reload }: { hosts: Host[]; h: Host; reload: () => void }) {
  const [adding, setAdding] = useState(false);
  const [name, setName] = useState("");
  const [code, setCode] = useState<JoinCode>();
  const { error, busy, run } = useDo();
  const state = (x: Host) => (x.online ? ["on", "srv_on"] : !x.joined ? ["w", "srv_waiting"] : ["bad", "srv_off"]) as [string, string];
  return (
    <div className="card"><h2>{t("srv_title")}</h2>
      <ul className="list">{hosts.map((x) => <li key={x.id}><span>{x.id === h.id ? <b>{x.name}</b> : <a href={"#/agent/" + x.id}><b>{x.name}</b></a>}</span><span className={"badge " + state(x)[0]}>{t(state(x)[1])}</span></li>)}</ul>
      {code ? <JoinSteps j={code} joined={!!hosts.find((x) => x.id === code.host.id)?.online} />
        : adding ? <div className="sub"><Form go={() => run(async () => { setCode(await post<JoinCode>("/hosts", { name })); reload(); })}>
          <Field label={t("name")} value={name} set={setName} hint={t("srv_name_h")} error={error} field="name" focus />
          <Err e={error} not={["name"]} />
          <div className="row"><button className="main" disabled={busy}>{t("srv_make")}</button><button type="button" onClick={() => setAdding(false)}>{t("cancel")}</button></div>
        </Form></div>
          : <button onClick={() => setAdding(true)}>{t("srv_add")}</button>}
    </div>
  );
}

/** JoinSteps says what to do on the new server. */
function JoinSteps({ j, joined }: { j: JoinCode; joined: boolean }) {
  if (joined) return <div className="note ok" role="status"><p>{t("srv_done", { name: j.host.name })}</p><p><a href={"#/import/" + j.host.id}>{t("imp_title")}</a> · <a href={"#/agent/" + j.host.id}>{t("srv_look")}</a></p></div>;
  return (
    <div className="note" role="status">
      <ol>
        <li>{t("srv_1")}</li>
        <li>{t("srv_2")}<Cmd text={`hidvedo-agent join ${j.address}`} /></li>
        <li>{t("srv_3", { at: date(j.expires_at) })}<Cmd text={j.join_code} /></li>
        <li>{t("srv_4")}<Cmd text={"systemctl enable hidvedo-agent-link.service\nsystemctl restart hidvedo-agent-link.service"} /></li>
      </ol>
      <p className="soft">{t("srv_wait")}</p>
    </div>
  );
}

/** HostCard changes the entry of another server. */
function HostCard({ h, reload }: { h: Host; reload: () => void }) {
  const [name, setName] = useState(h.name);
  const [code, setCode] = useState<JoinCode>();
  const { error, busy, run } = useDo();
  return (
    <Fold title={t("srv_entry")} state={h.name} badge="" open={!h.joined}>
      <Form go={() => run(async () => { await patch("/hosts/" + h.id, { name }); reload(); })}>
        <Field label={t("name")} value={name} set={setName} error={error} field="name" />
        <Err e={error} not={["name"]} />
        <button disabled={busy || name === h.name}>{t("save")}</button>
      </Form>
      {h.remote && <><h2>{t("srv_code")}</h2>
      {code ? <JoinSteps j={code} joined={h.online && !h.join_code_until} /> : <><p className="soft">{t(h.joined ? "srv_code_h" : "srv_code_new")}</p>
        <button disabled={busy} onClick={() => run(async () => { setCode(await post<JoinCode>(`/hosts/${h.id}/join-code`)); reload(); })}>{t("srv_make")}</button></>}
      <h2>{t("srv_forget")}</h2>
      <Sure label={t("srv_forget")} hint={t("srv_forget_h")} busy={busy} go={() => run(async () => { await del("/hosts/" + h.id); location.hash = "#/agent"; reload(); })} /></>}
    </Fold>
  );
}

/** Looks is the name, logo and colour of the organisation. Changes show at once, but only here until they are saved. */
function Looks({ open }: { open: boolean }) {
  const [saved, setSaved] = useState<Brand>(brand);
  const [v, setV] = useState<Brand>(brand);
  const { error, setError, busy, run } = useDo();
  const own = !!(saved.name || saved.color || saved.logo);
  const look = (b: Brand) => { show(b); dispatchEvent(new Event("brand")); };
  const set = (x: Partial<Brand>) => { setError(undefined); const b = { ...v, ...x }; setV(b); look(b); };
  useEffect(() => () => { look(saved); }, [saved]); // leaving without saving
  const pick = (f?: File) => {
    if (!f) return;
    const r = new FileReader();
    r.onload = () => set({ logo: String(r.result) });
    r.readAsDataURL(f);
  };
  return (
    <Fold title={t("b_title")} state={t(own ? "b_own" : "b_usual")} badge={own ? "on" : "none"} open={open}>
      <Form go={() => run(async () => { const b = await put<Brand>("/brand", v); setSaved(b); setV(b); })}>
        <p>{t("b_intro")}</p>
        <Field label={t("b_name")} value={v.name} set={(name) => set({ name })} hint={t("b_name_h")} error={error} field="name" />
        <label className="f" htmlFor="logo">{t("b_logo")}</label>
        <input id="logo" type="file" accept=".svg,.png,.jpg,.jpeg,.webp" onChange={(e) => pick(e.target.files?.[0])} />
        <p className="soft small">{t("b_logo_h")}</p>
        {v.logo && <p><button type="button" className="link" onClick={() => set({ logo: "" })}>{t("b_logo_off")}</button></p>}
        <label className="f" htmlFor="color">{t("b_color")}</label>
        <input id="color" type="color" value={v.color || "#0c6b64"} onChange={(e) => set({ color: e.target.value })} />
        <p className="soft small">{t("b_color_h")}</p>
        {v.color && <p><button type="button" className="link" onClick={() => set({ color: "" })}>{t("b_color_off")}</button></p>}
        <Err e={error} not={["name"]} />
        <button className="main" disabled={busy}>{t("save")}</button>
      </Form>
    </Fold>
  );
}

export function Settings() {
  const store = useLoad<StoreInfo>("/settings/secret-store");
  const login = useLoad<LoginInfo>("/settings/login-service");
  const ldap = useLoad<LdapInfo>("/settings/ldap");
  const [first] = useState(() => firstVisit("settings"));
  return (
    <main className="narrow">
      <Title>{t("nav_settings")}</Title>
      <Err e={login.error ?? ldap.error ?? store.error} />
      {login.data && <LoginService old={login.data} open={first} done={login.reload} />}
      {ldap.data && <Ldap old={ldap.data} open={first} done={ldap.reload} />}
      {store.data && <Store old={store.data} open={first || !store.data.chosen} done={store.reload} />}
      <Looks open={first} />
    </main>
  );
}

function Ldap({ old, open, done }: { old: LdapInfo; open: boolean; done: () => void }) {
  const [v, setV] = useState({ address: old.address ?? "", bind_dn: old.bind_dn ?? "", password: "", base_dn: old.base_dn ?? "", user_group: old.user_group ?? "", admin_group: old.admin_group ?? "", login_attribute: old.login_attribute ?? "uid", group_base_dn: old.group_base_dn ?? "", ca_file: old.ca_file ?? "" });
  const [tls, setTls] = useState(!!old.start_tls);
  const [ok, setOk] = useState<Notice[]>();
  const [off, setOff] = useState(false);
  const { error, busy, run } = useDo();
  const f = (k: keyof typeof v, label: string, hint?: string, type?: string) => <Field label={label} value={v[k]} set={(x) => setV({ ...v, [k]: x })} hint={hint} type={type} auto={type && "new-password"} error={error} field={k} />;
  const save = () => { setOk(undefined); return run(async () => {
    setOk((await put<{ warnings: Notice[] }>("/settings/ldap", { ...v, start_tls: tls })).warnings);
    setV({ ...v, password: "" });
    done();
  }); };
  const card = (x: ReactNode) => <Fold title="LDAP" state={t(old.active ? "on" : "off")} badge={old.active ? "on" : "none"} open={open}>{x}</Fold>;
  if (old.set_on_host) return card(<p>{t("l_host", { issuer: old.address ?? "" })}</p>);
  return card(
    <Form go={save}>
      <p>{t("d_intro")}</p>
      {f("address", t("d_address"), t("d_address_h"))}
      {v.address.startsWith("ldap://") && <Check value={tls} set={setTls} title={t("d_tls")} text={t("d_tls_h")} />}
      {f("bind_dn", t("d_bind"), t("d_bind_h"))}
      {f("password", t("password"), old.active ? t("l_secret_h") : undefined, "password")}
      {f("base_dn", t("d_base"), t("d_base_h"))}
      {f("user_group", t("l_users"), t("d_users_h"))}
      {f("admin_group", t("l_admins"), t("l_admins_h"))}
      {f("login_attribute", t("d_field"), t("d_field_h"))}
      {f("group_base_dn", t("d_groups"), t("d_groups_h"))}
      {f("ca_file", t("s_ca"), t("d_ca_h"))}
      <Err e={error} not={Object.keys(v)} />
      {ok && <div className="note" role="status"><p>{t("l_ok")}</p>{ok.map((n) => <p key={n.code}>{explain(n.code, n.detail)}</p>)}</div>}
      <div className="row"><button className="main" disabled={busy}>{t("l_save")}</button>
        {old.active && !off && <button type="button" onClick={() => setOff(true)}>{t("l_off")}</button>}</div>
      {off && <div className="note"><p>{t("d_off_h")}</p><div className="row"><button type="button" className="bad" disabled={busy} onClick={() => run(async () => { await del("/settings/ldap"); setOff(false); setOk(undefined); done(); })}>{t("l_off")}</button><button type="button" onClick={() => setOff(false)}>{t("cancel")}</button></div></div>}
    </Form>);
}

function LoginService({ old, open, done }: { old: LoginInfo; open: boolean; done: () => void }) {
  const [v, setV] = useState({ name: old.name ?? "", issuer: old.issuer ?? "", client_id: old.client_id ?? "", client_secret: "", admin_group: old.admin_group ?? "", user_group: old.user_group ?? "", groups_claim: old.groups_claim ?? "groups" });
  const [ok, setOk] = useState<Notice[]>();
  const [off, setOff] = useState(false);
  const { error, busy, run } = useDo();
  const f = (k: keyof typeof v, label: string, hint?: string, type?: string) => <Field label={label} value={v[k]} set={(x) => setV({ ...v, [k]: x })} hint={hint} type={type} error={error} field={k} />;
  const save = () => { setOk(undefined); return run(async () => {
    setOk((await put<{ warnings: Notice[] }>("/settings/login-service", v)).warnings);
    setV({ ...v, client_secret: "" });
    done();
  }); };
  const card = (x: ReactNode) => <Fold title={t("l_title")} state={t(old.active ? "on" : "off")} badge={old.active ? "on" : "none"} open={open}>{x}</Fold>;
  if (old.set_on_host) return card(<p>{t("l_host", { issuer: old.issuer ?? "" })}</p>);
  if (!old.callback_url) return card(<p>{t("e_public_url_missing")}</p>);
  return card(
    <Form go={save}>
      <p>{t("l_intro")}</p>
      <p>{t("l_callback")}</p><Cmd text={old.callback_url} />
      {f("issuer", t("l_issuer"), t("l_issuer_h"))}
      {f("client_id", t("l_client"))}
      {f("client_secret", t("l_secret"), old.active ? t("l_secret_h") : undefined, "password")}
      {f("user_group", t("l_users"), t("l_users_h"))}
      {f("admin_group", t("l_admins"), t("l_admins_h"))}
      {f("name", t("l_name"), t("l_name_h"))}
      {f("groups_claim", t("l_claim"), t("l_claim_h"))}
      <Err e={error} not={Object.keys(v)} />
      {ok && <div className="note" role="status"><p>{t("l_ok")}</p>{ok.map((n) => <p key={n.code}>{explain(n.code, n.detail)}</p>)}</div>}
      <div className="row"><button className="main" disabled={busy}>{t("l_save")}</button>
        {old.active && !off && <button type="button" onClick={() => setOff(true)}>{t("l_off")}</button>}</div>
      {off && <div className="note"><p>{t("l_off_h")}</p><div className="row"><button type="button" className="bad" disabled={busy} onClick={() => run(async () => { await del("/settings/login-service"); setOff(false); setOk(undefined); done(); })}>{t("l_off")}</button><button type="button" onClick={() => setOff(false)}>{t("cancel")}</button></div></div>}
    </Form>);
}

function Store({ old, open, done }: { old: StoreInfo; open: boolean; done: () => void }) {
  const [mode, setMode] = useState<string>(old.chosen ? old.mode : "secret_manager");
  const [v, setV] = useState({ address: old.address ?? "", path: old.path ?? "secret/hidvedo", role_id: old.role_id ?? "", secret_id: "", ca_file: old.ca_file ?? "" });
  const [place, setPlace] = useState<string>(old.master_key);
  const [k, setK] = useState({ address: old.transit?.address ?? "", key_name: old.transit?.key_name ?? "transit/hidvedo", role_id: old.transit?.role_id ?? "", secret_id: "", ca_file: old.transit?.ca_file ?? "" });
  const [backup, setBackup] = useState(false);
  const [ok, setOk] = useState<Notice[]>();
  const { error, busy, run } = useDo();
  const set = (k: keyof typeof v) => (x: string) => setV({ ...v, [k]: x });
  const setKey = (x: keyof typeof k) => (y: string) => setK({ ...k, [x]: y });
  const keyAway = mode === "database" && place === "secret_manager";
  const save = () => { setOk(undefined); return run(async () => {
    const body = mode === "secret_manager" ? { mode, ...v, ca_file: v.ca_file || undefined } : keyAway ? { mode, master_key: place, transit: { ...k, ca_file: k.ca_file || undefined } } : mode === "database" ? { mode, master_key: "file", backup_confirmed: backup } : { mode };
    setOk((await put<{ warnings: Notice[] }>("/settings/secret-store", body)).warnings);
    setV({ ...v, secret_id: "" });
    setK({ ...k, secret_id: "" });
    setBackup(false);
    done();
  }); };
  const fields = ["address", "path", "role_id", "secret_id", "ca_file", ...["address", "key_name", "role_id", "secret_id", "ca_file"].map((x) => "transit." + x)];
  return (
    <Fold title={t("s_card")} state={t(!old.chosen ? "warning" : old.mode === "secret_manager" ? "s_at_vault" : old.mode === "database" ? "s_at_db" : "s_at_none")} badge={old.chosen ? "on" : "w"} open={open}><Form go={save}>
      <p><b>{t("s_title")}</b></p>
      <Options legend={t("s_title")} value={mode} set={(m) => { setMode(m); setOk(undefined); }} options={[{ id: "secret_manager", title: t("s_manager"), text: t("s_manager_d") }, { id: "database", title: t("s_db"), text: t("s_db_d") }, { id: "none", title: t("s_none"), text: t("s_none_d") }]} />
      {mode === "secret_manager" && <div className="sub">
        <Field label={t("s_address")} value={v.address} set={set("address")} error={error} field="address" />
        <Field label={t("s_path")} value={v.path} set={set("path")} hint={t("s_path_h")} error={error} field="path" />
        <Field label={t("s_role")} value={v.role_id} set={set("role_id")} error={error} field="role_id" />
        <Field label={t("s_secret")} value={v.secret_id} set={set("secret_id")} type="password" error={error} field="secret_id" />
        <Field label={t("s_ca")} value={v.ca_file} set={set("ca_file")} error={error} field="ca_file" />
      </div>}
      {mode === "database" && <div className="sub">
        <p><b>{t("k_title")}</b></p>
        <Options legend={t("k_title")} value={place} set={(m) => { setPlace(m); setOk(undefined); }} options={[{ id: "file", title: t("k_file"), text: t("k_file_d") }, { id: "secret_manager", title: t("k_manager"), text: t("k_manager_d") }]} />
        {place === "file" && <Check value={backup} set={setBackup} title={t("s_backup")} />}
        {keyAway && <>
          <Field label={t("s_address")} value={k.address} set={setKey("address")} error={error} field="transit.address" />
          <Field label={t("k_name")} value={k.key_name} set={setKey("key_name")} hint={t("k_name_h")} error={error} field="transit.key_name" />
          <Field label={t("s_role")} value={k.role_id} set={setKey("role_id")} error={error} field="transit.role_id" />
          <Field label={t("s_secret")} value={k.secret_id} set={setKey("secret_id")} type="password" error={error} field="transit.secret_id" />
          <Field label={t("s_ca")} value={k.ca_file} set={setKey("ca_file")} error={error} field="transit.ca_file" />
        </>}
      </div>}
      <Err e={error} not={fields} />
      {ok && <div className="note" role="status"><p>{t(mode === "secret_manager" ? "s_ok" : keyAway ? "k_ok" : "s_saved")}</p>{ok.map((n) => <p key={n.code}>{explain(n.code, n.detail)}</p>)}</div>}
      <p><button className="main" disabled={busy}>{t(mode === "secret_manager" || keyAway ? "s_check" : "save")}</button></p>
    </Form></Fold>
  );
}

// ---- change log

export function Log() {
  const first = useLoad<Page<Change>>("/changes?limit=50");
  const [more, setMore] = useState<Page<Change>>();
  const { error, busy, run } = useDo();
  const last = more ?? first.data;
  return (
    <main className="narrow"><Title>{t("nav_log")}</Title><div className="card">
      <Err e={first.error ?? error} />
      <LogList items={[...(first.data?.items ?? []), ...(more?.items ?? [])]} />
      {last?.next_cursor && <button disabled={busy} onClick={() => run(async () => { const p = await get<Page<Change>>(`/changes?limit=50&cursor=${last.next_cursor}`); setMore({ items: [...(more?.items ?? []), ...p.items], next_cursor: p.next_cursor }); })}>{t("more")}</button>}
    </div></main>
  );
}
