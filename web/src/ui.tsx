// SPDX-License-Identifier: MPL-2.0

import qrcode from "qrcode-generator";
import { Component, type FormEvent, type ReactNode, useCallback, useEffect, useId, useRef, useState } from "react";
import { ApiError, all, get, loginAgain } from "./api.ts";
import { explain, has, t } from "./i18n.ts";
import type { Host, Iface } from "./types.ts";

/** useLoad loads something, again every few seconds if wanted. */
export function useLoad<T>(path: string | null, every = 0, how: (path: string) => Promise<unknown> = get) {
  const [data, setData] = useState<T>();
  const [error, setError] = useState<ApiError>();
  const [turn, setTurn] = useState(0);
  useEffect(() => {
    if (!path) return;
    let gone = false;
    let timer = 0;
    const load = async () => {
      try {
        const d = (await how(path)) as T;
        if (!gone) {
          setData(d);
          setError(undefined);
        }
      } catch (e) {
        if (!gone) setError(e instanceof ApiError ? e : new ApiError(0, { code: "internal_error" }));
      }
      // Not in the background: that would keep the session alive for ever.
      if (!gone && every) timer = window.setTimeout(() => (document.hidden ? wait() : load()), every);
    };
    const wait = () => {
      timer = window.setTimeout(() => (document.hidden ? wait() : load()), every);
    };
    load();
    return () => {
      gone = true;
      clearTimeout(timer);
    };
  }, [path, every, turn, how]);
  return { data, error, reload: useCallback(() => setTurn((n) => n + 1), []) };
}

/** useAll loads a whole list, however long it is. */
export const useAll = <T,>(path: string | null) => useLoad<T[]>(path, 0, all);

let kept = false;
/** useKeep asks before people leave something that can't be shown again. */
export function useKeep(on: boolean) {
  useEffect(() => {
    if (!on) return;
    kept = true;
    const warn = (e: BeforeUnloadEvent) => e.preventDefault();
    addEventListener("beforeunload", warn);
    return () => {
      kept = false;
      removeEventListener("beforeunload", warn);
    };
  }, [on]);
}
export const isKept = () => kept;
/** mayLeave asks, if there is something to lose. */
export const mayLeave = () => !kept || confirm(t("once_leave"));

/** useDo runs an action and keeps its error. */
export function useDo() {
  const [error, setError] = useState<ApiError>();
  const [busy, setBusy] = useState(false);
  const run = async (f: () => Promise<unknown>, failed?: (e: ApiError) => void) => {
    setBusy(true);
    setError(undefined);
    try {
      await f();
      return true;
    } catch (e) {
      if (!(e instanceof ApiError)) throw e;
      setError(e);
      failed?.(e);
      return false;
    } finally {
      setBusy(false);
    }
  };
  return { error, setError, busy, run };
}

// What a field is called on the page, for errors that aren't shown next to it.
const labels: Record<string, string> = { name: "name", owner: "owner", expires_at: "expires", access: "reach", address: "address", port: "port", protocol: "protocol", password: "password", public_key: "pubkey", private_key: "privkey", routed_networks: "behind" };
const fieldName = (f: string) => (labels[f] && has(labels[f]) ? t(labels[f]) + ": " : "");

export function Err({ e, not = [] }: { e?: ApiError; not?: string[] }) {
  const again = useDo();
  if (!e) return null;
  const rest = Object.entries(e.fields).filter(([f]) => !not.includes(f));
  if (Object.keys(e.fields).length && !rest.length) return null; // shown at the fields
  return (
    <div className="err" role="alert">
      {rest.length ? rest.map(([f, x]) => <p key={f}>{fieldName(f)}{explain(x.code, x.detail)}</p>) : explain(e.code, e.detail, e.params)}
      {e.code === "login_again_needed" && <p><button type="button" disabled={again.busy} onClick={() => again.run(loginAgain)}>{t("login")}</button></p>}
      {again.error && <p>{t("logout_failed")}</p>}
    </div>
  );
}

export function Field(p: { label: string; value: string; set: (v: string) => void; type?: string; hint?: string; error?: ApiError; field?: string; auto?: string; area?: boolean; focus?: boolean; min?: string }) {
  const id = useId();
  const x = p.field ? p.error?.fields[p.field] : undefined;
  const same = {
    id, value: p.value, autoComplete: p.auto ?? (p.type === "password" ? "new-password" : "off") /* or browsers fill in the login password */, spellCheck: false, autoFocus: p.focus, "aria-invalid": !!x,
    "aria-describedby": x || p.hint ? id + "h" : undefined,
    onChange: (e: { target: { value: string } }) => p.set(e.target.value),
  };
  return (
    <>
      <label className="f" htmlFor={id}>{p.label}</label>
      {p.area ? <textarea rows={2} {...same} /> : <input type={p.type ?? "text"} min={p.min} {...same} />}
      <div id={id + "h"}>
        {x && <p className="err">{explain(x.code, x.detail)}</p>}
        {p.hint && <p className="soft small">{p.hint}</p>}
      </div>
    </>
  );
}

export function Select(p: { label: string; value: string; set: (v: string) => void; options: [string, string][] }) {
  const id = useId();
  return (
    <>
      <label className="f" htmlFor={id}>{p.label}</label>
      <select className="f" id={id} value={p.value} onChange={(e) => p.set(e.target.value)}>
        {p.options.map(([v, n]) => <option key={v} value={v}>{n}</option>)}
      </select>
    </>
  );
}

export type Opt = { id: string; title: string; text?: string; off?: boolean };
export function Options(p: { legend: string; value: string; set: (v: string) => void; options: Opt[]; wide?: boolean }) {
  const name = useId();
  return (
    <fieldset className={"opts" + (p.wide ? " wide" : "")} aria-label={p.legend}>
      {p.options.map((o) => (
        <label className="opt" key={o.id}>
          <input type="radio" name={name} value={o.id} checked={p.value === o.id} disabled={o.off} onChange={() => p.set(o.id)} />
          <span><b>{o.title}</b>{o.text && <span className="soft small">{o.text}</span>}</span>
        </label>
      ))}
    </fieldset>
  );
}

export const Check = (p: { value: boolean; set: (v: boolean) => void; title: string; text?: string }) => (
  <label className="opt">
    <input type="checkbox" checked={p.value} onChange={(e) => p.set(e.target.checked)} />
    <span><b>{p.title}</b>{p.text && <span className="soft small">{p.text}</span>}</span>
  </label>
);

export const Form = (p: { go: () => void; children: ReactNode }) => (
  <form noValidate onSubmit={(e: FormEvent) => { e.preventDefault(); p.go(); }}>{p.children}</form>
);

export function Title({ children }: { children: ReactNode }) {
  const r = useRef<HTMLHeadingElement>(null);
  useEffect(() => r.current?.focus(), []); // screen readers start here
  return <h1 ref={r} tabIndex={-1}>{children}</h1>;
}

export function Copy({ text, done }: { text: string; done?: () => void }) {
  const [ok, setOk] = useState(false);
  const [failed, setFailed] = useState(false);
  if (!navigator.clipboard) return null; // without HTTPS
  return (
    <button type="button" className="link" onClick={() => navigator.clipboard.writeText(text).then(() => { setFailed(false); setOk(true); done?.(); setTimeout(() => setOk(false), 2000); }, () => setFailed(true))}>
      {t(failed ? "copy_failed" : ok ? "copied" : "copy")}
    </button>
  );
}

export const Cmd = ({ text }: { text: string }) => (
  <div className="cmd"><pre><code>{text}</code></pre><Copy text={text} /></div>
);

/** Sure asks once more before something that can't be taken back. */
export function Sure(p: { label: string; hint: string; go: () => void; busy?: boolean }) {
  const [asked, setAsked] = useState(false);
  if (!asked) return <button type="button" className="bad" onClick={() => setAsked(true)}>{p.label}</button>;
  return (
    <div className="note w" role="group" aria-label={p.label}>
      <p>{p.hint}</p>
      <div className="row">
        <button type="button" className="bad" disabled={p.busy} onClick={() => { setAsked(false); p.go(); }}>{p.label}</button>
        <button type="button" autoFocus onClick={() => setAsked(false)}>{t("cancel")}</button>
      </div>
    </div>
  );
}

/** Picture shows an SVG. As a picture it can't run anything. */
export function Picture({ svg, alt }: { svg: string; alt: string }) {
  const [url, setUrl] = useState("");
  useEffect(() => {
    const u = URL.createObjectURL(new Blob([svg], { type: "image/svg+xml" }));
    setUrl(u);
    return () => URL.revokeObjectURL(u);
  }, [svg]);
  return <div className="qr">{url && <img src={url} alt={alt} />}</div>;
}

export function Qr({ text, alt }: { text: string; alt: string }) {
  const q = qrcode(0, "M");
  q.addData(text);
  q.make();
  return <Picture svg={q.createSvgTag({ scalable: true, margin: 4 })} alt={alt} />;
}

export function saveFile(name: string, text: string) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([text], { type: "application/octet-stream" }));
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

/** Guard shows a message if a view has an error, instead of an empty page. */
export class Guard extends Component<{ children: ReactNode }, { failed: boolean }> {
  override state = { failed: false };
  static getDerivedStateFromError() {
    return { failed: true };
  }
  override render() {
    return this.state.failed ? <main className="narrow"><p className="err" role="alert">{t("e_internal_error")}</p><button onClick={() => location.reload()}>{t("retry")}</button></main> : this.props.children;
  }
}

/** firstVisit says whether this browser sees a page for the first time. */
export function firstVisit(page: string): boolean {
  try {
    const key = "seen-" + page, first = !localStorage.getItem(key);
    localStorage.setItem(key, "1");
    return first;
  } catch {
    return true; // the browser remembers nothing
  }
}

/** HostPick asks which WireGuard server is meant. With only one, there is nothing to ask. */
export function HostPick({ hosts, value, set }: { hosts: Host[]; value: string; set: (id: string) => void }) {
  if (hosts.length < 2) return null;
  return <Select label={t("srv")} value={value} set={set} options={hosts.map((h) => [h.id, h.name])} />;
}

/** onHost names an interface; with several servers also where it is. */
export const onHost = (i: Iface, hosts?: Host[]) => (hosts && hosts.length > 1 ? `${i.name} (${hosts.find((h) => h.id === i.host_id)?.name ?? "…"})` : i.name);

/** Fold is a card that can be closed. Its state stays visible. */
export function Fold(p: { title: string; state: string; badge: string; open: boolean; children: ReactNode }) {
  const [open, setOpen] = useState(p.open);
  return (
    <details className="card fold" open={open} onToggle={(e) => setOpen(e.currentTarget.open)}>
      <summary><h2>{p.title}</h2><span className={"badge " + p.badge}>{p.state}</span></summary>
      {p.children}
    </details>
  );
}
