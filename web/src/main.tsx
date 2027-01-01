// SPDX-License-Identifier: MPL-2.0

import { StrictMode, useCallback, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { AgentPage, Catalog, Create, Import, Interface, Log, Settings, Status, Users } from "./admin.tsx";
import { type ApiError, del, get, logout, onLoggedOut, patch, put } from "./api.ts";
import { brand, show } from "./brand.ts";
import { Device, Devices, Wizard } from "./devices.tsx";
import { language, languages, pick, setLanguage, t } from "./i18n.ts";
import { Enrol, Login, SecondFactor, Setup, setupFinished } from "./login.tsx";
import "./style.css";
import type { Brand, Factor, Step, User } from "./types.ts";
import { Err, Field, Form, Guard, Select, Title, isKept, mayLeave, useDo, useLoad } from "./ui.tsx";

type View = { at: "load" } | { at: "setup" } | { at: "login"; again?: boolean } | { at: "factor"; step: Step } | { at: "enrol" } | { at: "in"; me: User };

const theme = (x: string) => {
  if (x === "light" || x === "dark") document.documentElement.dataset["theme"] = x;
  else delete document.documentElement.dataset["theme"];
};

function useHash() {
  const [h, setH] = useState(location.hash);
  useEffect(() => {
    let now = location.hash;
    const f = () => {
      if (location.hash !== now && !mayLeave()) return history.replaceState(null, "", now || "#/");
      now = location.hash;
      setH(now);
    };
    addEventListener("hashchange", f);
    return () => removeEventListener("hashchange", f);
  }, []);
  return h.replace(/^#\/?/, "").split("/");
}

function App() {
  const [view, setView] = useState<View>({ at: "load" });
  const [lang, setLang] = useState(language());
  const [error, setError] = useState<ApiError>();
  const leave = useDo();
  const speak = useCallback((l: string) => {
    setLanguage(l);
    document.documentElement.lang = l;
    setLang(l);
  }, []);
  const [, looks] = useState<Brand>();
  useEffect(() => {
    const changed = () => looks(brand());
    addEventListener("brand", changed);
    get<Brand>("/brand").then((b) => { show(b); changed(); }, () => {});
    return () => removeEventListener("brand", changed);
  }, []);
  const start = useCallback(async () => {
    setError(undefined);
    try {
      if (!(await setupFinished())) return setView({ at: "setup" });
      const { user } = await get<{ user: User }>("/me");
      speak(user.language);
      theme(user.theme);
      if (location.search) history.replaceState(null, "", "/" + location.hash);
      setView({ at: "in", me: user });
    } catch (e) {
      const x = e as ApiError;
      if (x.status === 401) setView({ at: "login" });
      else setError(x);
    }
  }, [speak]);
  useEffect(() => {
    speak(pick(navigator.languages));
    // A profile that can't be shown again stays until it is saved.
    onLoggedOut((again) => { if (again || !isKept()) setView({ at: "login", again }); });
    start();
  }, [start, speak]);
  const next = (s: Step) => (s.complete ? start() : setView(s.must_enrol ? { at: "enrol" } : { at: "factor", step: s }));

  return (
    <div key={lang}>
      {location.protocol === "http:" && <div className="top" role="note">{t("plain")}</div>}
      <header>
        <a className="logo" href="#/"><img src={brand().logo || "/logo.svg"} alt="" />{brand().name || "HídVédő"}</a>
        {view.at !== "in" && <select aria-label={t("language")} value={lang} onChange={(e) => speak(e.target.value)}>{Object.entries(languages).map(([k, l]) => <option key={k} value={k}>{l.name}</option>)}</select>}
        {view.at === "in" && <span className="row"><ThemeButton me={view.me} changed={(me) => setView({ at: "in", me })} /><a className="button" href="#/me" title={t("nav_me")}>{view.me.name}</a><button disabled={leave.busy} onClick={() => mayLeave() && leave.run(async () => { await logout(); setView({ at: "login" }); location.hash = "#/"; })}>{t("logout")}</button></span>}
      </header>
      {view.at === "in" && leave.error && <div className="top err" role="alert">{t("logout_failed")}</div>}
      {error ? <main className="narrow"><Err e={error} /><button onClick={start}>{t("retry")}</button></main>
        : view.at === "load" ? <main><p>{t("load")}</p></main>
        : view.at === "setup" ? <Setup done={next} />
        : view.at === "login" ? <Login done={next} again={view.again} />
        : view.at === "factor" ? <SecondFactor step={view.step} done={start} again={() => setView({ at: "login" })} />
        : view.at === "enrol" ? <main className="narrow"><Enrol must done={start} /></main>
        : <Inside me={view.me} changed={start} />}
    </div>
  );
}

/** ThemeButton switches between light and dark. "As the device" is on the page of the account. */
function ThemeButton({ me, changed }: { me: User; changed: (me: User) => void }) {
  const dark = me.theme === "dark" || me.theme !== "light" && matchMedia("(prefers-color-scheme: dark)").matches;
  const to = dark ? "light" : "dark";
  const label = t("th_to_" + to);
  const go = () => {
    theme(to);
    changed({ ...me, theme: to });
    patch("/me", { theme: to }).catch(() => {}); // it still holds until the page is loaded again
  };
  return (
    <button className="icon" title={label} aria-label={label} onClick={go}>
      <svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
        {dark ? <><circle cx="12" cy="12" r="4" /><path d="M12 2v2M12 20v2M2 12h2M20 12h2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M19.1 4.9l-1.4 1.4M6.3 17.7l-1.4 1.4" /></> : <path d="M20 14.500A8.500 8.500 0 1 1 9.500 4 7 7 0 0 0 20 14.500z" />}
      </svg>
    </button>
  );
}

function Inside({ me, changed }: { me: User; changed: () => void }) {
  const [page = "", id = ""] = useHash();
  const admin = me.role === "admin";
  const menu: [string, string][] = admin ? [["status", "nav_status"], ["", "nav_devices"], ["reach", "nav_reach"], ["agent", "nav_agent"], ["settings", "nav_settings"], ["log", "nav_log"], ["users", "nav_users"]] : [["", "mine"]];
  let body = <Devices me={me} />;
  if (page === "device" && id) body = <Device key={id} id={id} me={me} />;
  else if (page === "me") body = <Account me={me} changed={changed} />;
  else if (admin) {
    if (page === "new") body = <Wizard me={me} />;
    if (page === "import") body = <Import host={id} />;
    if (page === "create") body = <Create host={id} />;
    if (page === "interface" && id) body = <Interface key={id} id={id} />;
    if (page === "reach") body = <Catalog />;
    if (page === "users") body = <Users me={me} />;
    if (page === "agent") body = <AgentPage key={id} id={id} />;
    if (page === "status") body = <Status />;
    if (page === "settings") body = <Settings />;
    if (page === "log") body = <Log />;
  }
  return (
    <>
      <nav className="menu">{menu.map(([p, k]) => <a key={p} href={"#/" + p} aria-current={p === page ? "page" : undefined}>{t(k)}</a>)}{admin && <a href="/api/docs">{t("nav_api")}</a>}</nav>
      <Guard key={page + id}>{body}</Guard>
    </>
  );
}

function Account({ me, changed }: { me: User; changed: () => void }) {
  const factors = useLoad<Factor[]>("/me/second-factors");
  const [adding, setAdding] = useState(false);
  const { error, busy, run } = useDo();
  const set = (b: Partial<User>) => run(async () => { await patch("/me", b); changed(); });
  const local = me.sources.some((s) => s !== "oidc"); // there, the login service asks for it
  return (
    <main className="narrow">
      <Title>{t("nav_me")}</Title>
      <Err e={error} />
      <div className="card grid2">
        <div><Select label={t("language")} value={me.language} set={(l) => set({ language: l })} options={Object.entries(languages).map(([k, l]) => [k, l.name])} /></div>
        <div><Select label={t("theme")} value={me.theme} set={(x) => set({ theme: x })} options={["auto", "light", "dark"].map((x) => [x, t("th_" + x)])} /></div>
      </div>
      {me.sources.includes("local") && <Password />}
      {local && !adding && <div className="card"><h2>{t("f2_mine")}</h2><p className="soft">{t("f2_two")}</p>
        <ul className="list">{factors.data?.map((f) => <li key={f.id}><span><b>{f.name}</b><br /><span className="soft small">{t(f.type === "totp" ? "f2_totp" : "f2_wa")}</span></span><button className="bad" disabled={busy} onClick={() => run(async () => { await del("/me/second-factors/" + f.id); factors.reload(); })}>{t("remove")}</button></li>)}</ul>
        <button onClick={() => setAdding(true)}>{t("add")}</button></div>}
      {adding && <><br /><Enrol done={() => { setAdding(false); factors.reload(); }} /></>}
    </main>
  );
}

/** Password changes the own one. All other sessions end then. */
function Password() {
  const [now, setNow] = useState("");
  const [next, setNext] = useState("");
  const [done, setDone] = useState(false);
  const { error, busy, run } = useDo();
  const save = async () => {
    setDone(false);
    if (await run(() => put("/me/password", { current_password: now, new_password: next }))) { setNow(""); setNext(""); setDone(true); }
  };
  return (
    <div className="card"><h2>{t("pw_title")}</h2><Form go={save}>
      <Field label={t("pw_now")} value={now} set={setNow} type="password" auto="current-password" error={error} field="current_password" />
      <Field label={t("pw_new")} value={next} set={setNext} type="password" auto="new-password" hint={t("pw_hint")} error={error} field="new_password" />
      <Err e={error} not={["current_password", "new_password"]} />
      {done && <p className="note" role="status">{t("pw_done")}</p>}
      <p><button className="main" disabled={busy || !now || !next}>{t("save")}</button></p>
    </Form></div>
  );
}

createRoot(document.getElementById("root")!).render(<StrictMode><App /></StrictMode>);
