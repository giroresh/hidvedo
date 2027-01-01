// SPDX-License-Identifier: MPL-2.0

// What somebody sees who got a one-time link. No knowledge is assumed.

import { StrictMode, useEffect, useReducer, useState } from "react";
import { createRoot } from "react-dom/client";
import { ApiError, post } from "./api.ts";
import { brand, show } from "./brand.ts";
import { explain, language, languages, pick, setLanguage, t } from "./i18n.ts";
import { fileName } from "./keys.ts";
import logo from "./logo.svg";
import "./style.css";
import type { Brand } from "./types.ts";
import { Copy, Err, Field, Form, Guard, Picture, Title, saveFile, useDo } from "./ui.tsx";

type Info = { state: string; attempts_left: number; expires_at: string; brand: Brand };
type Opened = { name: string; kind: string; profile: string; qr: string | null; by: string };

// The part behind # never reaches a web server by itself.
const token = location.hash.slice(1);
addEventListener("hashchange", () => location.reload()); // another link in the same tab
const apps = "https://www.wireguard.com/install/";

function Share({ known }: { known: () => void }) {
  const [info, setInfo] = useState<Info>();
  const [failed, setFailed] = useState<ApiError>();
  const [code, setCode] = useState("");
  const [open, setOpen] = useState<Opened>();
  const { error, busy, run } = useDo();
  useEffect(() => {
    post<Info>("/share/info", { token }).then((i) => { show(i.brand); known(); setInfo(i); }, setFailed);
  }, [known]);
  if (failed) return <div className="card"><Title>{t("g_title")}</Title><Err e={failed} /></div>;
  if (!info) return <p>{t("load")}</p>;
  if (open) return <Profile o={open} code={code} />;
  if (info.state !== "open") return <div className="card"><Title>{t("g_title")}</Title><p className="err" role="alert">{explain("link_" + info.state)}</p></div>;
  const dead = error?.status === 410 || error?.status === 404;
  return (
    <div className="card">
      <Title>{t("g_title")}</Title>
      <p>{t("g_intro")}</p>
      <ol><li>{t("g_app")} <a href={apps} target="_blank" rel="noreferrer">wireguard.com/install</a></li><li>{t("g_code_h")}</li></ol>
      <Form go={() => run(async () => setOpen(await post<Opened>("/share/open", { token, code })))}>
        {!dead && <Field label={t("g_code")} value={code} set={setCode} auto="one-time-code" focus />}
        <Err e={error} />
        {!dead && <><p className="note w">{t("g_once")}</p>
          <button className="main" disabled={busy || code.replace(/[\s-]/g, "").length < 8}>{t("g_show")}</button></>}
      </Form>
    </div>
  );
}

function Profile({ o, code }: { o: Opened; code: string }) {
  const [on, setOn] = useState(false);
  const small = matchMedia("(pointer: coarse)").matches;
  const [here, setHere] = useState(small || !o.qr);
  useEffect(() => {
    if (on) return;
    const end = Date.now() + 3_600_000;
    const x = setInterval(() => {
      if (document.hidden) return;
      if (Date.now() > end) return clearInterval(x);
      post<{ connected: boolean }>("/share/connection", { token, code }).then((c) => c.connected && setOn(true), () => {});
    }, 3000);
    return () => clearInterval(x);
  }, [on, code]);
  useEffect(() => {
    const warn = (e: BeforeUnloadEvent) => { if (!on) e.preventDefault(); };
    addEventListener("beforeunload", warn);
    return () => removeEventListener("beforeunload", warn);
  }, [on]);
  return (
    <div className="card">
      <Title>{o.name}</Title>
      <p className="note w">{t("g_only")}</p>
      <p>{t(here ? "how_file" : "how_phone")}</p>
      {here ? <p><button className="main" onClick={() => saveFile(fileName(o.name), o.profile)}>{t("save_file")}</button></p> : <Picture svg={o.qr!} alt={t("g_qr")} />}
      {o.qr && <p><button className="link" onClick={() => setHere(!here)}>{t(here ? "g_other" : "g_here")}</button></p>}
      {!o.profile.includes("PrivateKey") && <p className="note">{t("g_own_key")}</p>}
      <details><summary>{t("show_text")}</summary><pre>{o.profile}</pre><Copy text={o.profile} /></details>
      <div className={"state " + (on ? "ok" : "wait")} role="status"><span className="dot" />{t(on ? "g_connected" : "wait")}</div>
      {!on && <p className="soft small">{t("g_trouble", { by: o.by })}</p>}
    </div>
  );
}

function App() {
  const [lang, setLang] = useState(language());
  const [, look] = useReducer((n: number) => n + 1, 0);
  const speak = (l: string) => { setLanguage(l); document.documentElement.lang = l; setLang(l); };
  return (
    <>
      <header><span className="logo"><img src={brand().logo || logo} alt="" />{brand().name || "HídVédő"}</span>
        <select aria-label={t("language")} value={lang} onChange={(e) => speak(e.target.value)}>{Object.entries(languages).map(([k, l]) => <option key={k} value={k}>{l.name}</option>)}</select></header>
      {location.protocol === "http:" && <div className="top" role="note">{t("plain")}</div>}
      <Guard><main className="narrow"><Share known={look} /></main></Guard>
    </>
  );
}

setLanguage(pick(navigator.languages));
document.documentElement.lang = language();
createRoot(document.getElementById("root")!).render(<StrictMode><App /></StrictMode>);
