// SPDX-License-Identifier: MPL-2.0

import { useState } from "react";
import { type ApiError, get, post } from "./api.ts";
import { explain, t } from "./i18n.ts";
import type { Step } from "./types.ts";
import { Err, Field, Form, Options, Qr, Title, useDo, useLoad } from "./ui.tsx";
import { answer, possible, register } from "./webauthn.ts";

export function Setup({ done }: { done: (s: Step) => void }) {
  const [code, setCode] = useState("");
  const [name, setName] = useState("");
  const [password, setPassword] = useState("");
  const { error, busy, run } = useDo();
  return (
    <main className="narrow"><div className="card">
      <Title>{t("setup_title")}</Title>
      <p className="soft">{t("setup_hint")}</p>
      <Form go={() => run(async () => done(await post<Step>("/setup/admin", { setup_code: code, name, password })))}>
        <Field label={t("setup_code")} value={code} set={setCode} focus />
        <Field label={t("setup_name")} value={name} set={setName} auto="username" error={error} field="name" />
        <Field label={t("password")} value={password} set={setPassword} type="password" auto="new-password" hint={t("pw_hint")} error={error} field="password" />
        <Err e={error} not={["name", "password"]} />
        <div className="row nav"><span /><button className="main" disabled={busy}>{t("next")}</button></div>
      </Form>
    </div></main>
  );
}

type Methods = { local: boolean; webauthn: boolean; oidc: { id: string; name: string }[] };

export function Login({ done, again }: { done: (s: Step) => void; again?: boolean }) {
  const [name, setName] = useState("");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [first, setFirst] = useState(false);
  const [failed] = useState(() => new URLSearchParams(location.search).get("login_error"));
  const { data } = useLoad<Methods>("/auth/methods");
  const { error, setError, busy, run } = useDo();
  const go = () => run(async () => done(await post<Step>(first ? "/auth/start" : "/auth/login", first ? { name, code, password } : { name, password })));
  return (
    <main className="narrow"><div className="card">
      <Title>{first ? t("start_title") : t("login")}</Title>
      {failed && !error && <p className="err" role="alert">{explain(failed)}</p>}
      {data?.oidc.map((o) => <p key={o.id}><a href={`/api/v1/auth/oidc/${encodeURIComponent(o.id)}/start${again ? "?again=true" : ""}`}>{t("login_with", { name: o.name })}</a></p>)}
      {first && <p className="soft">{t("start_hint")}</p>}
      <Form go={go}>
        <Field label={t("name")} value={name} set={setName} auto="username" focus />
        {first && <Field label={t("start_code")} value={code} set={setCode} />}
        <Field label={t("password")} value={password} set={setPassword} type="password" auto={first ? "new-password" : "current-password"} hint={first ? t("pw_hint") : undefined} error={error} field="password" />
        <Err e={error} not={["password"]} />
        <div className="row nav">
          <button type="button" className="link" onClick={() => { setFirst(!first); setError(undefined); }}>{first ? t("back") : t("have_code")}</button>
          <button className="main" disabled={busy}>{first ? t("save") : t("login")}</button>
        </div>
      </Form>
    </div></main>
  );
}

export function SecondFactor({ step, done, again }: { step: Step; done: () => void; again: () => void }) {
  const [code, setCode] = useState("");
  const [failed, setFailed] = useState(false);
  const { error, busy, run } = useDo();
  const send = (proof: unknown) => run(async () => { await post("/auth/second-factor", proof); done(); });
  const key = async () => {
    setFailed(false);
    let a: unknown;
    try {
      a = await answer(step.webauthn_options);
    } catch {
      return setFailed(true);
    }
    await send({ webauthn_response: a });
  };
  return (
    <main className="narrow"><div className="card">
      <Title>{t("f2_title")}</Title>
      {step.webauthn_options !== undefined && possible() && <p><button className="main" disabled={busy} onClick={key}>{t("f2_key")}</button></p>}
      {failed && <p className="err" role="alert">{t("f2_failed")}</p>}
      {step.second_factor?.includes("totp") && (
        <Form go={() => send({ totp_code: code.replace(/\s/g, "") })}>
          <Field label={t("f2_code")} value={code} set={setCode} auto="one-time-code" focus />
          <div className="row nav"><span /><button className="main" disabled={busy}>{t("login")}</button></div>
        </Form>
      )}
      <Err e={error} />
      <p><button className="link" onClick={again}>{t("f2_again")}</button></p>
    </div></main>
  );
}

type Added = { id: string; totp_uri?: string; webauthn_options?: unknown };

/** Enrol adds a second factor, at the first login or later. */
export function Enrol({ done, must }: { done: () => void; must?: boolean }) {
  const [type, setType] = useState("totp");
  const [added, setAdded] = useState<Added>();
  const [code, setCode] = useState("");
  const [failed, setFailed] = useState(false);
  const { data } = useLoad<Methods>("/auth/methods");
  const { error, setError, busy, run } = useDo();
  const wa = !!data?.webauthn && possible();
  const [name, setName] = useState("");
  const start = () =>
    run(async () => {
      setFailed(false);
      const a = await post<Added>("/me/second-factors", { type, name: name.trim() || t(type === "totp" ? "f2_totp" : "f2_wa") });
      if (type === "totp") return setAdded(a);
      let r: unknown;
      try {
        r = await register(a.webauthn_options);
      } catch {
        return setFailed(true);
      }
      await post(`/me/second-factors/${a.id}`, { webauthn_response: r });
      done();
    });
  const secret = added?.totp_uri ? new URL(added.totp_uri).searchParams.get("secret") : "";
  return (
    <div className="card">
      <Title>{t("f2_title")}</Title>
      {must && <p>{t("f2_must")}</p>}
      {!added ? (
        <Form go={start}>
          <Options legend={t("f2_title")} value={type} set={(v) => { setType(v); setError(undefined as ApiError | undefined); }} options={[{ id: "totp", title: t("f2_totp"), text: t("f2_totp_d") }, { id: "webauthn", title: t("f2_wa"), text: wa ? t("f2_wa_d") : t("f2_wa_no"), off: !wa }]} />
          <Field label={t("f2_name")} value={name} set={setName} error={error} field="name" />
          {failed && <p className="err" role="alert">{t("f2_failed")}</p>}
          <Err e={error} not={["name"]} />
          <div className="row nav"><span /><button className="main" disabled={busy}>{t("next")}</button></div>
        </Form>
      ) : (
        <Form go={() => run(async () => { await post(`/me/second-factors/${added.id}`, { totp_code: code.replace(/\s/g, "") }); done(); })}>
          <p>{t("f2_scan")}</p>
          <Qr text={added.totp_uri ?? ""} alt={t("f2_title")} />
          <p className="small soft">{t("f2_text", { secret })}</p>
          <Field label={t("f2_code")} value={code} set={setCode} auto="one-time-code" focus />
          <Err e={error} />
          <div className="row nav"><button type="button" onClick={() => setAdded(undefined)}>{t("back")}</button><button className="main" disabled={busy}>{t("done")}</button></div>
        </Form>
      )}
    </div>
  );
}

export const setupFinished = async () => (await get<{ finished: boolean }>("/setup")).finished;
