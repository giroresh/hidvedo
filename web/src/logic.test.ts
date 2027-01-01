// SPDX-License-Identifier: MPL-2.0

import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { ApiError, all, get, logout, onLoggedOut, post } from "./api.ts";
import { contrast, shades } from "./brand.ts";
import { byName, explain, languages, localDay, pick, setLanguage, t, when } from "./i18n.ts";
import { fileName, looksLikeKey, makeKeys, withPrivateKey } from "./keys.ts";
import { possible } from "./webauthn.ts";

const en = languages["en"]!.texts;
const root = fileURLToPath(new URL("..", import.meta.url));
const source = readdirSync(root + "src").filter((f) => /\.tsx?$/.test(f) && !f.includes("test")).map((f) => readFileSync(root + "src/" + f, "utf8")).join("\n");

test("every language has the same texts with the same values", () => {
  for (const [l, { texts }] of Object.entries(languages)) {
    assert.deepEqual(Object.keys(texts).sort(), Object.keys(en).sort(), l);
    for (const [k, v] of Object.entries(texts)) {
      assert.ok(v.trim(), `${l} ${k}`);
      assert.deepEqual((v.match(/\{\w+\}/g) ?? []).sort(), (en[k]!.match(/\{\w+\}/g) ?? []).sort(), `${l} ${k}`);
    }
  }
});

test("every text of the page exists", () => {
  for (const [, k] of source.matchAll(/\bt\("([a-z0-9_]+)"/g)) assert.ok(k! in en || source.includes(`t("${k}" +`), k);
});

test("every code of the server has a text", () => {
  const dir = root + "../internal/server/";
  const list = readFileSync(dir + "server.go", "utf8").split("var details = ")[1]!.split("\n}")[0]!;
  const codes = [...list.matchAll(/^\t"([a-z_0-9]+)":/gm)].map((m) => m[1]!);
  assert.ok(codes.length > 60);
  for (const c of codes) assert.ok("e_" + c in en, c);
  for (const [, c] of readFileSync(dir + "oidc.go", "utf8").matchAll(/s\.back\(w, r, "([a-z_]+)"\)/g)) assert.ok("e_" + c in en, c);
  const go = readdirSync(dir).filter((f) => f.endsWith(".go") && !f.includes("_test")).map((f) => readFileSync(dir + f, "utf8")).join("\n");
  for (const [, a] of go.matchAll(/(?:by\([a-z.]+, q, |Action: |action = [^"\n]*?)"([a-z_]+\.[a-z_]+)"/g)) assert.ok("a_" + a in en, a);
});

test("languages", () => {
  assert.equal(pick(["fr", "hu-HU"]), "hu");
  assert.equal(pick(["fr"]), "en");
  setLanguage("de");
  assert.equal(t("next"), "Weiter");
  assert.equal(explain("too_many_attempts", "", { seconds: 5 }), "Zu viele Versuche. Warten Sie 5 Sekunden.");
  assert.equal(explain("secret_store_unavailable", "", { reason: "store_sealed" }), t("e_store_sealed"));
  assert.equal(explain("something_new", "English help"), "English help");
  assert.match(when(new Date(1_000_000).toISOString(), 1_000_000 + 7_200_000), /2 Stunden/);
  setLanguage("xx");
  assert.equal(t("next"), "Next");
  assert.equal(when(null), "never");
});

test("keys", async () => {
  const k = await makeKeys();
  assert.ok(k && looksLikeKey(k.publicKey) && k.privateKey.length === 44 && k.privateKey !== k.publicKey);
  // The changed bits must not change what the key does.
  const raw = Uint8Array.from(atob(k.privateKey), (c) => c.charCodeAt(0));
  const head = Uint8Array.from([48, 46, 2, 1, 0, 48, 5, 6, 3, 43, 101, 110, 4, 34, 4, 32]);
  const priv = await crypto.subtle.importKey("pkcs8", new Uint8Array([...head, ...raw]), { name: "X25519" }, true, ["deriveBits"]);
  assert.equal(((await crypto.subtle.exportKey("jwk", priv)).x ?? "").replaceAll("-", "+").replaceAll("_", "/") + "=", k.publicKey);
  assert.equal(withPrivateKey("[Interface]\nAddress = x\n", "K"), "[Interface]\nPrivateKey = K\nAddress = x\n");
  assert.throws(() => withPrivateKey("[Interface]\nPrivateKey = A\n", "K"));
  assert.throws(() => withPrivateKey("x", "K"));
  assert.equal(looksLikeKey("abc"), false);
});

test("file names fit into the WireGuard apps", () => {
  assert.equal(fileName("Péter's iPhone 15 Pro"), "Pe-ter-s-iPhone.conf");
  assert.equal(fileName("../../etc/passwd"), "etc-passw.conf");
  assert.equal(fileName("日本"), "wireguard.conf");
});

test("names are sorted for people", () => {
  setLanguage("en");
  assert.deepEqual(byName(["web-10", "Old", "backup", "Zoé", "Éva", "web-9"].map((name) => ({ name }))).map((x) => x.name), ["backup", "Éva", "Old", "web-9", "web-10", "Zoé"]);
});

test("requests", async () => {
  const seen: [string, RequestInit][] = [];
  let answers: [number, unknown][] = [];
  globalThis.fetch = (async (u: string, i: RequestInit) => {
    seen.push([u, i]);
    const a = answers.shift();
    if (!a) throw new TypeError("network");
    return new Response(a[0] === 204 ? null : JSON.stringify(a[1]), { status: a[0] });
  }) as typeof fetch;
  answers = [[200, { x: 1 }], [204, null]];
  assert.deepEqual(await get("/a"), { x: 1 });
  assert.equal(await post("/b", { y: 2 }), undefined);
  assert.equal((seen[1]![1].headers as Record<string, string>)["X-Hidvedo-Request"], "1");
  assert.equal(seen[1]![1].body, '{"y":2}');
  answers = [[200, { items: [1], next_cursor: "c 1" }], [200, { items: [2], next_cursor: null }]];
  assert.deepEqual(await all("/p?q=a"), [1, 2]);
  assert.match(seen[3]![0], /q=a&limit=200&cursor=c%201$/);
  let out = 0;
  onLoggedOut(() => out++);
  answers = [[422, { code: "invalid_input", fields: [{ field: "name", code: "required" }] }], [401, { code: "not_logged_in" }]];
  await assert.rejects(get("/a"), (e: ApiError) => e.fields["name"]?.code === "required" && out === 0);
  await assert.rejects(get("/a"), (e: ApiError) => e.status === 401 && out === 1);
  await assert.rejects(get("/a"), (e: ApiError) => e.code === "offline");
  answers = [[401, { code: "not_logged_in" }], [500, { code: "internal_error" }]];
  await logout(); // there was no session any more
  await assert.rejects(logout(), (e: ApiError) => e.status === 500);
  await assert.rejects(logout(), (e: ApiError) => e.code === "offline");
  globalThis.fetch = (async () => new Response("<html>", { status: 200 })) as typeof fetch;
  await assert.rejects(get("/a"), (e: ApiError) => e instanceof ApiError && e.code === "internal_error");
  assert.equal(possible(), false);
});

test("a day is the day of the person", () => {
  const end = new Date("2027-03-05T23:59:59"); // here, whatever that is in UTC
  assert.equal(localDay(end.toISOString()), "2027-03-05");
  assert.equal(localDay(end, 1), "2027-03-06");
});

test("an own colour can always be read", () => {
  assert.equal(Math.round(contrast("#000000", "#ffffff")), 21);
  for (const c of ["#ffcc00", "#ffffff", "#000000", "#ff0000", "#0c6b64", "#808080"]) {
    const s = shades(c);
    assert.ok(contrast(s.light, "#ffffff") >= 4.5 && contrast(s.light, "#e0f0ed") >= 4.5, `${c} light ${s.light}`);
    assert.ok(contrast(s.dark, "#1d3b38") >= 4.5 && contrast(s.dark, "#08201d") >= 4.5, `${c} dark ${s.dark}`);
  }
  assert.equal(shades("#003366").light, "#003366"); // good colours stay as they are
});
