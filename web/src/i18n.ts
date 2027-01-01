// SPDX-License-Identifier: MPL-2.0

import de from "../locales/de.json" with { type: "json" };
import en from "../locales/en.json" with { type: "json" };
import hu from "../locales/hu.json" with { type: "json" };

// A new language only needs its file and a line here.
export const languages: Record<string, { name: string; texts: Record<string, string> }> = {
  en: { name: "English", texts: en },
  de: { name: "Deutsch", texts: de },
  hu: { name: "Magyar", texts: hu },
};

let current = "en";
export const language = () => current;

/** pick finds the first of the wanted languages that we have. */
export function pick(wanted: readonly string[]): string {
  for (const w of wanted) {
    const l = w.toLowerCase().split("-")[0] ?? "";
    if (l in languages) return l;
  }
  return "en";
}

export function setLanguage(l: string) {
  current = l in languages ? l : "en";
}

/** has says whether there is a text, for example for the code of an error. */
export const has = (key: string) => key in en;

/** t returns the text in the language of the person. {name} is replaced. */
export function t(key: string, params: Record<string, unknown> = {}): string {
  const s = languages[current]?.texts[key] ?? (en as Record<string, string>)[key] ?? key;
  return s.replace(/\{(\w+)\}/g, (all, k: string) => (k in params ? String(params[k]) : k === "peer_name" ? "?" : all));
}

/** byName sorts as people of that language expect: É next to E, 10 after 9. */
export const byName = <T extends { name: string }>(list: readonly T[]): T[] => {
  const c = new Intl.Collator(current, { numeric: true });
  return [...list].sort((a, b) => c.compare(a.name, b.name));
};

/** explain turns a code of the server into a text. Unknown ones stay English. */
export function explain(code: string, detail = "", params: Record<string, unknown> = {}): string {
  if (code === "offline") return t("offline");
  const sub = params["reason"];
  if (typeof sub === "string" && has("e_" + sub)) return t("e_" + sub, params);
  return has("e_" + code) ? t("e_" + code, params) : detail || code;
}

export const when = (at: string | null, now = Date.now()): string => {
  if (!at) return t("never");
  const s = (new Date(at).getTime() - now) / 1000;
  const f = new Intl.RelativeTimeFormat(current, { numeric: "auto" });
  const a = Math.abs(s);
  if (a < 90) return f.format(Math.round(s), "second");
  if (a < 5400) return f.format(Math.round(s / 60), "minute");
  if (a < 129600) return f.format(Math.round(s / 3600), "hour");
  return f.format(Math.round(s / 86400), "day");
};
/** localDay is the day here, as date fields want it. In UTC it can be another one. */
export const localDay = (at: Date | string, plus = 0): string => {
  const d = new Date(at);
  d.setDate(d.getDate() + plus);
  return [d.getFullYear(), d.getMonth() + 1, d.getDate()].map((n) => String(n).padStart(2, "0")).join("-");
};
export const date = (at: string) => new Date(at).toLocaleString(current, { dateStyle: "medium", timeStyle: "short" });
