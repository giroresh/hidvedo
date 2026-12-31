// SPDX-License-Identifier: MPL-2.0

// Name, logo and colour of the organisation that runs this page.

import type { Brand } from "./types.ts";

type RGB = [number, number, number];

const parse = (hex: string): RGB => [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16)) as RGB;
const format = (c: RGB) => "#" + c.map((v) => Math.round(v).toString(16).padStart(2, "0")).join("");

function luminance(c: RGB): number {
  const [r, g, b] = c.map((v) => (v /= 255) <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4) as RGB;
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

/** contrast as in the WCAG, from 1 to 21. */
export function contrast(a: string, b: string): number {
  const [x, y] = [luminance(parse(a)), luminance(parse(b))];
  return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05);
}

/** readable moves a colour towards black or white until text in it can be read on all of these. */
export function readable(color: string, on: string[], towards: "#000000" | "#ffffff"): string {
  const from = parse(color), to = parse(towards);
  for (let i = 0; i <= 20; i++) {
    const c = format(from.map((v, n) => v + ((to[n]! - v) * i) / 20) as RGB);
    if (on.every((x) => contrast(c, x) >= 4.5)) return c;
  }
  return towards;
}

/** shades for light and dark. The second list has the darkest text on a button and the brightest card. */
export const shades = (color: string) => ({ light: readable(color, ["#ffffff", "#eef3f2", "#e0f0ed"], "#000000"), dark: readable(color, ["#08201d", "#182c2a", "#1d3b38"], "#ffffff") });

let now: Brand = { name: "", color: "", logo: "" };

export const brand = () => now;

/** show changes the page. */
export function show(b: Brand): void {
  now = b;
  document.title = b.name || "HídVédő";
  const style = document.documentElement.style;
  if (b.color) {
    const s = shades(b.color);
    style.setProperty("--main", `light-dark(${s.light},${s.dark})`);
  } else style.removeProperty("--main");
}
