// SPDX-License-Identifier: MPL-2.0
// What all tests with a real server share.
import { execFileSync } from "node:child_process";
import { createHmac } from "node:crypto";
import fs from "node:fs";

export const [, , T, setupCode, shots] = process.argv;
export const base = process.env.BASE;
export const texts = Object.fromEntries(["en", "de", "hu"].map((l) => [l, JSON.parse(fs.readFileSync(new URL(`../web/locales/${l}.json`, import.meta.url), "utf8"))]));
export const t = (k, p = {}) => texts.en[k].replace(/\{(\w+)\}/g, (_, x) => p[x]);
export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
export const count = { bad: 0 };
export const check = (ok, name, more = "") => { console.log(ok ? "ok   " : "FAIL ", name, ok ? "" : more); if (!ok) count.bad++; };
export const until = async (f, ms = 6000) => { for (const s = Date.now(); Date.now() - s < ms; await sleep(80)) if (await f()) return true; return false; };
export const J = JSON.stringify;

export const inside = (cmd, input = "") => execFileSync("nsenter", ["-t", process.env.INSIDE, "-U", "-n", "-m", "--preserve-credentials", "sh", "-c", cmd], { cwd: T, input, encoding: "utf8" });
export const totp = (secret, at = Date.now()) => {
  let bits = "";
  for (const c of secret) bits += "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c).toString(2).padStart(5, "0");
  const n = Buffer.alloc(8); n.writeBigUInt64BE(BigInt(Math.floor(at / 30000)));
  const h = createHmac("sha1", Buffer.from(bits.match(/.{8}/g).map((x) => parseInt(x, 2)))).update(n).digest();
  return String((h.readUInt32BE(h[19] & 15) & 0x7fffffff) % 1e6).padStart(6, "0");
};
// The device: takes a profile exactly as the page gives it.
export const connect = (profile) => {
  const address = /^Address = (.*)$/m.exec(profile)[1].split(",")[0];
  const ips = /^AllowedIPs = (.*)$/m.exec(profile)[1].split(",").map((x) => x.trim());
  inside(`N="ip netns exec phone"; $N ip link del wgt1 2>/dev/null; $N ip link add wgt1 type wireguard && cat | $N wg setconf wgt1 /dev/stdin && $N ip addr add ${address} dev wgt1 && $N ip link set wgt1 up && for i in ${ips.join(" ")}; do $N ip route replace $i dev wgt1; done`, profile.replace(/^(Address|DNS|MTU).*\n/gm, "").replace(/^Endpoint = .*$/m, "Endpoint = 192.0.2.1:51999"));
};
export const ping = () => { try { inside("ip netns exec phone ping -c1 -W1 10.0.0.1"); return true; } catch { return false; } };
