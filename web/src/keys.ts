// SPDX-License-Identifier: MPL-2.0

// WireGuard keys made in the browser. They are only used if storing keys is
// switched off. The private key never leaves this page.

const b64 = (b: Uint8Array) => btoa(String.fromCharCode(...b));

export type Keys = { privateKey: string; publicKey: string };

/** makeKeys returns null if this browser can't do it, for example without HTTPS. */
export async function makeKeys(): Promise<Keys | null> {
  if (!globalThis.crypto?.subtle) return null;
  try {
    const k = (await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"])) as CryptoKeyPair;
    // PKCS#8 is a fixed beginning of 16 bytes and then the key.
    const priv = new Uint8Array(await crypto.subtle.exportKey("pkcs8", k.privateKey)).slice(-32);
    // As "wg genkey" does. It gives the same public key.
    priv[0]! &= 248;
    priv[31] = (priv[31]! & 127) | 64;
    return { privateKey: b64(priv), publicKey: b64(new Uint8Array(await crypto.subtle.exportKey("raw", k.publicKey))) };
  } catch {
    return null;
  }
}

/** withPrivateKey completes a profile that the server made without the key. */
export function withPrivateKey(profile: string, key: string): string {
  if (!profile.startsWith("[Interface]\n") || /^PrivateKey/m.test(profile)) throw new Error("unexpected profile");
  return profile.replace("[Interface]\n", `[Interface]\nPrivateKey = ${key}\n`);
}

export const looksLikeKey = (s: string) => /^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$/.test(s.trim());

/** fileName is short enough for the WireGuard apps: they allow 15 characters. */
export function fileName(device: string): string {
  const s = device.normalize("NFD").replace(/[^A-Za-z0-9_=+.-]+/g, "-").replace(/-+/g, "-").slice(0, 15).replace(/^[-.]+|[-.]+$/g, "");
  return (s || "wireguard") + ".conf";
}
