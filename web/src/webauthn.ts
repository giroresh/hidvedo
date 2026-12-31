// SPDX-License-Identifier: MPL-2.0

// Passkeys and hardware keys. The browser translates between the texts of the
// server and its own form.

type Parse = { parseCreationOptionsFromJSON?: (o: unknown) => PublicKeyCredentialCreationOptions; parseRequestOptionsFromJSON?: (o: unknown) => PublicKeyCredentialRequestOptions };

const api = () => (globalThis as { PublicKeyCredential?: Parse }).PublicKeyCredential;

export const possible = () => !!api()?.parseCreationOptionsFromJSON && globalThis.isSecureContext;

export async function register(options: unknown): Promise<unknown> {
  const c = await navigator.credentials.create({ publicKey: api()!.parseCreationOptionsFromJSON!(options) });
  return (c as unknown as { toJSON(): unknown }).toJSON();
}

export async function answer(options: unknown): Promise<unknown> {
  const c = await navigator.credentials.get({ publicKey: api()!.parseRequestOptionsFromJSON!(options) });
  return (c as unknown as { toJSON(): unknown }).toJSON();
}
