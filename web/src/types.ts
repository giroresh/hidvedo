// SPDX-License-Identifier: MPL-2.0

export type User = { id: string; name: string; mail: string | null; role: "admin" | "member"; state: "active" | "locked"; language: string; theme: string; sources: string[]; area_id: string };
export type Group = { id: string; name: string; member_ids: string[]; external: boolean; external_name?: string };
export type Access = { mode: "everything" | "selected"; network_ids?: string[]; service_ids?: string[] };
export type Peer = {
  id: string; interface_id: string; kind: string; name: string; owner?: { type: string; id: string }; access?: Access; public_key: string;
  key_origin: "server" | "browser" | "device" | "imported"; addresses: string[]; routed_networks?: string[]; one_way?: boolean; enforce?: boolean; persistent_keepalive: number; state: "waiting" | "active" | "paused" | "expired";
  held_back?: boolean; paused_by?: string; expires_at: string | null; last_handshake: string | null; created_at: string;
  profile: { version: number; stored: boolean; secret_path: string | null; needs_import: boolean; reasons: string[]; delivered_at: string | null; confirmed_at: string | null };
};
export type ByHand = { file: string; section: string; command: string };
export type PeerResult = { changed: boolean; peer: Peer; profile_once?: string; by_hand?: ByHand };
export type Token = { id: string; name: string; scopes: string[]; created_by: string; created_at: string; expires_at: string; last_used_at: string | null };
export type Iface = { id: string; host_id: string; name: string; public_key: string; listen_port: number; endpoint: string; dns: string[]; ranges: string[]; commands: string[]; in_sync: boolean; key_copy: KeyCopy | null };
export type KeyCopy = { copied_at: string; current: boolean; secret_path: string | null };
export type Host = { id: string; name: string; remote: boolean; joined: boolean; join_code_until: string | null; last_seen: string | null; online: boolean; permissions: Record<string, boolean>; limits: { ranges: string[]; protected: string[]; networks: string[] }; interface_names: string[]; creatable_interfaces: string[] };
export type Link = { id: string; state: "open" | "used" | "expired" | "withdrawn" | "blocked"; created_at: string; expires_at: string; used_at: string | null; attempts_left: number };
export type NewLink = { link: Link; url: string; code: string; outside: boolean };
export type Diagnosis = { id: string; state: "running" | "finished" | "stopped"; ends_at: string; commands: string[]; already_on: boolean; findings: { code: string; from?: string; log_lines: string[] }[] };
export type JoinCode = { host: Host; address: string; join_code: string; expires_at: string };
export type Net = { id: string; host_id: string; name: string; range: string };
export type Service = { id: string; host_id: string; name: string; address: string; protocol: "tcp" | "udp"; port: number };
export type Notice = { code: string; detail: string; params?: Record<string, unknown> };
export type Drift = { id: string; type: string; name?: string; public_key?: string; detail: string; actions: string[] };
export type Connection = { connected: boolean; last_handshake: string | null; remote_address: string | null };
export type Step = { complete: boolean; second_factor?: string[]; must_enrol?: boolean; webauthn_options?: unknown };
export type Change = { id: string; at: string; actor: { type: string; name: string; address?: string }; action: string; record_id: string; after: Record<string, unknown> | null };
export type Page<T> = { items: T[]; next_cursor: string | null };
export type Factor = { id: string; type: string; name: string };
export type StoreInfo = { mode: "secret_manager" | "database" | "none"; chosen: boolean; address?: string; path?: string; role_id?: string; ca_file?: string; master_key: "file" | "secret_manager"; transit?: { address: string; key_name: string; role_id: string; ca_file: string } };
export type Brand = { name: string; color: string; logo: string };
export type Part = { name: string; server?: string; state: "ok" | "warning" | "error" | "off"; notice?: Notice; details?: { name: string; value: string }[] };
export type LdapInfo = { active: boolean; set_on_host: boolean; address?: string; start_tls?: boolean; bind_dn?: string; base_dn?: string; login_attribute?: string; group_base_dn?: string; admin_group?: string; user_group?: string; ca_file?: string };
export type LoginInfo = { active: boolean; set_on_host: boolean; callback_url: string; name?: string; issuer?: string; client_id?: string; groups_claim?: string; admin_group?: string; user_group?: string };
