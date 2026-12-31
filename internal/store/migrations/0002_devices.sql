-- Lists such as ranges are JSON texts: they are only read as a whole.
CREATE TABLE setting (
  tenant_id    TEXT NOT NULL REFERENCES tenant (id),
  name         TEXT NOT NULL,
  value        TEXT NOT NULL,            -- encrypted
  PRIMARY KEY (tenant_id, name)
);

CREATE TABLE start_code (
  tenant_id    TEXT NOT NULL,
  user_id      TEXT NOT NULL,
  code_hash    TEXT NOT NULL,
  expires_at   BIGINT NOT NULL,
  PRIMARY KEY (tenant_id, user_id),
  FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE
);

ALTER TABLE change_log ADD COLUMN detail TEXT NOT NULL DEFAULT '';
CREATE INDEX change_log_record ON change_log (tenant_id, record_id, id);

CREATE TABLE host (
  tenant_id    TEXT NOT NULL REFERENCES tenant (id),
  id           TEXT NOT NULL,
  name         TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id)
);

CREATE TABLE wg_interface (
  tenant_id    TEXT NOT NULL,
  id           TEXT NOT NULL,
  host_id      TEXT NOT NULL,
  name         TEXT NOT NULL,
  public_key   TEXT NOT NULL,
  listen_port  BIGINT NOT NULL,
  endpoint     TEXT NOT NULL,
  addresses    TEXT NOT NULL,            -- own addresses with the size of the range
  commands     TEXT NOT NULL DEFAULT '[]',
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, host_id, name),
  FOREIGN KEY (tenant_id, host_id) REFERENCES host (tenant_id, id)
);

CREATE TABLE peer (
  tenant_id         TEXT NOT NULL,
  id                TEXT NOT NULL,
  interface_id      TEXT NOT NULL,
  kind              TEXT NOT NULL CHECK (kind IN ('phone', 'computer', 'server', 'guest', 'network')),
  name              TEXT NOT NULL,
  owner_id          TEXT,
  external_id       TEXT,
  public_key        TEXT NOT NULL,
  key_origin        TEXT NOT NULL CHECK (key_origin IN ('server', 'browser', 'device', 'imported')),
  state             TEXT NOT NULL CHECK (state IN ('waiting', 'active', 'paused', 'expired')),
  paused_by         TEXT NOT NULL DEFAULT '', -- role: a member can't resume what an admin paused
  keepalive         BIGINT NOT NULL DEFAULT 25,
  access_mode       TEXT NOT NULL DEFAULT '' CHECK (access_mode IN ('', 'everything', 'selected')), -- '': imported, unknown
  expires_at        BIGINT,
  last_handshake    BIGINT,
  secret_place      TEXT NOT NULL DEFAULT '' CHECK (secret_place IN ('', 'database', 'manager')),
  secret_path       TEXT NOT NULL DEFAULT '',
  profile_version   BIGINT NOT NULL DEFAULT 0, -- 0: imported, we don't know its profile
  profile_hash      TEXT NOT NULL DEFAULT '',
  profile_reasons   TEXT NOT NULL DEFAULT '[]',
  confirmed_version BIGINT NOT NULL DEFAULT 0,
  delivered_at      BIGINT,
  confirmed_at      BIGINT,
  version           BIGINT NOT NULL DEFAULT 1, -- for If-Match
  created_at        BIGINT NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, interface_id, public_key),
  UNIQUE (tenant_id, external_id),
  FOREIGN KEY (tenant_id, interface_id) REFERENCES wg_interface (tenant_id, id),
  FOREIGN KEY (tenant_id, owner_id) REFERENCES users (tenant_id, id)
);

-- Unique, so no address is given twice. Without a peer it is blocked: firewall
-- rules for a removed device may still exist.
CREATE TABLE peer_address (
  tenant_id     TEXT NOT NULL,
  interface_id  TEXT NOT NULL,
  address       TEXT NOT NULL,
  peer_id       TEXT,
  blocked_until BIGINT,
  PRIMARY KEY (tenant_id, interface_id, address),
  FOREIGN KEY (tenant_id, interface_id) REFERENCES wg_interface (tenant_id, id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, peer_id) REFERENCES peer (tenant_id, id)
);

CREATE TABLE network (
  tenant_id    TEXT NOT NULL REFERENCES tenant (id),
  id           TEXT NOT NULL,
  name         TEXT NOT NULL,
  range        TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, range)
);

CREATE TABLE service (
  tenant_id    TEXT NOT NULL REFERENCES tenant (id),
  id           TEXT NOT NULL,
  name         TEXT NOT NULL,
  address      TEXT NOT NULL,
  protocol     TEXT NOT NULL CHECK (protocol IN ('tcp', 'udp')),
  port         BIGINT NOT NULL,
  source       TEXT NOT NULL DEFAULT 'manual' CHECK (source IN ('manual', 'suggested')),
  for_members  BIGINT NOT NULL DEFAULT 0,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, address, protocol, port)
);

CREATE TABLE access (
  tenant_id    TEXT NOT NULL,
  peer_id      TEXT NOT NULL,
  service_id   TEXT,
  network_id   TEXT,
  CHECK ((service_id IS NULL) <> (network_id IS NULL)),
  FOREIGN KEY (tenant_id, peer_id) REFERENCES peer (tenant_id, id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, service_id) REFERENCES service (tenant_id, id),
  FOREIGN KEY (tenant_id, network_id) REFERENCES network (tenant_id, id)
);
CREATE INDEX access_peer ON access (tenant_id, peer_id);

-- Secrets in the database, encrypted.
CREATE TABLE secret (
  tenant_id    TEXT NOT NULL,
  peer_id      TEXT NOT NULL,
  value        TEXT NOT NULL,
  PRIMARY KEY (tenant_id, peer_id),
  FOREIGN KEY (tenant_id, peer_id) REFERENCES peer (tenant_id, id) ON DELETE CASCADE
);

-- Entries in the secret manager that still have to be deleted there.
CREATE TABLE secret_cleanup (
  tenant_id    TEXT NOT NULL REFERENCES tenant (id),
  path         TEXT NOT NULL,
  PRIMARY KEY (tenant_id, path)
);
