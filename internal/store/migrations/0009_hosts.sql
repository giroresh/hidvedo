-- Several WireGuard servers. The agent of another one calls us and is recognised
-- by its key; the first time it brings a code that works once.
ALTER TABLE host ADD COLUMN remote BIGINT NOT NULL DEFAULT 0;
ALTER TABLE host ADD COLUMN agent_key TEXT NOT NULL DEFAULT '';
ALTER TABLE host ADD COLUMN join_hash TEXT NOT NULL DEFAULT '';
ALTER TABLE host ADD COLUMN join_until BIGINT NOT NULL DEFAULT 0;
ALTER TABLE host ADD COLUMN last_seen BIGINT;

INSERT INTO host (tenant_id, id, name) SELECT t.id, t.id, 'This server' FROM tenant t WHERE NOT EXISTS (SELECT 1 FROM host h WHERE h.tenant_id = t.id);

-- Networks and services belong to the server that leads to them. Two servers may
-- use the same range. SQLite can't change UNIQUE, so the tables are made again.
CREATE TABLE old_access AS SELECT tenant_id, peer_id, service_id, network_id FROM access;
CREATE TABLE old_network AS SELECT tenant_id, id, name, range FROM network;
CREATE TABLE old_service AS SELECT tenant_id, id, name, address, protocol, port, source, for_members FROM service;
DROP TABLE access;
DROP TABLE network;
DROP TABLE service;

CREATE TABLE network (
  tenant_id    TEXT NOT NULL,
  id           TEXT NOT NULL,
  host_id      TEXT NOT NULL,
  name         TEXT NOT NULL,
  range        TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, host_id, range),
  FOREIGN KEY (tenant_id, host_id) REFERENCES host (tenant_id, id)
);

CREATE TABLE service (
  tenant_id    TEXT NOT NULL,
  id           TEXT NOT NULL,
  host_id      TEXT NOT NULL,
  name         TEXT NOT NULL,
  address      TEXT NOT NULL,
  protocol     TEXT NOT NULL CHECK (protocol IN ('tcp', 'udp')),
  port         BIGINT NOT NULL,
  source       TEXT NOT NULL DEFAULT 'manual' CHECK (source IN ('manual', 'suggested')),
  for_members  BIGINT NOT NULL DEFAULT 0,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, host_id, address, protocol, port),
  FOREIGN KEY (tenant_id, host_id) REFERENCES host (tenant_id, id)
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

INSERT INTO network (tenant_id, id, host_id, name, range)
  SELECT n.tenant_id, n.id, (SELECT MIN(h.id) FROM host h WHERE h.tenant_id = n.tenant_id), n.name, n.range FROM old_network n;
INSERT INTO service (tenant_id, id, host_id, name, address, protocol, port, source, for_members)
  SELECT v.tenant_id, v.id, (SELECT MIN(h.id) FROM host h WHERE h.tenant_id = v.tenant_id), v.name, v.address, v.protocol, v.port, v.source, v.for_members FROM old_service v;
INSERT INTO access (tenant_id, peer_id, service_id, network_id) SELECT tenant_id, peer_id, service_id, network_id FROM old_access;
DROP TABLE old_access;
DROP TABLE old_network;
DROP TABLE old_service;
