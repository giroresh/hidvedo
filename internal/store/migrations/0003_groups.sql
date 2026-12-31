CREATE TABLE user_group (
  tenant_id     TEXT NOT NULL REFERENCES tenant (id),
  id            TEXT NOT NULL,
  name          TEXT NOT NULL,
  external_name TEXT,                     -- group of the login service; its members come from there
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, name),
  UNIQUE (tenant_id, external_name)
);

CREATE TABLE group_member (
  tenant_id    TEXT NOT NULL,
  group_id     TEXT NOT NULL,
  user_id      TEXT NOT NULL,
  PRIMARY KEY (tenant_id, group_id, user_id),
  FOREIGN KEY (tenant_id, group_id) REFERENCES user_group (tenant_id, id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX group_member_user ON group_member (tenant_id, user_id);

-- A device belongs to a person (peer.owner_id) or to a group (here).
CREATE TABLE peer_group (
  tenant_id    TEXT NOT NULL,
  peer_id      TEXT NOT NULL,
  group_id     TEXT NOT NULL,
  PRIMARY KEY (tenant_id, peer_id),
  FOREIGN KEY (tenant_id, peer_id) REFERENCES peer (tenant_id, id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, group_id) REFERENCES user_group (tenant_id, id)
);

-- Name of a person's area in the secret manager; empty: our own ID.
ALTER TABLE users ADD COLUMN area TEXT NOT NULL DEFAULT '';
CREATE UNIQUE INDEX users_area ON users (tenant_id, area) WHERE area <> '';
