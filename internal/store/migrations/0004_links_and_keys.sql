-- Copy of the private key of an interface, for the case that the host is lost.
CREATE TABLE interface_secret (
  tenant_id    TEXT NOT NULL,
  interface_id TEXT NOT NULL,
  public_key   TEXT NOT NULL,            -- the key it belongs to
  place        TEXT NOT NULL CHECK (place IN ('database', 'manager')),
  path         TEXT NOT NULL DEFAULT '',
  value        TEXT NOT NULL DEFAULT '', -- encrypted, only in the database
  copied_at    BIGINT NOT NULL,
  PRIMARY KEY (tenant_id, interface_id),
  FOREIGN KEY (tenant_id, interface_id) REFERENCES wg_interface (tenant_id, id) ON DELETE CASCADE
);

-- One-time links. Neither the link nor its code is here, only what is needed to check them.
CREATE TABLE share_link (
  tenant_id     TEXT NOT NULL,
  id            TEXT NOT NULL,
  peer_id       TEXT NOT NULL,
  token_hash    TEXT NOT NULL UNIQUE,
  code_hash     TEXT NOT NULL,
  attempts_left BIGINT NOT NULL,
  state         TEXT NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'used', 'withdrawn', 'blocked')),
  created_by    TEXT NOT NULL,
  created_at    BIGINT NOT NULL,
  expires_at    BIGINT NOT NULL,
  used_at       BIGINT,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, peer_id) REFERENCES peer (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX share_link_peer ON share_link (tenant_id, peer_id);
