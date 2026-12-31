-- Tokens for other programs. Only a hash is kept: the value has 256 random bits.
CREATE TABLE api_token (
  tenant_id    TEXT NOT NULL REFERENCES tenant (id),
  id           TEXT NOT NULL,
  name         TEXT NOT NULL,
  value_hash   TEXT NOT NULL UNIQUE,
  scopes       TEXT NOT NULL,            -- JSON
  created_by   TEXT NOT NULL,            -- name, for the list
  created_at   BIGINT NOT NULL,
  expires_at   BIGINT NOT NULL,
  last_used_at BIGINT,
  PRIMARY KEY (tenant_id, id)
);
