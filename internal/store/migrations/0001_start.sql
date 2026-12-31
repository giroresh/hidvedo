-- For SQLite and PostgreSQL: times are microseconds since 1970 (UTC), IDs are
-- text. What each database needs in its own language is in ../rules.
CREATE TABLE tenant (
  id           TEXT PRIMARY KEY,
  name         TEXT NOT NULL,
  wrapped_key  TEXT NOT NULL,           -- base64, protected by the master key
  created_at   BIGINT NOT NULL
);

-- References always contain the tenant: a link to another one is impossible.
CREATE TABLE users (
  tenant_id    TEXT NOT NULL REFERENCES tenant (id),
  id           TEXT NOT NULL,
  name         TEXT NOT NULL,
  mail         TEXT,
  role         TEXT NOT NULL CHECK (role IN ('admin', 'member', 'auditor')),
  state        TEXT NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'locked')),
  language     TEXT NOT NULL DEFAULT 'en',
  theme        TEXT NOT NULL DEFAULT 'auto' CHECK (theme IN ('auto', 'light', 'dark')),
  created_at   BIGINT NOT NULL,
  PRIMARY KEY (tenant_id, id)
);

CREATE TABLE identity (
  tenant_id     TEXT NOT NULL,
  user_id       TEXT NOT NULL,
  source        TEXT NOT NULL CHECK (source IN ('local', 'oidc', 'ldap')),
  issuer        TEXT NOT NULL DEFAULT '',
  subject       TEXT NOT NULL,           -- local: login name in small letters
  password_hash TEXT,
  PRIMARY KEY (tenant_id, source, issuer, subject),
  FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE
);

CREATE TABLE second_factor (
  tenant_id    TEXT NOT NULL,
  id           TEXT NOT NULL,
  user_id      TEXT NOT NULL,
  type         TEXT NOT NULL CHECK (type IN ('totp', 'webauthn')),
  name         TEXT NOT NULL,
  secret       TEXT NOT NULL,            -- base64, encrypted
  confirmed_at BIGINT,
  last_step    BIGINT NOT NULL DEFAULT 0, -- a one-time code works only once
  created_at   BIGINT NOT NULL,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE
);

CREATE TABLE session (
  token_hash   TEXT PRIMARY KEY,
  tenant_id    TEXT NOT NULL,
  user_id      TEXT NOT NULL,
  level        TEXT NOT NULL CHECK (level IN ('second_factor', 'enrol', 'full')),
  challenge    TEXT NOT NULL DEFAULT '', -- encrypted question for a passkey
  login_at     BIGINT NOT NULL,
  last_seen_at BIGINT NOT NULL,
  expires_at   BIGINT NOT NULL,
  FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX session_expiry ON session (expires_at);

CREATE TABLE change_log (
  tenant_id    TEXT NOT NULL REFERENCES tenant (id),
  id           TEXT NOT NULL,
  at           BIGINT NOT NULL,
  actor_type   TEXT NOT NULL CHECK (actor_type IN ('user', 'token', 'system')),
  actor_name   TEXT NOT NULL,
  address      TEXT NOT NULL DEFAULT '',
  action       TEXT NOT NULL,
  record_id    TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (tenant_id, id)
);
