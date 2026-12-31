-- SQLite can't keep tenants apart by itself, so there is only one.
CREATE TRIGGER IF NOT EXISTS one_tenant BEFORE INSERT ON tenant
WHEN (SELECT COUNT(*) FROM tenant) > 0
BEGIN SELECT RAISE(ABORT, 'SQLite is limited to one tenant'); END;

CREATE TRIGGER IF NOT EXISTS change_log_fixed BEFORE UPDATE ON change_log
BEGIN SELECT RAISE(ABORT, 'the change log can only be added to'); END;

CREATE TRIGGER IF NOT EXISTS change_log_kept BEFORE DELETE ON change_log
BEGIN SELECT RAISE(ABORT, 'the change log can only be added to'); END;
